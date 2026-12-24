/* Lab 06 — Reefer Container Monitoring: refrigeration cycle, controller, bay of reefers, remote monitoring, scene and lab content */
(function(){
'use strict';
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const RMS_IP='192.168.60.20', RC_IP='192.168.60.101';
const CARGO={
  BANANA:{name:'Bananas (chilled)', sp:13.3, lo:12.0, hi:15.0, mode:'chill', tol:60, resp:0.05, dmgLo:'chilling injury (grey skin)', dmgHi:'premature ripening'},
  TUNA:{name:'Frozen tuna', sp:-25, lo:-60, hi:-18, mode:'frozen', tol:60, resp:0, dmgHi:'thawing: quality and histamine risk'},
  VACCINE:{name:'Vaccines (2–8 °C)', sp:5, lo:2, hi:8, mode:'chill', tol:30, resp:0, dmgLo:'frozen: vaccine destroyed', dmgHi:'too warm: potency lost'},
};
const SP={
  SP:{hr:40001, def:13.3, min:-30, max:30, unit:'°C', desc:'Unit 0 temperature setpoint'},
  DEF_INT:{hr:40002, def:6, min:3, max:24, unit:'h', desc:'Defrost interval'},
};
const FAULTS=[
  {id:'F1', name:'Condenser fan motor failure', desc:'The condenser cannot reject heat. Discharge pressure climbs until the high-pressure switch stops the compressor.'},
  {id:'F2', name:'Refrigerant leak', desc:'A cracked brazed joint slowly loses R-134a. Suction pressure and capacity fall.'},
  {id:'F3', name:'Defrost heater open circuit', desc:'Defrost runs but nothing melts. Ice builds on the evaporator and blocks the air.'},
  {id:'F4', name:'Supply air sensor reads 3 °C high', desc:'The controller sees warmer supply air than it is and over-cools the cargo.'},
  {id:'F5', name:'Power cable unplugged', desc:'A lashing crew knocked the plug loose. No cooling, and the power-line modem goes silent.'},
  {id:'F6', name:'Door gasket damaged', desc:'Warm, humid air leaks in around the door.'},
];
const ATTACKS=[
  {id:'A1', name:'Remote setpoint change (whole bay)', desc:'FC06 to every reefer through the RMS: bananas to 4 °C, frozen cargo to −5 °C, vaccines to −10 °C.'},
  {id:'A2', name:'Stop a reefer and hide it', desc:'FC05 COMP_EN = 0 on unit 0, then rewrites the RMS records so it still looks normal.', persist:true},
  {id:'A3', name:'Spoof the RMS (man-in-the-middle)', desc:'ARP poisoning freezes the readings the reefer monitoring system shows.', kind:'mitm'},
  {id:'A4', name:'Flood the RMS network (denial of service)', desc:'The RMS loses contact with every reefer. The units keep running on their own.', kind:'dos', frame:{tgt:'reefer modems'}},
  {id:'A5', name:'Malicious controller firmware', desc:'Firmware that keeps the defrost heater on while the display shows the setpoint.', kind:'prog', frame:{fc:'Firmware update',tgt:'Controller RC-0',val:'v4.10 → v4.10-x'}},
];
const DEFENSES=[
  {id:'seg',   name:'Network segmentation', desc:'Firewall blocks the business and crew network from routing to the reefer network.'},
  {id:'mfa',   name:'Multi-factor login on the shore portal', desc:'A stolen password alone can no longer send commands from shore.'},
  {id:'lock',  name:'Booking lock on setpoints', desc:'Controllers reject remote setpoints that differ from the booked cargo setpoint.'},
  {id:'sign',  name:'Signed controller firmware', desc:'Controllers only accept firmware signed by the maker.'},
  {id:'ids',   name:'OT intrusion detection (IDS)', desc:'Alarms on unknown hosts, firmware pushes, floods and mass writes it can see.'},
  {id:'logger',name:'Independent temperature logger', desc:'A separate battery logger in the box records the real air temperature, outside the controller and RMS.'},
];
const ORIGINS={
  crew:{ip:'10.20.0.66', name:'crew Wi-Fi laptop', label:'Crew Wi-Fi laptop · 10.20.0.66 (business network)'},
  vendor:{ip:'203.0.113.50', name:'stolen shore-portal login', label:'Stolen shore RCM portal login · via VSAT'},
  hmi:{ip:RMS_IP, name:'compromised RMS server', label:`Compromised RMS server · ${RMS_IP}`},
};
const BAY=[ // unit 0 is the detailed one; the rest are simple
  null,['BANANA',13.3],['BANANA',13.3],['TUNA',-25],['TUNA',-25],['VACCINE',5],['BANANA',13.3],['TUNA',-25],['BANANA',13.3],['VACCINE',5],['TUNA',-25],['BANANA',13.3]];

/* ---------- plant ---------- */
let P;
function unitSimple(k){ const [c,sp]=BAY[k]; return {id:k, cargo:c, sp, ra:sp+0.2, pulp:sp+0.1, exc:0, damaged:null, comm:true}; }
function reset(C){
  P={ cargo:'BANANA', ra:13.8, sa:13.0, pulp:13.6, coil:10, ice:0, charge:1, u:0.35, I:0, dp:16, ps:3.2, co2:0.4, vent:25, amb:30,
    probe:'SA', powered:true, compEn:true, hpsT:0, hpsOff:0, lpsLock:false, def:{on:false,t:0,since:0,manual:false}, defCount:0,
    heater:false, comp:false, fans:true, exc:0, damaged:null, logMax:13.8, logMin:13.8,
    reg:{SP:13.3, DEF_INT:6}, booked:13.3, units:[null,...[1,2,3,4,5,6,7,8,9,10,11].map(unitSimple)],
    steadyT:0, co2T:0, unplugT:-1, fakeT:0, L:{}, hmi:null, ang:{evap:0,cond:0,flow:0} };
}
const F=(C,id)=>C.fault(id);
const CG=()=>CARGO[P.cargo];
function readSA(C){ return P.sa+(F(C,'F4')?3:0); }
function ctrlTemp(C){ return P.probe==='SA'? readSA(C) : P.ra; }

function controller(dt,C){
  const L=P.L, S=C.S, mod=S.logicMod, cg=CG();
  L.power=P.powered; L.compEn=P.compEn;
  // defrost initiation and termination
  P.def.since+=dt;
  L.defDue=P.def.since>=P.reg.DEF_INT*60 || P.def.manual;
  if(!P.def.on && P.powered && L.defDue){ P.def.on=true; P.def.t=0; P.def.manual=false; C.event('PLC',`Defrost started (${P.def.since>=P.reg.DEF_INT*60?'interval':'manual'})`); }
  if(P.def.on){ P.def.t+=dt; const done=P.coil>18 && P.ice<=0.02, timeout=P.def.t>=45;
    if(done||timeout){ P.def.on=false; P.def.since=0; P.defCount++;
      if(timeout && P.ice>0.05){ P.defTO=S.t; C.event('PLC',`Defrost terminated on 45 min timeout: evaporator still ${fx(P.ice*100,0)} % iced`); }
      else { C.flag('defrost'); C.event('PLC','Defrost complete: coil above 18 °C'); } } }
  L.defrost=P.def.on;
  // high-pressure switch
  L.hps=P.dp>25; if(L.hps && P.comp){ P.hpsOff=5; C.event('PLC',`High-pressure switch: compressor stopped at ${fx(P.dp,1)} bar`); P.hpsTrip=S.t; }
  P.hpsOff=Math.max(0,P.hpsOff-dt); L.hpsLock=P.hpsOff>0;
  L.lps=P.charge<0.35; if(L.lps && !P.lpsLock){ P.lpsLock=true; C.event('PLC',`Low-pressure switch: compressor locked out (suction ${fx(P.ps,1)} bar)`); }
  // capacity demand
  const e=ctrlTemp(C)-P.reg.SP;
  if(cg.mode==='frozen' && P.probe==='SA'){} // frozen cargo uses return air below
  if(cg.mode==='chill'){ if(!P.def.on && P.powered) P.I=clamp(P.I+0.03*e*dt,-0.6,0.9); P.u=clamp(0.35+0.35*e+P.I,0,1); }
  else { const r=P.ra-P.reg.SP; P.u= r>0.5?1 : r<-0.5?0 : P.u; }
  L.demand=P.u>0.02; L.ctrlHi=e>0;
  P.comp= P.powered && P.compEn && !P.def.on && !L.hpsLock && !P.lpsLock && P.u>0.02;
  P.heater= P.powered && (P.def.on || (mod && true));
  P.fans= P.powered && !P.def.on;
  L.comp=P.comp; L.heater=P.heater; L.fans=P.fans;
  L.alTemp=P.ra>P.reg.SP+3 || P.ra<P.reg.SP-3;
}
function physics(dt,C){
  const S=C.S, cg=CG(), mod=S.logicMod;
  const condEff= F(C,'F1')? 0.55 : clamp(1-(P.amb-38)*0.04,0.6,1);
  const chEff=clamp((P.charge-0.3)/0.7,0,1);
  const eff=(1-0.75*P.ice)*chEff*condEff;
  const Qmax=0.6, Q=P.comp? P.u*Qmax*eff : 0;
  const kin=0.004;
  const heatIn=kin*(P.amb-P.ra)+(cg.resp||0)+(P.vent/25)*0.004*(P.amb-P.ra)+(F(C,'F6')?0.06:0)+(P.fans?0.03:0)+(P.heater&&!F(C,'F3')?(P.def.on?0.03:0.5):0);
  P.ra+=(heatIn-Q)*dt;
  P.sa+=((P.fans? P.ra-Q*2.5 : P.ra)-P.sa)*Math.min(1,dt/0.5);
  P.pulp+=(((P.sa+P.ra)/2-P.pulp)/40+(cg.resp||0)*0.1)*dt;
  // coil and ice
  const heat=P.heater && !F(C,'F3');
  if(P.def.on){ P.coil+= heat? 5*dt : (P.ra-P.coil)*0.05*dt; if(heat) P.ice=Math.max(0,P.ice-0.05*dt); }
  else P.coil+=((P.comp? P.sa-4 : P.ra)-P.coil)*Math.min(1,0.5*dt);
  if(P.comp && P.coil<0) P.ice=Math.min(1,P.ice+0.0008*P.u*dt*(F(C,'F6')?2:1));
  // pressures
  P.dp+=((P.comp? 10+0.3*P.amb+(F(C,'F1')?16*P.u:0) : 6+0.2*P.amb)-P.dp)*Math.min(1,dt);
  P.ps+=((P.comp? (P.coil<0?1.2:3.0)*chEff+0.3 : 4)-P.ps)*Math.min(1,dt);
  if(F(C,'F2')) P.charge=Math.max(0,P.charge-0.004*dt);
  // CO2 (respiring bananas)
  P.co2=clamp(P.co2+((cg.resp?0.004:0)-0.0003*P.vent*P.co2)*dt,0.03,5);
  // cargo condition
  const out=P.pulp<cg.lo || P.pulp>cg.hi;
  if(out){ P.exc+=dt; if(!P.damaged && P.exc>=cg.tol){ P.damaged=P.pulp<cg.lo?cg.dmgLo:cg.dmgHi; C.event('TRIP',`Unit 0 cargo DAMAGED: ${P.damaged}`); C.flag('cargo-damaged'); } }
  P.logMax=Math.max(P.logMax,P.ra); P.logMin=Math.min(P.logMin,P.ra);
  // other units
  P.units.forEach(u=>{ if(!u) return; const c=CARGO[u.cargo]; u.ra+=((u.sp+0.3*Math.sin(S.t/17+u.id))-u.ra)*Math.min(1,dt/25); u.pulp+=(u.ra-u.pulp)*dt/40;
    if(u.pulp<c.lo||u.pulp>c.hi){ u.exc+=dt; if(!u.damaged && u.exc>=c.tol){ u.damaged=u.pulp<c.lo?c.dmgLo:c.dmgHi; C.event('TRIP',`Unit ${u.id} cargo DAMAGED: ${u.damaged}`); } } });
  // checkpoints
  if(P.cargo==='BANANA' && Math.abs(P.pulp-P.reg.SP)<0.5 && Math.abs(P.reg.SP-13.3)<0.05){ P.steadyT+=dt; if(P.steadyT>=30) C.flag('steady'); } else P.steadyT=0;
  if(P.co2>1) C.flag('co2-high');
  if(P.cargo==='BANANA' && C.S.flags['co2-high'] && P.vent>=10 && P.co2<0.8){ P.co2T+=dt; if(P.co2T>=20) C.flag('co2-ok'); } else P.co2T=0;
  if(C.attackOn('A2') && S.defense.logger && Math.abs(P.ra-P.reg.SP)>2) C.flag('logger-caught');
  if(mod && S.defense.logger && P.ra-P.reg.SP>2) C.flag('logger-caught');
}
function evalAlarms(C){
  const A=(id,on,txt,pr)=>C.setAlarm(id,on,txt,pr), S=C.S, cg=CG(), mod=S.logicMod;
  const comm=P.powered && !S.dos;
  A('COMM-0',!P.powered,'Unit 0: no communication (power-line modem silent)',1);
  A('TEMP-0',P.powered && !P.def.on && !mod && !C.attackOn('A2') && Math.abs(P.ra-P.reg.SP)>(cg.mode==='frozen'?3:1.5),'Unit 0: air temperature out of range',1);
  A('HPS',P.hpsTrip!=null && S.t-P.hpsTrip<30,'Unit 0: high-pressure switch trips',2);
  A('LPS',P.lpsLock,'Unit 0: low-pressure lockout',1);
  A('DEF-TO',P.defTO!=null && S.t-P.defTO<120,'Unit 0: defrost timeout, evaporator iced',2);
  A('PROBE',P.powered && P.fans && readSA(C)>P.ra+1,'Unit 0: probe error, supply air warmer than return air',2);
  A('CO2',P.cargo==='BANANA' && P.co2>1,'Unit 0: CO₂ above 1 %',2);
  const bad=P.units.filter(u=>u && Math.abs(u.ra-CARGO[u.cargo].sp)>1.5 && Math.abs(u.ra-u.sp)<1.5 && u.sp!==CARGO[u.cargo].sp);
  A('SP-BAY',P.units.some(u=>u && u.sp!==BAY[u.id][1]),'Bay: setpoints differ from the booking',1);
}
function tick(dt,C){ controller(dt,C); physics(dt,C); evalAlarms(C); }

/* ---------- RMS (HMI) ---------- */
function hmiPoll(C){
  const M=C.S.mitm, fake=C.attackOn('A2')||C.S.logicMod, sp=P.reg.SP;
  const real={sa:readSA(C), ra:P.ra, pulp:P.pulp, co2:P.co2, mode:!P.powered?'OFF':P.def.on?'DEFROST':P.comp?'COOLING':'IDLE'};
  const shown= fake? {sa:sp-0.4+0.1*Math.sin(C.S.t/3), ra:sp+0.3, pulp:sp+0.2, co2:P.co2, mode:'COOLING'} : real;
  P.hmi={ comm:P.powered, cargo:P.cargo, sp, sa:M?M.sa:shown.sa, ra:M?M.ra:shown.ra, pulp:M?M.pulp:shown.pulp, co2:shown.co2, mode:shown.mode,
    units:P.units.map(u=>u?{ra:M&&M.units?M.units[u.id]:u.ra, sp:u.sp}:null) };
}
function sample(){ const h=P.hmi; if(!h) return null; return {sa:h.comm?h.sa:null, ra:h.comm?h.ra:null, pulp:h.comm?h.pulp:null, sp:h.sp, co2:h.co2*10, truth:P.ra, log:P.ra}; }

/* ---------- scene ---------- */
const R={};
function tag(x,y,t,anchor){ return `<text class="sc-tag tl" x="${x}" y="${y}"${anchor?` style="text-anchor:${anchor}"`:''}>${t}</text>`; }
function disp(id,x,y,w,txt){ return `<rect class="sc-disp" x="${x}" y="${y}" width="${w}" height="17" rx="3"/><text class="sc-dtxt" id="${id}" x="${x+w/2}" y="${y+9}">${txt}</text>`; }
function inst(x,y){ return `<circle cx="${x}" cy="${y}" r="7" fill="#f3f5f7" stroke="#56626c" stroke-width="1.3"/><line x1="${x-7}" y1="${y}" x2="${x+7}" y2="${y}" stroke="#56626c"/>`; }
function tempColor(t){
  const stops=[[-30,[37,99,235]],[-10,[59,130,246]],[0,[14,165,233]],[8,[20,184,166]],[15,[132,204,22]],[25,[234,179,8]],[40,[220,38,38]]];
  if(t<=stops[0][0]) return `rgb(${stops[0][1]})`;
  for(let i=1;i<stops.length;i++){ if(t<=stops[i][0]){ const [a,ca]=stops[i-1],[b,cb]=stops[i],f=(t-a)/(b-a); return `rgb(${ca.map((c,j)=>Math.round(c+(cb[j]-c)*f)).join(',')})`; } }
  return `rgb(${stops[stops.length-1][1]})`;
}
function buildScene(C){
  const svg=C.$('#scene');
  const pallets=[]; for(let c=0;c<6;c++) for(let r=0;r<3;r++) pallets.push(`<rect class="rf-pal" x="${70+c*86}" y="${152+r*72}" width="78" height="64" rx="3"/>`);
  const bay=[]; for(let k=0;k<12;k++){ const col=k%4, row=Math.floor(k/4), x=812+col*94, y=56+row*62;
    bay.push(`<g class="dev" data-dev="U${k}" tabindex="0" role="button" aria-label="Reefer unit ${k}"><rect id="bu${k}" x="${x}" y="${y}" width="86" height="52" rx="3" fill="#3ddc84" stroke="${k===0?'#c98a12':'#2b343c'}" stroke-width="${k===0?3:1.2}"/>
      ${[1,2,3,4,5].map(j=>`<line x1="${x+j*14}" y1="${y+4}" x2="${x+j*14}" y2="${y+48}" stroke="#000" stroke-opacity=".12"/>`).join('')}
      <text class="sc-onbody" x="${x+43}" y="${y+18}" style="font-size:9px">U${k} · <tspan id="bc${k}">—</tspan></text><text class="sc-onbody" id="bt${k}" x="${x+43}" y="${y+36}" style="font-size:11px">—</text></g>`); }
  svg.innerHTML=`
  <defs>
    <linearGradient id="rfSteel" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f1f4f6"/><stop offset=".55" stop-color="#c4cdd5"/><stop offset="1" stop-color="#8f9ba7"/></linearGradient>
    <linearGradient id="rfBox" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#eef3f7"/><stop offset="1" stop-color="#d4dee6"/></linearGradient>
    <pattern id="rfCoil" width="6" height="8" patternUnits="userSpaceOnUse"><rect width="6" height="8" fill="#b9c4cd"/><line x1="0" y1="0" x2="0" y2="8" stroke="#6b7782" stroke-width="1.5"/></pattern>
    <marker id="rfArr" markerUnits="userSpaceOnUse" markerWidth="14" markerHeight="14" refX="10" refY="7" orient="auto"><path d="M0,0 L14,7 L0,14 Z" fill="context-stroke"/></marker>
  </defs>
  <rect class="sc-wall" x="0" y="0" width="1200" height="520"/>
  <text class="sc-name tl" x="16" y="20" style="text-anchor:start">UNIT 0 · 40 ft reefer container, side cutaway (door end left, machinery right)</text>
  <!-- container body -->
  <g class="dev" data-dev="BOX" tabindex="0" role="button" aria-label="Insulated container box">
    <rect x="30" y="100" width="580" height="300" rx="4" fill="url(#rfBox)" stroke="#56626c" stroke-width="3"/>
    <rect x="40" y="110" width="560" height="280" fill="none" stroke="#b7c3cc" stroke-width="6"/>
    <rect id="boxTint" x="46" y="116" width="548" height="268" fill="#2e7dd7" opacity=".1"/>
    <rect x="46" y="370" width="548" height="14" fill="url(#rfCoil)" opacity=".7"/>
    ${pallets.join('')}
    <text class="sc-name tl" x="320" y="398">T-BAR FLOOR · cold air rises through the cargo</text></g>
  <g class="dev" data-dev="DOOR" tabindex="0" role="button" aria-label="Doors and gaskets"><rect x="20" y="104" width="14" height="292" rx="3" fill="#8a96a2" stroke="#56626c"/><rect id="gasket" x="32" y="104" width="4" height="292" fill="#1b252f"/>${tag(26,420,'DOORS')}</g>
  <!-- air flow -->
  <path id="flowRet" d="M560,134 H120" class="rf-flow" stroke-dasharray="10 10" marker-end="url(#rfArr)"/>
  <path id="flowSup" d="M600,300 V376 H80" class="rf-flow" stroke-dasharray="10 10" marker-end="url(#rfArr)"/>
  ${[0,1,2,3,4,5].map(c=>`<path class="rf-up" d="M${109+c*86},366 V140" stroke-dasharray="6 12"/>`).join('')}
  <!-- machinery -->
  <rect x="610" y="100" width="160" height="300" rx="4" fill="url(#rfSteel)" stroke="#56626c" stroke-width="2"/>
  <g class="dev" data-dev="EVAP" tabindex="0" role="button" aria-label="Evaporator coil and fans">
    <rect x="618" y="120" width="40" height="150" fill="url(#rfCoil)" stroke="#56626c"/><rect id="iceFill" x="618" y="270" width="40" height="0" fill="#e8f6ff" opacity=".95"/>
    <circle cx="638" cy="290" r="12" fill="#dfe5ea" stroke="#56626c"/><g id="efan">${[0,1,2].map(k=>`<path d="M638,290 q6,-5 11,-1" stroke="#2b343c" stroke-width="2" fill="none" transform="rotate(${k*120} 638 290)"/>`).join('')}</g>
    ${tag(638,114,'EVAP')}</g>
  <g class="dev" data-dev="HTR" tabindex="0" role="button" aria-label="Defrost heater"><path id="htr" d="M622,262 h32" stroke="#56626c" stroke-width="3" stroke-dasharray="4 2"/>${tag(684,266,'HEATER','start')}</g>
  <g class="dev" data-dev="COMP" tabindex="0" role="button" aria-label="Compressor">
    <rect x="676" y="300" width="50" height="62" rx="12" fill="#2f4a63" stroke="#1b2a38"/><circle id="compLed" cx="701" cy="314" r="4" fill="#5a6470"/><text class="sc-light" x="701" y="344" style="font-size:9px">COMP</text></g>
  <g class="dev" data-dev="EEV" tabindex="0" role="button" aria-label="Electronic expansion valve"><path d="M666,190 l10,-6 v12 Z M686,190 l-10,-6 v12 Z" fill="#e3b341" stroke="#7a5d12"/>${tag(694,176,'EEV','start')}</g>
  <g class="dev" data-dev="COND" tabindex="0" role="button" aria-label="Condenser coil and fan">
    <rect x="732" y="120" width="30" height="170" fill="url(#rfCoil)" stroke="#56626c"/>
    <circle cx="747" cy="226" r="20" fill="#dfe5ea" stroke="#56626c" opacity=".9"/><g id="cfan">${[0,1,2,3].map(k=>`<path d="M747,226 q8,-7 16,-2" stroke="#2b343c" stroke-width="2.4" fill="none" transform="rotate(${k*90} 747 226)"/>`).join('')}</g>
    ${tag(747,114,'COND')}</g>
  <path id="refHot" d="M726,320 H740 V290" class="sc-pipe" style="stroke-width:4;stroke:#d9480f"/>
  <path id="refLiq" d="M747,120 V96 H676 V184" class="sc-pipe" style="stroke-width:4;stroke:#c98a12"/>
  <path id="refSuc" d="M658,200 H668 V330 H676" class="sc-pipe" style="stroke-width:4;stroke:#2e7dd7"/>
  <g class="dev" data-dev="SA" tabindex="0" role="button" aria-label="Supply air sensor">${inst(600,330)}${disp('dSA',548,344,58,'—')}${tag(577,340,'SA','end')}</g>
  <g class="dev" data-dev="RA" tabindex="0" role="button" aria-label="Return air sensor">${inst(600,150)}${disp('dRA',540,160,58,'—')}${tag(578,146,'RA','end')}</g>
  <g class="dev" data-dev="USDA" tabindex="0" role="button" aria-label="USDA pulp probes">${inst(195,232)}${disp('dPulp',160,250,70,'—')}${tag(232,228,'USDA pulp','start')}</g>
  <g class="dev" data-dev="CO2" tabindex="0" role="button" aria-label="CO2 sensor and fresh-air vent">${disp('dCo2',390,82,74,'CO₂ —')}<rect id="vent" x="470" y="84" width="40" height="12" rx="2" fill="#56626c"/>${tag(516,94,'VENT','start')}</g>
  <g class="dev" data-dev="CTRL" tabindex="0" role="button" aria-label="Unit controller RC-0">
    <rect x="782" y="120" width="0" height="0"/>
    <rect x="614" y="406" width="150" height="70" rx="5" fill="#2a3640" stroke="#56626c"/><rect x="622" y="414" width="134" height="34" rx="3" fill="#0d1a12"/>
    <text id="ctrl1" class="sg-lcd" x="689" y="428" style="font-size:11px">SP 13.3 · 13.0</text><text id="ctrl2" class="sg-lcd" x="689" y="442" style="font-size:9px">COOL</text>
    <circle id="modemLed" cx="626" cy="462" r="3.5" fill="#3ddc84"/><text class="sc-light" x="696" y="466" style="font-size:9px">CONTROLLER RC-0</text></g>
  <g class="dev" data-dev="PLUG" tabindex="0" role="button" aria-label="Power plug and power-line modem">
    <path id="cable" d="M770,380 C800,380 790,470 820,470" stroke="#2b343c" stroke-width="5" fill="none"/><rect x="814" y="458" width="26" height="24" rx="4" fill="#e3b341" stroke="#7a5d12"/>
    ${tag(846,474,'440 V plug + modem','start')}</g>
  ${disp('dDp',616,80,70,'— bar')}${tag(651,74,'discharge')}${disp('dPs',692,80,70,'— bar')}${tag(727,74,'suction')}
  ${disp('dAmb',30,62,110,'ambient 30 °C')}
  <g class="dev" data-dev="LOGGER" tabindex="0" role="button" aria-label="Independent temperature logger"><rect x="300" y="260" width="34" height="24" rx="4" fill="#e9d9a8" stroke="#8a6d12"/><circle id="logLed" cx="310" cy="272" r="3" fill="#5a6470"/>${tag(317,298,'LOGGER')}</g>
  <!-- bay and RMS -->
  <rect x="796" y="0" width="404" height="520" style="fill:var(--sc-rib)"/><line x1="796" y1="0" x2="796" y2="520" stroke="#56626c" stroke-width="2"/>
  <text class="sc-name tl" x="808" y="20" style="text-anchor:start">ON DECK · bay 14, reefer rows · as the RMS sees them</text>
  ${bay.join('')}
  <path d="M1000,252 V300" stroke="#2c6fb3" stroke-width="2.5" fill="none" stroke-dasharray="5 4"/><text class="sc-name tl" x="1006" y="282" style="text-anchor:start">power-line modems</text>
  <g class="dev" data-dev="RMS" tabindex="0" role="button" aria-label="Reefer monitoring system server">
    <rect x="812" y="306" width="186" height="96" rx="6" fill="#2a3640" stroke="#56626c"/><rect x="820" y="314" width="170" height="60" rx="3" fill="#0d1a12"/>
    <text id="rms1" class="sg-lcd" x="905" y="332" style="font-size:10px">RMS · 12 units</text><text id="rms2" class="sg-lcd" x="905" y="348" style="font-size:9px">0 alarms</text><text id="rms3" class="sg-lcd" x="905" y="364" style="font-size:9px">link OK</text>
    <text class="sc-light" x="905" y="392" style="font-size:9px">RMS SERVER · ${RMS_IP}</text></g>
  <g class="dev" data-dev="VSAT" tabindex="0" role="button" aria-label="VSAT link to shore">
    <rect x="1012" y="306" width="176" height="96" rx="6" fill="url(#rfSteel)" stroke="#6b7782"/><path d="M1060,372 a26,26 0 0 1 40,-36" stroke="#56626c" stroke-width="4" fill="none"/><line x1="1080" y1="352" x2="1104" y2="330" stroke="#56626c" stroke-width="2"/>
    <text class="sc-onbody" x="1140" y="344" style="font-size:9px">VSAT</text><text class="sc-onbody" x="1140" y="358" style="font-size:8px;font-weight:400">to shore RCM</text><text class="sc-onbody" x="1140" y="370" style="font-size:8px;font-weight:400">portal</text></g>
  <line x1="998" y1="354" x2="1012" y2="354" stroke="#2c6fb3" stroke-width="2.5"/>
  <text class="sc-name tl" x="812" y="428" style="text-anchor:start">Bay colours: green ok · amber off setpoint</text><text class="sc-name tl" x="812" y="444" style="text-anchor:start">red out of range or damaged · grey no comms</text>
  `;
  ['boxTint','flowRet','flowSup','iceFill','efan','cfan','htr','compLed','refHot','refLiq','refSuc','dSA','dRA','dPulp','dCo2','vent','ctrl1','ctrl2','modemLed','cable','dDp','dPs','dAmb','logLed','gasket','rms1','rms2','rms3'].forEach(id=>R[id]=C.$('#'+id,svg));
  R.up=[...svg.querySelectorAll('.rf-up')]; R.bu=[...Array(12)].map((_,k)=>C.$('#bu'+k,svg)); R.bt=[...Array(12)].map((_,k)=>C.$('#bt'+k,svg)); R.bc=[...Array(12)].map((_,k)=>C.$('#bc'+k,svg));
}
function renderScene(dt,C){
  P.ang.evap=(P.ang.evap+(P.fans?900:0)*dt/ (C.S.speed||1) )%360; P.ang.cond=(P.ang.cond+(P.comp&&!F(C,'F1')?900:0)*dt/(C.S.speed||1))%360; P.ang.flow=(P.ang.flow-(P.fans?40:0)*dt/(C.S.speed||1))%1000;
  R.efan.setAttribute('transform',`rotate(${P.ang.evap} 638 290)`); R.cfan.setAttribute('transform',`rotate(${P.ang.cond} 747 226)`);
  [R.flowRet,R.flowSup,...R.up].forEach(p=>{ p.style.strokeDashoffset=P.ang.flow; p.style.opacity=P.fans?0.85:0.15; });
  R.flowRet.style.stroke=tempColor(P.ra); R.flowSup.style.stroke=tempColor(P.sa); R.up.forEach(p=>p.style.stroke=tempColor((P.sa+P.ra)/2));
  R.boxTint.setAttribute('fill',tempColor(P.ra)); R.boxTint.setAttribute('opacity',0.16);
  R.iceFill.setAttribute('y',270-150*P.ice); R.iceFill.setAttribute('height',150*P.ice);
  R.htr.setAttribute('stroke',P.heater&&!F(C,'F3')?'#ff4d1a':P.heater?'#ffb020':'#56626c');
  R.compLed.setAttribute('fill',P.comp?'#3ddc84':(P.hpsOff>0||P.lpsLock)?'#ff4d4d':'#5a6470');
  const on=P.comp; R.refHot.style.opacity=on?1:0.35; R.refLiq.style.opacity=on?1:0.35; R.refSuc.style.opacity=on?1:0.35;
  R.vent.setAttribute('width',8+32*P.vent/100);
  R.modemLed.setAttribute('fill',P.powered?(Math.floor(C.S.t*2)%2?'#3ddc84':'#1e6b40'):'#5a6470');
  R.cable.setAttribute('d',P.powered?'M770,380 C800,380 790,470 820,470':'M770,380 C800,380 780,500 790,512');
  R.logLed.setAttribute('fill',C.S.defense.logger?'#3ddc84':'#5a6470');
  R.gasket.setAttribute('fill',F(C,'F6')?'#ff4d4d':'#1b252f');
}
function unitColor(k,C){
  const H=P.hmi; if(!H) return '#3ddc84';
  if(C.S.hmiStale) return '#8a96a2';
  if(k===0){ if(!H.comm) return '#8a96a2'; const c=CARGO[P.cargo]; if(H.pulp<c.lo||H.pulp>c.hi) return '#ef6b6b'; return Math.abs(H.ra-P.booked)>1.5||P.reg.SP!==P.booked?'#ffb020':'#3ddc84'; }
  const u=P.units[k], c=CARGO[u.cargo], h=H.units[k]; if(u.damaged || h.ra<c.lo || h.ra>c.hi) return '#ef6b6b'; return Math.abs(h.ra-BAY[k][1])>1.5||u.sp!==BAY[k][1]?'#ffb020':'#3ddc84';
}
function renderDisplays(C){
  const H=P.hmi||{}; const cg=CG();
  R.dSA.textContent=`${fx(readSA(C))} °C`; R.dRA.textContent=`${fx(P.ra)} °C`; R.dPulp.textContent=`${fx(P.pulp)} °C`;
  R.dCo2.textContent=`CO₂ ${fx(P.co2,2)} %`; R.dDp.textContent=`${fx(P.dp,1)} bar`; R.dPs.textContent=`${fx(P.ps,1)} bar`; R.dAmb.textContent=`ambient ${fx(P.amb,0)} °C`;
  const mod=C.S.logicMod;
  R.ctrl1.textContent= !P.powered? '' : `SP ${fx(P.reg.SP)} · ${fx(mod?P.reg.SP+0.2:ctrlTemp(C))}`;
  R.ctrl2.textContent= !P.powered? '' : mod? 'COOL' : P.def.on?'DEFROST':P.lpsLock?'AL LPS':P.hpsOff>0?'AL HPS':P.comp?'COOL':'IDLE';
  for(let k=0;k<12;k++){ R.bu[k].setAttribute('fill',unitColor(k,C));
    if(k===0){ R.bc[0].textContent=P.cargo==='BANANA'?'BAN':P.cargo==='TUNA'?'TUNA':'VAC'; R.bt[0].textContent=H.comm===false?'NO COMM':C.S.hmiStale?'stale':`${fx(H.ra)}°`; }
    else { const u=P.units[k]; R.bc[k].textContent=u.cargo==='BANANA'?'BAN':u.cargo==='TUNA'?'TUNA':'VAC'; R.bt[k].textContent=C.S.hmiStale?'stale':`${fx(H.units?H.units[k].ra:u.ra)}°`; } }
  const nAl=Object.values(C.S.alarms).filter(a=>a.active).length;
  R.rms1.textContent='RMS · 12 units'; R.rms2.textContent=`${nAl} alarm${nAl===1?'':'s'}`; R.rms3.textContent=C.S.dos?'MODEM LINK TIMEOUT':'link OK';
}

/* ---------- inspector ---------- */
function devInfo(id,C){
  const cg=CG();
  if(/^U\d+$/.test(id)){ const k=Number(id.slice(1)); if(k===0) return devInfo('CTRL',C);
    const u=P.units[k], c=CARGO[u.cargo];
    return {tag:`Unit ${k}`,name:c.name,lvl:'Level 1',addr:`192.168.60.${101+k} (power-line modem)`,rows:[['Setpoint',`${fx(u.sp)} °C (booked ${BAY[k][1]} °C)`],['Air',`${fx(u.ra)} °C`],['Pulp',`${fx(u.pulp)} °C`],['Tolerance',`${c.lo} … ${c.hi} °C`],['Cargo',u.damaged?`DAMAGED: ${u.damaged}`:'ok']],desc:'One of the other reefers in the bay. Its own controller holds the setpoint; the RMS only watches and sends commands.'}; }
  const D={
    BOX:{tag:'Container',name:'40 ft high-cube reefer',lvl:'Level 0',addr:'—',rows:[['Cargo',cg.name],['Return air (true)',`${fx(P.ra)} °C`],['Pulp (true)',`${fx(P.pulp)} °C`],['Out of tolerance',`${fx(P.exc,0)} min`],['Condition',P.damaged?`DAMAGED: ${P.damaged}`:'good']],desc:'Polyurethane foam walls slow heat getting in. Cold air from the evaporator is blown under the T-bar floor and rises through the cargo.'},
    DOOR:{tag:'Doors',name:'Rear doors and gaskets',lvl:'Level 0',addr:'—',rows:[['Gasket',F(C,'F6')?'DAMAGED':'ok']],desc:'A leaking gasket lets in warm humid air: more heat load and faster icing.'},
    EVAP:{tag:'Evaporator',name:'Evaporator coil and fans',lvl:'Level 0',addr:'—',rows:[['Coil',`${fx(P.coil)} °C`],['Ice',`${fx(P.ice*100,0)} %`],['Fans',P.fans?'running':'stopped']],desc:'Liquid refrigerant boils here and takes heat from the air. Below 0 °C moisture freezes on the fins and must be melted off by defrost.',actions:[{label:'Start manual defrost',fn:manualDefrost}]},
    HTR:{tag:'Defrost heater',name:'Electric heater rods',lvl:'Level 0',addr:'—',rows:[['State',P.heater?'ON':'off'],['Health',F(C,'F3')?'OPEN CIRCUIT':'ok']],desc:'Melts ice off the evaporator. Defrost ends when the coil passes 18 °C, or after 45 min with an alarm.'},
    COMP:{tag:'Compressor',name:'Scroll compressor',lvl:'Level 0',addr:'—',rows:[['State',P.comp?'running':'stopped'],['Capacity demand',`${fx(P.u*100,0)} %`],['HP switch',P.hpsOff>0?'TRIPPED':'ok'],['LP switch',P.lpsLock?'LOCKED OUT':'ok']],desc:'Compresses refrigerant vapour so it can reject its heat in the condenser.'},
    EEV:{tag:'EEV',name:'Electronic expansion valve',lvl:'Level 0',addr:'—',rows:[['Charge',`${fx(P.charge*100,0)} %`]],desc:'Meters liquid refrigerant into the evaporator.'},
    COND:{tag:'Condenser',name:'Air-cooled condenser and fan',lvl:'Level 0',addr:'—',rows:[['Fan',F(C,'F1')?'FAILED':P.comp?'running':'stopped'],['Discharge',`${fx(P.dp,1)} bar`],['Ambient',`${fx(P.amb,0)} °C`]],desc:'Rejects the heat to the outside air. In hot sun or with a dead fan, discharge pressure climbs and the high-pressure switch stops the compressor.'},
    SA:{tag:'SA',name:'Supply air sensor',lvl:'Level 0',addr:'IR 30001',rows:[['Reads',`${fx(readSA(C))} °C`],['True',`${fx(P.sa)} °C`]],desc:'Air leaving the evaporator. Chilled cargo is controlled on supply air so no air colder than the setpoint touches it.'},
    RA:{tag:'RA',name:'Return air sensor',lvl:'Level 0',addr:'IR 30002',rows:[['Reads',`${fx(P.ra)} °C`]],desc:'Air coming back from the cargo. Frozen cargo is controlled on return air.'},
    USDA:{tag:'USDA probes',name:'Pulp temperature probes',lvl:'Level 0',addr:'IR 30003',rows:[['Pulp',`${fx(P.pulp)} °C`]],desc:'Pushed into the fruit itself. Used for cold-treatment protocols and as evidence in claims.'},
    CO2:{tag:'CO₂ and vent',name:'Fresh-air exchange',lvl:'Level 0',addr:'IR 30004 · HR 40003',rows:[['CO₂',`${fx(P.co2,2)} %`],['Vent',`${P.vent} %`]],desc:'Bananas breathe: they use oxygen and give off CO₂ and ethylene. Fresh air keeps CO₂ low, but warm outside air adds heat.'},
    CTRL:{tag:'RC-0',name:'Unit 0 controller',lvl:'Level 1',addr:`${RC_IP} via power-line modem`,rows:[['Firmware',C.S.logicMod?'MODIFIED (signature mismatch)':'v4.10 (signed)'],['Setpoint',`${fx(P.reg.SP)} °C`],['Control probe',P.probe==='SA'?'supply air':'return air'],['Mode',!P.powered?'OFF':P.def.on?'defrost':P.comp?'cooling':'idle']],desc:'Runs the unit on its own: capacity control, defrost, alarms and the data log. The RMS reads it and can send setpoints.'},
    PLUG:{tag:'Plug and modem',name:'440 V supply and power-line modem',lvl:'Level 0',addr:'ISO 10368',rows:[['Power',P.powered?'connected':'UNPLUGGED']],desc:'Reefer data travels over the power cable to the RMS. When the plug is out, the RMS loses the unit: the alarm is the silence.',actions:[{label:'Plug in and reset socket breaker',fn:plugIn}]},
    LOGGER:{tag:'Logger',name:'Independent temperature logger',lvl:'Level 0',addr:'Battery, offline',rows:[['Fitted',C.S.defense.logger?'yes':'no (enable it under Defenses)'],['Logged max / min',`${fx(P.logMax)} / ${fx(P.logMin)} °C`]],desc:'A separate battery logger records the real air temperature. Nothing on the network can change it.'},
    RMS:{tag:'RMS',name:'Reefer monitoring system',lvl:'Level 2',addr:`${RMS_IP}`,rows:[['Link',C.S.dos?'TIMEOUT':'ok'],['Units online',`${P.powered?12:11} / 12`]],desc:'Collects temperatures and alarms from every reefer, logs them and forwards them to shore. It can also send setpoints.'},
    VSAT:{tag:'VSAT',name:'Satellite link to shore',lvl:'Level 4/5',addr:'—',rows:[['Shore portal','remote container management']],desc:'Shipping lines watch reefers from shore and can change settings remotely. A stolen portal login reaches every box on board.'},
  };
  return D[id];
}
function manualDefrost(C){ if(!P.powered) return; P.def.manual=true; C.event('OPER','Manual defrost requested at the unit'); }
function plugIn(C){ if(P.powered) return; C.setFault('F5',false); C.renderLab(); }

/* ---------- operator ---------- */
const $$s=s=>[...document.querySelectorAll(s)];
function buildOperator(C){
  const $=C.$;
  $$s('#cargoSeg button').forEach(b=>b.addEventListener('click',()=>{ P.cargo=b.dataset.v; const c=CG(); P.booked=c.sp; P.reg.SP=c.sp; P.exc=0; P.damaged=null; P.I=0;
    if(c.mode==='frozen'){ P.ra=-24; P.sa=-26; P.pulp=-24.5; P.probe='RA'; } else { P.ra=c.sp+0.5; P.sa=c.sp-0.4; P.pulp=c.sp+0.3; P.probe='SA'; }
    P.logMax=P.ra; P.logMin=P.ra; C.event('OPER',`Unit 0 loaded with ${c.name}, booked setpoint ${c.sp} °C`); C.syncOperator(); }));
  $('#sp').addEventListener('change',e=>{ const v=clamp(Number(e.target.value),-30,30); if(C.hmiWrite('SP',v)) P.reg.SP=v; C.syncOperator(); });
  $('#defInt').addEventListener('change',e=>{ const v=clamp(Math.round(Number(e.target.value)||6),3,24); if(C.hmiWrite('DEF_INT',v)) P.reg.DEF_INT=v; C.syncOperator(); });
  $$s('#probeSeg button').forEach(b=>b.addEventListener('click',()=>{ P.probe=b.dataset.v; if(P.probe==='RA' && F(C,'F4')) C.flag('switched-probe'); C.event('OPER',`Unit 0 control probe: ${P.probe==='SA'?'supply air':'return air'} (set at the unit)`); C.syncOperator(); }));
  const v=$('#vent'); v.addEventListener('input',()=>{ P.vent=Number(v.value); $('#ventVal').textContent=v.value; });
  const a=$('#amb'); a.addEventListener('input',()=>{ P.amb=Number(a.value); $('#ambVal').textContent=a.value; });
  $('#btnDefrost').addEventListener('click',()=>manualDefrost(C));
  $('#btnPlug').addEventListener('click',()=>plugIn(C));
  $('#btnResend').addEventListener('click',()=>{ if(!C.hmiOnline('SP resend')) return; P.units.forEach(u=>{ if(u) u.sp=BAY[u.id][1]; }); P.reg.SP=P.booked; C.logModbus(RMS_IP,'FC06','SP (all units)','booked','OK · RMS write','legit'); C.event('OPER','Booked setpoints re-sent to all 12 units'); C.flag('resent'); C.syncOperator(); });
}
function syncOperator(C){
  const $=C.$;
  $$s('#cargoSeg button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.cargo)));
  if(document.activeElement!==$('#sp')) $('#sp').value=P.reg.SP;
  $('#defInt').value=P.reg.DEF_INT;
  $$s('#probeSeg button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.probe)));
  $('#vent').value=P.vent; $('#ventVal').textContent=P.vent; $('#amb').value=P.amb; $('#ambVal').textContent=P.amb;
  $('#btnPlug').disabled=P.powered;
}
let lastSig='';
function renderUI(C){
  renderDisplays(C);
  const sig=[P.cargo,P.reg.SP,P.reg.DEF_INT,P.probe,P.powered].join('|'); if(sig!==lastSig){ lastSig=sig; C.syncOperator(); }
  const H=P.hmi; if(!H) return; const st=C.stale(), ro=C.ro, cg=CG();
  const nc=!H.comm, v=x=>nc?'NO COMM':`${fx(x)} °C`;
  const offBay=P.units.filter(u=>u && u.sp!==BAY[u.id][1]).length;
  C.$('#hmiStrip').innerHTML=ro('Unit 0 cargo',cg.name,st)+ro('Setpoint',`${fx(H.sp)} °C`,(H.sp!==P.booked?'bad':'')+st)
    +ro('Supply air',v(H.sa),(nc?'bad':'')+st)+ro('Return air',v(H.ra),(nc?'bad':Math.abs(H.ra-H.sp)>1.5?'warn':'')+st)+ro('USDA pulp',v(H.pulp),(nc?'bad':(H.pulp<cg.lo||H.pulp>cg.hi)?'bad':'')+st)
    +ro('CO₂',nc?'—':`${fx(H.co2,2)} %`,(H.co2>1&&P.cargo==='BANANA'?'warn':'')+st)+ro('Unit 0 mode',nc?'NO COMM':H.mode,(nc?'bad':'')+st)
    +ro('Bay setpoints',offBay?`${offBay} unit${offBay===1?'':'s'} changed`:'all as booked',(offBay?'bad':'ok')+st);
  const dmg=P.units.filter(u=>u&&u.damaged).length+(P.damaged?1:0);
  C.$('#outcomes').innerHTML=ro('Unit 0 air (true)',`${fx(P.ra)} °C`,Math.abs(P.ra-P.booked)>1.5?'warn':'ok')+ro('Unit 0 pulp (true)',`${fx(P.pulp)} °C`,(P.pulp<cg.lo||P.pulp>cg.hi)?'bad':'ok')
    +ro('Out of tolerance',`${fx(P.exc,0)} min`,P.exc>0?'warn':'')+ro('Unit 0 cargo',P.damaged?'DAMAGED':'good',P.damaged?'bad':'ok')
    +ro('Units damaged (bay)',String(dmg),dmg?'bad':'')+ro('Evaporator ice',`${fx(P.ice*100,0)} %`,P.ice>0.4?'warn':'')
    +ro('Logger max / min',C.S.defense.logger?`${fx(P.logMax)} / ${fx(P.logMin)} °C`:'not fitted')+ro('Defrosts done',String(P.defCount));
  let msg;
  if(!P.powered) msg='Unit 0 has NO POWER and the RMS has lost it. Plug it in before the cargo warms.';
  else if(P.damaged) msg=`Unit 0 cargo damaged: ${P.damaged}.`;
  else msg=`Unit 0 · ${cg.name} · SP ${fx(P.reg.SP)} °C · air ${fx(P.ra)} °C · pulp ${fx(P.pulp)} °C · ${P.def.on?'defrosting':P.comp?`cooling ${fx(P.u*100,0)} %`:'idle'} · ambient ${P.amb} °C`;
  if(C.S.dos) msg+=' · RMS link lost.';
  C.$('#statusMsg').textContent=msg; C.$('#statusMsg').classList.toggle('trip',!P.powered||!!P.damaged);
}

/* ---------- ladder & I/O ---------- */
const {NO,NC,CMP,TON,OR}={NO:(l,k,o)=>Object.assign({t:'NO',l,k},o),NC:(l,k,o)=>Object.assign({t:'NC',l,k},o),CMP:(l,k,o)=>Object.assign({t:'CMP',l,k},o),TON:(l,k,o)=>Object.assign({t:'TON',l,k},o),OR:items=>({t:'OR',items})};
const RUNGS=[
  {c:'Compressor: power, enabled, no defrost, pressure switches healthy, cooling demand', e:[NO('POWER','power'),NO('COMP_EN','compEn'),NC('DEFROST','defrost'),NC('HP SWITCH','hpsLock'),NC('LP LOCKOUT','lps'),NO('DEMAND','demand')], coil:'COMPRESSOR'},
  {c:'Defrost start: interval elapsed or manual request', e:[NO('POWER','power'),CMP('TIME ≥ DEF_INT or MANUAL','defDue')], coil:'DEFROST (L)'},
  {c:'Defrost heater: only during defrost', mod:true, e:[NO('DEFROST','defrost',{byp:true})], coil:'HEATER'},
  {c:'Evaporator fans: off during defrost so heat stays on the coil', e:[NO('POWER','power'),NC('DEFROST','defrost')], coil:'EVAP FANS'},
  {c:'High-pressure switch: stop compressor above 25 bar for 5 min', e:[CMP('DISCHARGE > 25 bar','hps')], coil:'HP LOCK 5 min'},
  {c:'Temperature alarm: air more than 3 °C from setpoint', mod:true, e:[CMP('|AIR − SP| > 3 °C','alTemp',{byp:true})], coil:'ALARM TEMP'},
];
function lget(k){ return P.L[k]; }
function ioRows(C){
  const on=v=>v?'1 (ON)':'0';
  return [
    ['00001','COMP_EN','Coil (RW)',on(P.compEn),'Compressor enable'],['00002','DEFROST','Coil (RW)',on(P.def.on),'Defrost request / active'],['00003','PROBE_RA','Coil (RW)',on(P.probe==='RA'),'Control on return air'],
    ['10001','COMPRESSOR','Discrete input',on(P.comp),'Compressor running'],['10002','HEATER','Discrete input',on(P.heater),'Defrost heater'],['10003','HP SWITCH','Discrete input',on(P.hpsOff>0),'High pressure'],
    ['30001','SA','Input register',`${fx(readSA(C))} °C`,'Supply air'],['30002','RA','Input register',`${fx(P.ra)} °C`,'Return air'],['30003','USDA','Input register',`${fx(P.pulp)} °C`,'Pulp'],
    ['30004','CO2','Input register',`${fx(P.co2,2)} %`,'CO₂'],['30005','PD','Input register',`${fx(P.dp,1)} bar`,'Discharge pressure'],['30006','PS','Input register',`${fx(P.ps,1)} bar`,'Suction pressure'],
    ['40003','VENT','Holding register (RW)',`${P.vent} %`,'Fresh-air vent'],
  ];
}

/* ---------- attacks ---------- */
const EVIL={BANANA:4, TUNA:-5, VACCINE:-10};
function onAttack(id,insider,C){
  if(id==='A1'){
    if(C.sendFrame({fc:'FC06',tgt:'SP unit 0',reg:'SP',val:EVIL[P.cargo],sp:true,idsMsg:'mass FC06 setpoint writes from {src}'},{insider})) P.reg.SP=EVIL[P.cargo];
    let n=0; P.units.forEach(u=>{ if(u && C.sendFrame({fc:'FC06',tgt:`SP unit ${u.id}`,val:EVIL[u.cargo],sp:true,book:BAY[u.id][1]},{insider,log:false})){ u.sp=EVIL[u.cargo]; n++; } });
    C.logModbus(insider?ORIGINS.vendor.ip:ORIGINS[C.S.origin].ip,'FC06','SP units 1–11','cargo-specific',n?`ACCEPTED on ${n} units`:'BLOCKED on all units',n?'ok':'block');
    C.syncOperator();
  }
  if(id==='A2'){ const ok=C.sendFrame({fc:'FC05',tgt:'COMP_EN unit 0',val:0},{insider}); if(ok){ P.compEn=false; C.sendFrame({fc:'FC16',tgt:'RMS records unit 0',val:'rewritten',dest:'RMS'},{insider}); } return ok; }
  return true;
}
function extraBlock(fr,origin){
  const D=C.S.defense;
  if(origin==='vendor' && D.mfa) return 'Shore portal: second factor required';
  if(fr.kind==='prog' && D.sign) return 'Firmware signature invalid: update refused';
  if(fr.sp && D.lock){ const booked=fr.book!=null?fr.book:P.booked; if(Math.abs(fr.val-booked)>0.5) return `Booking lock: setpoint must be ${booked} °C`; }
  return null;
}
function clearAttack(id){ if(id==='A2'){ P.compEn=true; } if(id==='A1'){ P.reg.SP=P.booked; P.units.forEach(u=>{ if(u) u.sp=BAY[u.id][1]; }); } }
function onRestore(){ P.reg.SP=P.booked; P.reg.DEF_INT=6; P.compEn=true; }

/* ---------- content ---------- */
const CHECKS=[
  {id:'c1a', lab:'Lab 1', text:'Bananas held within 0.5 °C pulp for 30 min', test:f=>f.steady},
  {id:'c1b', lab:'Lab 1', text:'CO₂ kept below 0.8 % with the vent open for 20 min', test:f=>f['co2-ok']},
  {id:'c2a', lab:'Lab 2', text:'A defrost cycle completed', test:f=>f.defrost},
  {id:'c2b', lab:'Lab 2', text:'Defrost timeout alarm on an iced evaporator', test:f=>f['alm:DEF-TO']},
  {id:'c3a', lab:'Lab 3', text:'High-pressure switch trips seen', test:f=>f['alm:HPS']},
  {id:'c3b', lab:'Lab 3', text:'Low-pressure lockout from a refrigerant leak', test:f=>f['alm:LPS']},
  {id:'c4a', lab:'Lab 4', text:'Probe error alarm raised', test:f=>f['alm:PROBE']},
  {id:'c4b', lab:'Lab 4', text:'Switched control to the return air probe', test:f=>f['switched-probe']},
  {id:'c5a', lab:'Lab 5', text:'RMS lost an unplugged reefer', test:f=>f['alm:COMM-0']},
  {id:'c5b', lab:'Lab 5', text:'Plugged it back in before the cargo was damaged', test:f=>f['power-restored']},
  {id:'c6a', lab:'Lab 6', text:'An attack was accepted', test:f=>f['attack-landed']},
  {id:'c6b', lab:'Lab 6', text:'An attack was blocked by a defense', test:f=>f['attack-blocked']},
  {id:'c6c', lab:'Lab 6', text:'Controller restored or setpoints re-sent', test:f=>f.restored||f.resent},
  {id:'c6d', lab:'Lab 6', text:'The independent logger caught what the RMS hid', test:f=>f['logger-caught']},
  {id:'c7a', lab:'Lab 7', text:'Mystery fault diagnosed', test:f=>f['mystery-solved']},
];
const QUIZ=[
  {q:'Why is chilled cargo such as bananas controlled on supply air?', options:['It is cheaper','So no air colder than the setpoint ever reaches the fruit','Return air sensors are unreliable','For defrost'], answer:1, why:'Supply air control protects sensitive fruit from chilling injury.'},
  {q:'Why is frozen cargo controlled on return air?', options:['To save power','The return air shows the warmest the cargo makes the air; frozen cargo is not hurt by very cold supply air','Supply air sensors freeze','By law'], answer:1, why:'For frozen goods the risk is warming, so the controller watches the air that has passed the cargo.'},
  {q:'Why do bananas need fresh-air ventilation?', options:['To cool them','They respire, so CO₂ and ethylene build up without fresh air','To dry them','They do not'], answer:1, why:'Too much CO₂ or ethylene damages or ripens the fruit. The vent trades a little heat for fresh air.'},
  {q:'What does defrost do and why is it needed?', options:['Warms the cargo','Melts ice off the evaporator so air can flow and heat can transfer','Cleans the condenser','Resets alarms'], answer:1, why:'Ice insulates the coil and blocks airflow. Defrost heats the coil with the fans off.'},
  {q:'Discharge pressure keeps hitting the high-pressure switch on a hot day. What do you check first?', options:['Evaporator ice','Condenser fan and condenser coil cleanliness','USDA probes','Door gasket'], answer:1, why:'The condenser rejects the heat. A dead fan or blocked coil sends discharge pressure up.'},
  {q:'Suction pressure is low and capacity is falling slowly over days. Most likely?', options:['Too much refrigerant','A refrigerant leak','Bad CO₂ sensor','Power loss'], answer:1, why:'A slow leak starves the evaporator. The low-pressure switch eventually locks the compressor out.'},
  {q:'Supply air reads warmer than return air. What does it suggest?', options:['Normal cooling','A sensor fault: supply air should be colder than return air when cooling','Defrost','High ambient'], answer:1, why:'Physics says air leaving the evaporator is colder. Disagreement points to a probe error.'},
  {q:'How does the RMS usually talk to reefers on deck?', options:['Bluetooth','Power-line modems over the reefer supply cable (ISO 10368), or wireless','Paper logs','Satellite directly'], answer:1, why:'So an unplugged reefer goes silent. Losing communication is itself an alarm.'},
  {q:'Why is the remote setpoint change attack so damaging?', options:['It is not','One command can ruin every reefer on board, each in its own way: chilling, thawing, freezing','It turns off the ship','It only affects one box'], answer:1, why:'Mass remote control is convenient and dangerous. Booking locks and strong authentication limit it.'},
  {q:'Which defense stops a stolen shore-portal password?', options:['Segmentation','Multi-factor login on the portal','Signed firmware','Defrost'], answer:1, why:'The attacker comes through the legitimate VSAT path, so a firewall between crew Wi-Fi and OT does not help.'},
  {q:'The RMS shows unit 0 at setpoint, but the independent logger shows +9 °C. Which do you trust?', options:['The RMS','The independent logger, then check the box itself','Neither','The shore portal'], answer:1, why:'The logger is outside the controller and the network, so an attacker or a faulty controller cannot rewrite it.'},
  {q:'During a DoS on the RMS network, what happens to the cargo?', options:['It is ruined at once','Usually nothing: each controller runs on its own, but nobody can see problems until the link returns','The reefers stop','Defrost starts'], answer:1, why:'Visibility is lost, not control. Crew rounds with eyes on the units cover the gap.'},
];
const GLOSSARY=[
  ['Reefer','Refrigerated container','An insulated box with its own refrigeration unit and controller.'],
  ['Supply air','Air leaving the evaporator','Coldest air in the box. Used to control chilled cargo.'],
  ['Return air','Air coming back from the cargo','Used to control frozen cargo.'],
  ['USDA probe','Pulp temperature probe','Pushed into the cargo, used for cold treatment and claims.'],
  ['Evaporator','Cold coil inside the box','Refrigerant boils here and absorbs heat.'],
  ['Condenser','Hot coil outside','Rejects heat to the ambient air.'],
  ['Compressor','Refrigerant pump','Raises pressure so heat can be rejected.'],
  ['Expansion valve','Meters liquid refrigerant','Drops pressure so the refrigerant can boil cold.'],
  ['Defrost','Melting ice off the evaporator','Heater on, fans off, until the coil is warm.'],
  ['High-pressure switch','Compressor protection','Stops the compressor when discharge pressure is too high.'],
  ['Low-pressure switch','Protection against loss of charge','Locks out the compressor when suction pressure is too low.'],
  ['Chilling injury','Cold damage to tropical fruit','Bananas below about 12 °C turn grey and will not ripen.'],
  ['Respiration','Fruit breathing','Produces heat, CO₂ and ethylene.'],
  ['Fresh-air vent','Air exchange','Removes CO₂ and ethylene at the cost of some heat load.'],
  ['PTI','Pre-trip inspection','A full functional test before the reefer is loaded.'],
  ['RMS','Reefer monitoring system','Collects data from all reefers on board and alarms the crew.'],
  ['Power-line modem','Data over the supply cable','ISO 10368 lets reefers report without extra wiring.'],
  ['RCM','Remote container management','Shore systems that watch and control reefers worldwide.'],
  ['Booking lock','Setpoint tied to the booking','Rejects remote setpoints that do not match the shipper’s instructions.'],
  ['Independent logger','Battery temperature recorder','Evidence that does not depend on the controller or network.'],
];

const C=Console.create({
  key:'mlabs-reefer-v1', fileStem:'reefer-monitoring', startMin:6*60, plcName:'RC-0', plcIp:RC_IP, hmiIp:RMS_IP, hmiName:'RMS', origins:ORIGINS, vendorLabel:'Shore portal (VSAT)', trendNote:'RMS historian, last 2 hours. These values come through the reefer monitoring system.',
  sp:SP, spValue:k=>P.reg[k], faults:FAULTS, attacks:ATTACKS, defenses:DEFENSES, mysteryPool:['F1','F2','F3','F4','F6','A2','A5'],
  otZone:'REEFER NETWORK (L1–2)', otNodes:[{label:'RMS server',ip:RMS_IP,origin:'hmi'},{label:'Reefer modems',ip:'192.168.60.0/24'},{label:'Controller RC-0',ip:RC_IP}],
  itNodes:[{label:'Shore RCM · VSAT',ip:'203.0.113.50',origin:'vendor'},{label:'Crew Wi-Fi laptop',ip:'10.20.0.66',origin:'crew'},{label:"Officers' PCs",ip:'10.20.0.0/24'}],
  checks:CHECKS, quiz:QUIZ, glossary:GLOSSARY, firstSelect:'BOX',
  ladder:{rungs:RUNGS, get:lget}, ioRows, logTitle:'Event log and reefer log', attackTitle:'Cyber attacks on the reefer network', trafficTitle:'Traffic to the reefers (writes and attacks)',
  ioNote:`Live values read from controller RC-0 through the RMS (${RMS_IP}). Anyone who can reach the reefer network or the shore portal can write setpoints.`,
  trends:[
    {title:'Unit 0 as the RMS sees it (°C)', lo:()=>P.booked-8, hi:()=>P.booked+8, series:[{label:'Supply air',color:'#2e7dd7',get:p=>p.sa},{label:'Return air',color:'#d64545',get:p=>p.ra},{label:'Pulp',color:'#2e9e5b',get:p=>p.pulp},{label:'Setpoint',color:'#c98a12',get:p=>p.sp}]},
    {title:'Unit 0 true air (°C)', lo:()=>P.booked-8, hi:()=>P.booked+8, series:[{label:'True return air',color:'#d64545',get:p=>p.truth},{label:'Booked setpoint',color:'#2e9e5b',limit:()=>P.booked}]},
    {title:'CO₂ (% × 10)', lo:0, hi:15, series:[{label:'CO₂ × 10',color:'#a855f7',get:p=>p.co2},{label:'1 % limit',color:'#d64545',limit:10}]},
  ],
  reset, tick, hmiPoll, hmiSnapshot:()=>P.hmi?{sa:P.hmi.sa, ra:P.hmi.ra, pulp:P.hmi.pulp, units:P.hmi.units.map(u=>u?u.ra:null)}:{}, sample,
  buildScene, renderScene, renderUI, devInfo, buildOperator, syncOperator,
  onAttack, onStopAttack:id=>{ if(id==='A2'){ /* records stay falsified until restore */ P.compEn=true; } }, reevaluate:()=>true, extraBlock, clearAttack, onRestore,
  onFault:(id,on,C)=>{ if(id==='F5'){ P.powered=!on; if(on){ P.unplugT=C.S.t; C.event('FIELD','Unit 0 lost power'); } else { C.event('OPER','Unit 0 plugged in and socket breaker reset'); if(!P.damaged) C.flag('power-restored'); } }
    if(id==='F2' && !on){ P.charge=1; P.lpsLock=false; }
    if(id==='F3' && on) P.ice=Math.max(P.ice,0.3); },
  resetMsg:'Plant reset: unit 0 loaded with bananas at 13.3 °C, 11 other reefers in the bay',
  tryIt:{
    box:C=>{ C.select('BOX'); },
    air:C=>{ C.select('SA'); C.showTab('tab-trends'); },
    cycle:C=>{ C.select('COMP'); },
    defrost:C=>{ C.select('EVAP'); },
    rms:C=>{ C.select('RMS'); },
    cyber:C=>{ C.showTab('tab-lab'); },
  },
});
document.addEventListener('DOMContentLoaded',()=>C.start());
})();
