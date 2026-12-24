/* Lab 03 — Engine Cooling Systems: central cooling plant model, PLC, scene and lab content */
(function(){
'use strict';
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const PLC_IP='192.168.30.10', HMI_IP='192.168.30.20';

const SP={
  SP_LT:{hr:40001, def:36, min:32, max:40, unit:'°C', desc:'LT supply temperature setpoint (TCV-201)'},
  SP_JW:{hr:40002, def:85, min:78, max:90, unit:'°C', desc:'Jacket-water outlet setpoint (TCV-301)'},
  SP_SLD:{hr:40003, def:90, min:88, max:93, unit:'°C', desc:'JW high temperature: engine slowdown'},
  SP_SHD:{hr:40004, def:95, min:93, max:98, unit:'°C', desc:'JW high-high temperature: engine shutdown'},
  LOAD:{hr:40005, def:85, min:0, max:100, unit:'%', desc:'Engine load order'},
};
const FAULTS=[
  {id:'F1', name:'Sea strainer ST-101 clogging', desc:'Jellyfish and weed build up in the strainer basket. Seawater flow falls over time.'},
  {id:'F2', name:'Central cooler fouling', desc:'Marine growth and scale on the plates cut the cooler’s heat transfer by 75 %.'},
  {id:'F3', name:'TCV-301 actuator seized', desc:'The JW three-way valve stops moving and stays where it is.'},
  {id:'F4', name:'JW pump P-301A motor trip', desc:'The duty jacket-water pump trips on motor overload.'},
  {id:'F5', name:'Jacket-water leak', desc:'A leaking cylinder liner O-ring drains the expansion tank.'},
  {id:'F6', name:'TT-301 reads 8 °C low', desc:'The JW outlet sensor drifts. The PLC controls and protects on a wrong value.'},
  {id:'F7', name:'Standby SW pump P-101B fails to start', desc:'A hidden failure: the standby pump does nothing when it is called.'},
];
const ATTACKS=[
  {id:'A1', name:'Cook the engine', desc:'FC06 writes SP_JW = 97 °C, SP_SLD = 105 °C and SP_SHD = 110 °C. The engine runs hot with no slowdown or shutdown.'},
  {id:'A2', name:'Kill the seawater', desc:'FC05 writes STBY_AUTO = 0, then stops duty SW pump P-101A. No standby pump comes to the rescue.'},
  {id:'A3', name:'Spoof the HMI (man-in-the-middle)', desc:'ARP poisoning freezes the temperatures shown on the engine-control-room HMI.', kind:'mitm'},
  {id:'A4', name:'Flood Modbus/TCP (denial of service)', desc:'Thousands of FC03 reads per second. The HMI times out and cannot send commands.', kind:'dos'},
  {id:'A5', name:'Malicious PLC program download', desc:'New logic removes the JW slowdown and shutdown rungs.', kind:'prog'},
];
const DEFENSES=[
  {id:'seg',   name:'Network segmentation', desc:'Firewall blocks the business and crew network from routing to OT.'},
  {id:'allow', name:'Modbus allowlist', desc:'Only the HMI and the engineering workstation may talk to PLC-1.'},
  {id:'range', name:'PLC range checks and write-protected safety config', desc:'Rejects out-of-range setpoints and network writes to protection settings.'},
  {id:'key',   name:'PLC key switch in RUN', desc:'Program downloads are refused unless the key is turned to PROG.'},
  {id:'ids',   name:'OT intrusion detection (IDS)', desc:'Alarms on unknown hosts, downloads, floods and abnormal writes it can see.'},
  {id:'ess',   name:'Independent engine safety system', desc:'Hardwired shutdown on its own sensor TT-305 at 95 °C, outside the PLC, as class rules require.'},
];

/* ---------- plant ---------- */
let P;
function reset(C){
  P={ sea:18, clog:0, foul:1, lt:36, ht:70, x:0.5, y:0.4, xI:0, yI:0, xCmd:0.5, yCmd:0.4, tank:80,
    cw:false, eng:false, load:0, rpm:0, order:85, estop:false, pb:{start:false,stop:false,reset:false}, pbT:{start:-9,stop:-9,reset:-9},
    sw:{A:{run:false,trip:false}, B:{run:false,trip:false}}, jw:{A:{run:false,trip:false}, B:{run:false,trip:false}},
    swDuty:'A', jwDuty:'A', stbyAuto:true, swLowT:0, jwLowT:0, swCallT:-1,
    sld:false, shd:false, essTrip:false, ctrlSensor:'TT-301',
    reg:Object.fromEntries(Object.entries(SP).map(([k,d])=>[k,d.def])),
    tot:{maxJw:70, over90:0, damage:0, slowdowns:0, shutdowns:0, lostProp:0, inBand:0, inBandLt:0},
    L:{}, hmi:null, ang:{sw:0, lt:0, jw:0, fly:0, tc:0, flow:0} };
  P.reg.LOAD=85; P.order=85;
}
const F=(C,id)=>C.fault(id);
function swFlow(){ let f=0; ['A','B'].forEach(k=>{ if(P.sw[k].run) f+= f>0?0.35:1; }); return f*(1-P.clog*0.85); }
function jwFlow(){ const r=P.jw.A.run||P.jw.B.run; if(!r) return 0; return P.tank<10? 0.35 : 1; }
function meas(C){
  const ht=P.ht+(F(C,'F6')?-8:0);
  return { tt101:P.sea, tt201:P.lt, tt301:ht, tt305:P.ht, tt302:P.ht-(P.eng?(0.06+0.94*P.load):0)/(0.12*Math.max(jwFlow(),0.1)),
    pt101: swFlow()>0? 2.3*(1-P.clog*0.6)*Math.min(1,swFlow()+0.2) : 0.3,
    dpt101: (P.sw.A.run||P.sw.B.run)? 0.1+0.9*P.clog : 0, pt301: jwFlow()>0? 3.0*(P.tank<10?0.45:1) : 0.4,
    lt301:P.tank };
}
function ctrlTemp(C,m){ return P.ctrlSensor==='TT-305'? m.tt305 : m.tt301; }

function plcScan(dt,C){
  const S=C.S, R=P.reg, L={}, m=meas(C), mod=S.logicMod, now=S.t;
  if(P.pb.reset){
    if(P.estop) C.event('PLC','RESET refused: E-stop still pressed');
    else if(ctrlTemp(C,m)>=R.SP_SLD-3 && (P.sld||P.shd)) C.event('PLC',`RESET refused: JW still ${fx(ctrlTemp(C,m))} °C`);
    else { if(P.sld||P.shd||P.essTrip) C.event('PLC','Slowdown / shutdown reset'); P.sld=false; P.shd=false; P.essTrip=false;
      ['sw','jw'].forEach(s=>['A','B'].forEach(k=>P[s][k].trip=false)); }
  }
  L.cw=P.cw && !P.estop; L.stbyAuto=P.stbyAuto;
  // SW pumps (duty/standby)
  const sd=P.swDuty, ss=sd==='A'?'B':'A';
  P.sw[sd].cmd=L.cw && !P.sw[sd].trip;
  L.swLow=m.pt101<1.2 && L.cw; P.swLowT= L.swLow? P.swLowT+dt : 0; L.swLowTon=P.swLowT>=3;
  if(L.swLowTon && P.stbyAuto && !P.sw[ss].cmd){ P.sw[ss].cmd=true; P.swCallT=now; C.event('PLC',`SW pressure low: standby pump P-101${ss} started`); C.flag('sw-standby'); }
  if(!L.cw) P.sw[ss].cmd=false;
  L.swStby=!!P.sw[ss].cmd;
  // JW pumps (duty/standby)
  const jd=P.jwDuty, js=jd==='A'?'B':'A';
  P.jw[jd].cmd=L.cw && !P.jw[jd].trip;
  L.jwLow=m.pt301<1.5 && L.cw; P.jwLowT= L.jwLow? P.jwLowT+dt : 0; L.jwLowTon=P.jwLowT>=3;
  if(L.jwLowTon && P.stbyAuto && !P.jw[js].cmd){ P.jw[js].cmd=true; C.event('PLC',`JW pressure low: standby pump P-301${js} started`); C.flag('jw-standby'); }
  if(!L.cw) P.jw[js].cmd=false;
  L.jwStby=!!P.jw[js].cmd;
  L.ltPump=L.cw;
  // PID valves
  const tLt=m.tt201, tJw=ctrlTemp(C,m);
  if(L.cw){
    // PI with conditional integration (no windup while the valve is pinned)
    const pi=(e,I,kp,ki)=>{ const raw=0.45+kp*e+I; const sat=(raw>=1&&e>0)||(raw<=0&&e<0); const nI=sat?I:clamp(I+ki*e*dt,-0.45,0.55); return [clamp(0.45+kp*e+nI,0,1),nI]; };
    [P.xCmd,P.xI]=pi(tLt-R.SP_LT,P.xI,0.09,0.02);
    [P.yCmd,P.yI]=pi(tJw-R.SP_JW,P.yI,0.07,0.015);
  }
  L.pidLt=L.cw; L.pidJw=L.cw;
  // protection
  L.sldHi=tJw>=R.SP_SLD && P.eng; L.shdHi=tJw>=R.SP_SHD && P.eng;
  if(L.sldHi && !mod && !P.sld){ P.sld=true; P.tot.slowdowns++; C.flag('slowdown'); C.event('TRIP',`JW ${fx(tJw)} °C ≥ SP_SLD ${R.SP_SLD} °C: ENGINE SLOWDOWN to 40 % load`); }
  if(L.shdHi && !mod && !P.shd){ P.shd=true; C.flag('shutdown'); C.event('TRIP',`JW ${fx(tJw)} °C ≥ SP_SHD ${R.SP_SHD} °C: ENGINE SHUTDOWN`); }
  L.sld=P.sld; L.shd=P.shd||P.essTrip;
  // engine
  L.jwRun=P.jw.A.run||P.jw.B.run; L.swOk=swFlow()>0.2; L.warm=tJw>=50; L.estop=P.estop;
  L.permit=!P.estop && !L.shd && L.jwRun && L.swOk && L.warm;
  if(P.eng && P.jwLowT>=12 && !mod && !P.shd){ P.shd=true; L.shd=true; C.flag('shutdown'); C.event('TRIP','JW pressure low for 12 s: ENGINE SHUTDOWN'); }
  L.runOk=!P.estop && !L.shd;
  L.startPb=now-P.pbT.start<0.6; L.stopPb=now-P.pbT.stop<0.6; L.resetPb=now-P.pbT.reset<0.6;
  if(P.pb.start){
    if(!L.permit) C.event('PLC',`START refused: ${P.estop?'E-stop pressed':L.shd?'shutdown latched, press RESET':!L.jwRun?'no JW pump running':!L.swOk?'no seawater flow':'jacket water too cold (preheat to 50 °C)'}`);
    else if(!P.eng){ P.eng=true; C.event('PLC','Main engine started'); }
  }
  if(P.pb.stop && P.eng){ P.eng=false; C.event('PLC','Main engine stopped by operator'); }
  if(P.eng && !L.runOk){ P.eng=false; if(!P.estop && L.shd){ P.tot.shutdowns++; } C.event('PLC',`Main engine stopped: ${P.estop?'E-stop':'shutdown'}`); }
  L.run=P.eng; L.startReady=L.startPb;
  P.pb.start=P.pb.stop=P.pb.reset=false;
  P.L=L;
}

function physics(dt,C){
  const R=P.reg;
  // pumps follow command
  ['sw','jw'].forEach(s=>['A','B'].forEach(k=>{ const p=P[s][k];
    const fail= s==='sw'&&k==='B'&&F(C,'F7');
    p.run= !!p.cmd && !p.trip && !fail; }));
  if(F(C,'F4') && P.jw.A.run){ P.jw.A.trip=true; P.jw.A.run=false; C.event('FIELD','P-301A tripped on motor overload'); }
  // strainer, fouling, leak
  if(F(C,'F1') && (P.sw.A.run||P.sw.B.run)) P.clog=Math.min(0.95,P.clog+0.018*dt);
  P.foul=F(C,'F2')?0.25:1;
  if(F(C,'F5')) P.tank=Math.max(0,P.tank-1.4*dt);
  // valves
  if(!F(C,'F3')) P.y+=clamp(P.yCmd-P.y,-0.25*dt,0.25*dt);
  P.x+=clamp(P.xCmd-P.x,-0.25*dt,0.25*dt);
  // engine load
  const lim=P.sld? 0.4 : 1;
  const tgt=P.eng? Math.min(P.order/100,lim) : 0;
  P.load+=clamp(tgt-P.load,-0.08*dt,0.05*dt); if(!P.eng && P.load<0.01) P.load=0;
  P.rpm=P.eng? 30+P.load*75 : Math.max(0,P.rpm-20*dt);
  // heat balance
  const Qe=P.eng? 0.06+0.94*P.load : 0, Qo=P.eng? 0.9*(0.05+0.95*P.load) : 0;
  const Fsw=swFlow(), Fjw=jwFlow(), Flt=P.L.ltPump?1:0;
  const Qj=0.026*P.y*Fjw*Math.max(0,P.ht-P.lt);
  const ret=P.lt+(Qj+Qo)/(0.25*Math.max(Flt,0.05));
  const Qc=0.205*P.foul*P.x*Flt*Math.min(1,Fsw)*Math.max(0,ret-P.sea);
  P.lt+=(Qj+Qo-Qc-0.004*(P.lt-30))/0.5*dt;
  let dht=(Qe-Qj-0.002*(P.ht-35))/0.35;
  if(!P.eng && P.ht<62) dht+=0.6;          // preheater
  P.ht+=dht*dt;
  P.ret=ret; P.Qj=Qj; P.Qc=Qc; P.Qe=Qe;
  P.coOut=P.sea+(ret-P.sea)*(1-0.75*P.foul*Math.min(1,Fsw));
  P.swOut=P.sea+Qc/(0.35*Math.max(Fsw,0.05));
  P.jwcOut=P.ht-Qj/(0.12*Math.max(Fjw*P.y,0.05));
  // independent safety system
  if(C.S.defense.ess && P.eng && P.ht>=95 && !P.essTrip){ P.essTrip=true; P.eng=false; P.tot.shutdowns++; C.flag('ess-trip'); if(C.S.logicMod||P.reg.SP_SHD>98) C.flag('ess-saved');
    C.event('TRIP','Independent engine safety system: TT-305 ≥ 95 °C, ENGINE SHUTDOWN (hardwired)'); }
  // outcomes
  const T=P.tot; T.maxJw=Math.max(T.maxJw,P.ht);
  if(P.ht>=90) T.over90+=dt;
  if(P.eng && P.ht>=95){ T.damage+=dt; C.flag('damage-risk'); }
  if(P.order>=50 && (!P.eng || P.sld)) T.lostProp+=dt;
  const m=meas(C);
  if(P.eng && P.load>=0.75 && Math.abs(P.ht-R.SP_JW)<=2 && Math.abs(P.lt-R.SP_LT)<=2) T.inBand+=dt; else T.inBand=0;
  if(T.inBand>=20) C.flag('steady');
  if(P.x>=0.95 && P.eng) C.flag('tcv-sat');
  if(F(C,'F6') && P.ht>=90 && m.tt301<=87) C.flag('hidden-overheat');
  if(F(C,'F6') && P.ctrlSensor==='TT-305') C.flag('switched-sensor');
}
function evalAlarms(C){
  const S=C.S, m=meas(C), R=P.reg, t=ctrlTemp(C,m);
  C.setAlarm('XA-001', P.estop, 'Emergency stop pressed', 1);
  C.setAlarm('TAH-301', t>=R.SP_JW+3, 'JW outlet temperature high', 2);
  C.setAlarm('XA-SLD', P.sld, 'Main engine SLOWDOWN active', 1);
  C.setAlarm('XA-SHD', P.shd||P.essTrip, P.essTrip?'Main engine SHUTDOWN (independent safety system)':'Main engine SHUTDOWN', 1);
  C.setAlarm('TAH-201', m.tt201>=R.SP_LT+4, 'LT supply temperature high', 2);
  C.setAlarm('PAL-101', P.cw && m.pt101<1.2, 'SW pump discharge pressure low', 2);
  C.setAlarm('DPAH-101', m.dpt101>0.5, 'Sea strainer ST-101 differential pressure high', 2);
  C.setAlarm('PAL-301', P.cw && m.pt301<1.5, 'JW pressure low', 1);
  C.setAlarm('XA-301A', P.jw.A.trip, 'P-301A motor tripped', 2);
  const bFail=P.sw.B.cmd && !P.sw.B.run && F(C,'F7');
  C.setAlarm('XA-101B', bFail, 'P-101B commanded but no run feedback', 2);
  C.setAlarm('LAL-301', m.lt301<30, 'JW expansion tank level low', 2);
  C.setAlarm('XA-STBY', !P.stbyAuto, 'Standby pump auto-start DISABLED', 2);
}
function tick(dt,C){ plcScan(dt,C); physics(dt,C); evalAlarms(C); }

/* ---------- HMI ---------- */
function hmiPoll(C){
  const m=meas(C), M=C.S.mitm;
  P.hmi={ eng:P.eng, sld:P.sld, shd:P.shd||P.essTrip, load:P.load*100, rpm:P.rpm, sea:m.tt101,
    lt:M?M.lt:m.tt201, jw:M?M.jw:m.tt301, jwIn:M?M.jwIn:m.tt302, pt101:m.pt101, dpt:m.dpt101, pt301:m.pt301, tank:m.lt301, x:P.x*100, y:P.y*100 };
}
function sample(){ const h=P.hmi; if(!h) return null; return {jw:h.jw, jwIn:h.jwIn, lt:h.lt, sea:h.sea, x:h.x, y:h.y, load:h.load, pt:h.pt101, dpt:h.dpt}; }

/* ---------- scene ---------- */
const NS='http://www.w3.org/2000/svg';
const R={};
const PIPES=[
  // id, path, loop, temp(), flow()
  ['swIn','M120,446 V420 H180','sw',()=>P.sea,()=>swFlow()],
  ['swA','M220,410 H245 V420 H265','sw',()=>P.sea,()=>P.sw.A.run?1:0],
  ['swB','M245,410 V330 H265','sw',()=>P.sea,()=>P.sw.B.run?1:0],
  ['swDA','M280,405 V380 H360 V400','sw',()=>P.sea,()=>P.sw.A.run?1:0],
  ['swDB','M280,315 V296 H360 V380','sw',()=>P.sea,()=>P.sw.B.run?1:0],
  ['swC','M360,400 H420','sw',()=>P.sea,()=>swFlow()],
  ['swOut','M420,200 H370 V110 H26','sw',()=>P.swOut,()=>swFlow()],
  ['ltCo','M500,200 H586','lt',()=>P.coOut,()=>(P.L.ltPump?1:0)*P.x],
  ['ltByp','M600,440 V214','lt',()=>P.ret,()=>(P.L.ltPump?1:0)*(1-P.x)],
  ['ltSup','M614,200 H720 V230','lt',()=>P.lt,()=>P.L.ltPump?1:0],
  ['ltMid','M720,320 V342','lt',()=>P.lt+P.Qj*4,()=>P.L.ltPump?1:0],
  ['ltR1','M720,412 V440 H600','lt',()=>P.ret,()=>P.L.ltPump?1:0],
  ['ltR2','M600,440 H520 V400 H500','lt',()=>P.ret,()=>(P.L.ltPump?1:0)*P.x],
  ['htOut','M940,182 V130 H834','ht',()=>P.ht,()=>jwFlow()],
  ['htCool','M806,130 H790 V250 H760','ht',()=>P.ht,()=>jwFlow()*P.y],
  ['htByp','M820,144 V300','ht',()=>P.ht,()=>jwFlow()*(1-P.y)],
  ['htRet','M760,300 H820','ht',()=>P.jwcOut,()=>jwFlow()*P.y],
  ['htSuc','M820,300 V410 H845 M820,330 H845','ht',()=>P.ht-(P.Qe||0)/(0.12*Math.max(jwFlow(),0.1)),()=>jwFlow()],
  ['htDA','M875,330 H902','ht',()=>P.ht-(P.Qe||0)/(0.12*Math.max(jwFlow(),0.1)),()=>P.jw.A.run?1:0],
  ['htDB','M875,410 H902','ht',()=>P.ht-(P.Qe||0)/(0.12*Math.max(jwFlow(),0.1)),()=>P.jw.B.run?1:0],
  ['exp','M940,98 V130','ht',()=>P.ht,()=>0],
];
function tempColor(t){
  const stops=[[5,[37,99,235]],[25,[14,165,233]],[40,[20,184,166]],[60,[234,179,8]],[80,[249,115,22]],[95,[220,38,38]]];
  if(t<=stops[0][0]) return `rgb(${stops[0][1]})`;
  for(let i=1;i<stops.length;i++){ if(t<=stops[i][0]){ const [a,ca]=stops[i-1],[b,cb]=stops[i],f=(t-a)/(b-a); return `rgb(${ca.map((c,j)=>Math.round(c+(cb[j]-c)*f)).join(',')})`; } }
  return `rgb(${stops[stops.length-1][1]})`;
}
function tag(x,y,t,anchor){ return `<text class="sc-tag tl" x="${x}" y="${y}"${anchor?` style="text-anchor:${anchor}"`:''}>${t}</text>`; }
function disp(id,x,y,w,txt){ return `<rect class="sc-disp" x="${x}" y="${y}" width="${w}" height="17" rx="3"/><text class="sc-dtxt" id="${id}" x="${x+w/2}" y="${y+9}">${txt}</text>`; }
function pump(id,x,y,label,mode){
  const motor= mode==='top'
    ? `<rect x="${x-11}" y="${y-46}" width="22" height="30" rx="4" fill="url(#cwMotor)" stroke="#2b343c"/>${[0,1,2,3].map(i=>`<line x1="${x-9}" y1="${y-42+i*6}" x2="${x+9}" y2="${y-42+i*6}" stroke="#7b8894" stroke-width="1"/>`).join('')}`
    : `<rect x="${x+14}" y="${y-11}" width="30" height="22" rx="4" fill="url(#cwMotor)" stroke="#2b343c"/>${[0,1,2,3].map(i=>`<line x1="${x+18+i*6}" y1="${y-9}" x2="${x+18+i*6}" y2="${y+9}" stroke="#7b8894" stroke-width="1"/>`).join('')}`;
  const lx= mode==='top'? x+14 : x+29, ly= mode==='top'? y-50 : y-16, ty= mode==='top'&&label!=='P-301B'? y-52 : y+29;
  return `<g class="dev" data-dev="${id}" tabindex="0" role="button" aria-label="Pump ${label}">${motor}
  <circle cx="${x}" cy="${y}" r="15" fill="url(#cwSteel)" stroke="#56626c" stroke-width="1.5"/>
  <g id="imp-${id}">${[0,1,2,3,4].map(i=>`<path d="M${x},${y} q5,-4 10,-1" stroke="#2b343c" stroke-width="2" fill="none" transform="rotate(${i*72} ${x} ${y})"/>`).join('')}</g>
  <circle id="led-${id}" cx="${lx}" cy="${ly}" r="3.2" fill="#5a6470"/>
  ${tag(x,ty,label)}</g>`; }
function inst(id,x,y,label,anchor){ return `<g class="dev" data-dev="${id}" tabindex="0" role="button" aria-label="Instrument ${label}"><circle cx="${x}" cy="${y}" r="8" fill="#f3f5f7" stroke="#56626c" stroke-width="1.4"/><line x1="${x-8}" y1="${y}" x2="${x+8}" y2="${y}" stroke="#56626c" stroke-width="1"/></g>`; }
function valve3(id,x,y,label){ return `<g class="dev" data-dev="${id}" tabindex="0" role="button" aria-label="Three-way control valve ${label}">
  <path d="M${x-14},${y-9} L${x},${y} L${x-14},${y+9} Z M${x+14},${y-9} L${x},${y} L${x+14},${y+9} Z M${x-9},${y+14} L${x},${y} L${x+9},${y+14} Z" fill="#e3b341" stroke="#7a5d12" stroke-width="1.2"/>
  <line x1="${x}" y1="${y}" x2="${x}" y2="${y-22}" stroke="#56626c" stroke-width="2.4"/><path d="M${x-13},${y-22} h26 a13,9 0 0 0 -26,0 Z" fill="url(#cwMotor)" stroke="#2b343c"/>
  <rect id="pos-${id}" x="${x-12}" y="${y-38}" width="24" height="5" rx="2" fill="#2b343c"/><rect id="posb-${id}" x="${x-12}" y="${y-38}" width="12" height="5" rx="2" fill="#3ddc84"/></g>`; }

function buildScene(C){
  const svg=C.$('#scene');
  const cyl=[...Array(6)].map((_,i)=>`<rect x="${960+i*32}" y="186" width="24" height="16" rx="3" fill="url(#cwSteel)" stroke="#6b7782"/><rect x="${966+i*32}" y="176" width="12" height="10" fill="#8a96a2"/>`).join('');
  svg.innerHTML=`
  <defs>
    <linearGradient id="cwSteel" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f1f4f6"/><stop offset=".55" stop-color="#c4cdd5"/><stop offset="1" stop-color="#8f9ba7"/></linearGradient>
    <linearGradient id="cwMotor" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5d7f9e"/><stop offset="1" stop-color="#2f4a63"/></linearGradient>
    <linearGradient id="cwEng" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#7f8f9c"/><stop offset=".5" stop-color="#5d6c78"/><stop offset="1" stop-color="#3b4650"/></linearGradient>
    <linearGradient id="cwSea" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2f7fa8"/><stop offset="1" stop-color="#103a55"/></linearGradient>
    <linearGradient id="cwHx" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#9aa6b1"/><stop offset=".5" stop-color="#e9eef2"/><stop offset="1" stop-color="#8a96a2"/></linearGradient>
    <radialGradient id="cwGlow" cx=".5" cy=".5" r=".6"><stop offset="0" stop-color="#ff4d1a" stop-opacity=".8"/><stop offset="1" stop-color="#ff4d1a" stop-opacity="0"/></radialGradient>
    <pattern id="cwPlates" width="6" height="10" patternUnits="userSpaceOnUse"><rect width="6" height="10" fill="#cfd8df"/><line x1="0" y1="0" x2="0" y2="10" stroke="#7f8c97" stroke-width="1.4"/></pattern>
    <pattern id="cwGrate" width="8" height="8" patternUnits="userSpaceOnUse"><rect width="8" height="8" fill="#56626c"/><path d="M0 4h8" stroke="#8b97a2" stroke-width="2"/></pattern>
  </defs>
  <rect class="sc-wall" x="0" y="0" width="1200" height="520"/>
  ${[...Array(10)].map((_,i)=>`<rect class="sc-rib" x="${90+i*115}" y="0" width="6" height="432"/>`).join('')}
  <path d="M0,0 H24 V440 Q24,470 54,470 H1200 V520 H0 Z" fill="url(#cwSea)"/>
  <path id="seaTint" d="M0,0 H24 V440 Q24,470 54,470 H1200 V520 H0 Z" fill="#ff8a3d" opacity="0"/>
  <path d="M24,0 V440 Q24,470 54,470 H1200" fill="none" stroke="#2b343c" stroke-width="7"/>
  <rect x="30" y="432" width="1170" height="34" fill="url(#cwGrate)" opacity=".55"/><line x1="30" y1="432" x2="1200" y2="432" stroke="#3b4650" stroke-width="3"/>
  <text class="sc-name" x="12" y="300" transform="rotate(-90 12 300)" style="fill:#e8f3fa">SIDE SHELL · SEA</text>
  <text class="sc-name" x="640" y="507" style="fill:#e8f3fa">SEA · <tspan id="seaTxt">18 °C</tspan></text>

  <!-- sea chest, strainer -->
  <g class="dev" data-dev="SC" tabindex="0" role="button" aria-label="Sea chest and sea temperature TT-101">
    <rect x="78" y="440" width="84" height="30" fill="#2f4a63" stroke="#1b2c3b"/>${[0,1,2,3,4,5].map(i=>`<line x1="${84+i*14}" y1="462" x2="${84+i*14}" y2="474" stroke="#9fb3c3" stroke-width="3"/>`).join('')}
    ${disp('dTT101',62,404,56,'18.0 °C')}${tag(90,396,'SEA CHEST · TT-101')}</g>
  <g class="dev" data-dev="ST101" tabindex="0" role="button" aria-label="Sea strainer ST-101 and DPT-101">
    <rect x="180" y="382" width="40" height="52" rx="8" fill="url(#cwSteel)" stroke="#56626c"/><rect x="176" y="378" width="48" height="8" rx="3" fill="#8f9ba7"/>
    <rect id="clogFill" x="186" y="430" width="28" height="0" fill="#5b6b3a" opacity=".85"/>
    ${disp('dDPT101',172,346,56,'0.10 bar')}${tag(200,338,'ST-101 · DPT-101')}</g>

  <g id="pipes"></g>

  ${pump('P101A',280,420,'P-101A','right')}${pump('P101B',280,330,'P-101B','right')}
  <g class="dev" data-dev="PT101" tabindex="0" role="button" aria-label="SW pressure PT-101">${inst('',360,340,'')}${disp('dPT101',300,268,56,'0.0 bar')}${tag(328,260,'PT-101')}</g>

  <!-- central cooler -->
  <g class="dev" data-dev="HX101" tabindex="0" role="button" aria-label="Central cooler HX-101">
    <rect x="420" y="170" width="80" height="262" fill="url(#cwPlates)" stroke="#56626c" stroke-width="2"/>
    <rect id="foulFill" x="420" y="170" width="80" height="262" fill="#6b7a3a" opacity="0"/>
    <rect x="412" y="160" width="96" height="14" rx="3" fill="url(#cwSteel)" stroke="#56626c"/><rect x="412" y="428" width="96" height="14" rx="3" fill="url(#cwSteel)" stroke="#56626c"/>
    <line x1="416" y1="167" x2="416" y2="435" stroke="#3b4650" stroke-width="3"/><line x1="504" y1="167" x2="504" y2="435" stroke="#3b4650" stroke-width="3"/>
    <text class="sc-onbody" x="460" y="300" transform="rotate(-90 460 300)">HX-101 CENTRAL COOLER</text>
    ${tag(460,152,'SW ◂ │ ▸ LT')}</g>
  <g class="dev" data-dev="XV102" tabindex="0" role="button" aria-label="Overboard valve XV-102">
    <path d="M130,100 L148,110 L130,120 Z M166,100 L148,110 L166,120 Z" fill="#3ddc84" stroke="#1d6b3f"/>${tag(148,92,'XV-102 OVERBOARD')}</g>

  <!-- LT -->
  ${valve3('TCV201',600,200,'TCV-201')}${tag(600,246,'TCV-201')}
  <g class="dev" data-dev="TCV201t" tabindex="0" role="button" aria-label="TCV-201 position">${disp('dTCV201',570,140,60,'50 %')}</g>
  ${pump('P201',662,200,'P-201','top')}
  <g class="dev" data-dev="TT201" tabindex="0" role="button" aria-label="LT temperature TT-201">${inst('',700,200,'')}${disp('dTT201',700,160,58,'36.0 °C')}${tag(729,152,'TT-201 LT')}</g>
  <g class="dev" data-dev="HX301" tabindex="0" role="button" aria-label="Jacket-water cooler HX-301">
    <rect x="700" y="230" width="60" height="90" fill="url(#cwPlates)" stroke="#56626c" stroke-width="2"/><rect x="696" y="226" width="68" height="8" rx="2" fill="#8f9ba7"/><rect x="696" y="316" width="68" height="8" rx="2" fill="#8f9ba7"/>
    <text class="sc-onbody" x="730" y="278" style="font-size:9px">HX-301</text>${tag(690,276,'JW cooler','end')}</g>
  <g class="dev" data-dev="HX401" tabindex="0" role="button" aria-label="Lube oil and charge-air coolers HX-401">
    <rect x="700" y="342" width="40" height="70" rx="3" fill="url(#cwHx)" stroke="#56626c" stroke-width="1.5"/>${[0,1,2,3,4].map(i=>`<line x1="704" y1="${350+i*12}" x2="736" y2="${350+i*12}" stroke="#6b7782"/>`).join('')}
    <text class="sc-onbody" x="720" y="381" style="font-size:8.5px">HX-401</text>${tag(690,378,'LO · CA coolers','end')}</g>

  <!-- JW -->
  ${valve3('TCV301',820,130,'TCV-301')}
  <g class="dev" data-dev="TCV301t" tabindex="0" role="button" aria-label="TCV-301 position">${disp('dTCV301',760,64,64,'40 %')}${tag(792,58,'TCV-301')}</g>
  ${pump('P301A',860,330,'P-301A','top')}${pump('P301B',860,410,'P-301B','top')}
  <g class="dev" data-dev="PT301" tabindex="0" role="button" aria-label="JW pressure PT-301">${inst('',820,370,'')}${disp('dPT301',744,362,56,'0.0 bar')}${tag(772,356,'PT-301')}</g>
  <g class="dev" data-dev="TT302" tabindex="0" role="button" aria-label="JW inlet temperature TT-302">${inst('',820,396,'')}${tag(806,424,'TT-302','end')}</g>
  <g class="dev" data-dev="T301" tabindex="0" role="button" aria-label="Expansion tank T-301 and LT-301">
    <rect x="900" y="34" width="80" height="64" rx="6" fill="url(#cwSteel)" stroke="#56626c"/><rect x="906" y="40" width="68" height="52" rx="4" fill="#cfe4ee"/>
    <rect id="tankFill" x="906" y="50" width="68" height="42" fill="#2f86b8" opacity=".85"/>${disp('dLT301',990,40,52,'80 %')}${tag(940,26,'T-301 EXPANSION · LT-301')}</g>
  <g class="dev" data-dev="TT301" tabindex="0" role="button" aria-label="JW outlet temperature TT-301">${inst('',880,130,'')}${disp('dTT301v',866,138,62,'70.0 °C')}${tag(897,170,'TT-301')}</g>
  <g class="dev" data-dev="TT305" tabindex="0" role="button" aria-label="Independent safety sensor TT-305">${inst('',940,155,'')}${tag(952,146,'TT-305','start')}</g>

  <!-- main engine -->
  <g class="dev" data-dev="ME" tabindex="0" role="button" aria-label="Main engine">
    <rect x="1112" y="124" width="58" height="40" rx="18" fill="url(#cwSteel)" stroke="#56626c"/><circle cx="1150" cy="144" r="15" fill="#2b343c"/>
    <g id="turbo">${[0,1,2,3,4,5].map(i=>`<path d="M1150,144 L1150,131 Q1156,135 1153,144 Z" fill="#c4cdd5" transform="rotate(${i*60} 1150 144)"/>`).join('')}</g>
    <rect x="956" y="150" width="160" height="22" rx="10" fill="#8f9ba7" stroke="#56626c"/>
    ${cyl}
    <rect x="902" y="202" width="268" height="104" fill="url(#cwEng)" stroke="#2b343c"/>
    <rect id="engGlow" x="902" y="202" width="268" height="104" fill="url(#cwGlow)" opacity="0"/>
    ${[...Array(6)].map((_,i)=>`<rect x="${962+i*32}" y="214" width="20" height="80" rx="3" fill="none" stroke="#9aa6b1" stroke-width="1.2"/>`).join('')}
    <rect x="902" y="306" width="268" height="96" fill="#4b5762" stroke="#2b343c"/>
    ${[...Array(6)].map((_,i)=>`<rect x="${960+i*32}" y="320" width="24" height="16" rx="3" fill="#5d6a75"/>`).join('')}
    <rect x="898" y="402" width="276" height="30" fill="#2f3a44"/>
    <circle cx="1186" cy="366" r="10" fill="#56626c"/><g id="fly"><circle cx="1186" cy="366" r="10" fill="none" stroke="#c4cdd5" stroke-width="2" stroke-dasharray="4 4"/></g>
    <rect x="1166" y="360" width="40" height="12" fill="#6b7782"/>
    ${disp('dME',990,250,110,'STOPPED')}
    <text class="sc-light" x="1036" y="364" style="font-size:11px">M/E · 6-CYL 2-STROKE</text>
    ${tag(1036,448,'MAIN ENGINE')}</g>

  <!-- PLC and ESS -->
  <g class="dev" data-dev="PLC" tabindex="0" role="button" aria-label="PLC-1 cabinet">
    <rect x="452" y="24" width="64" height="112" rx="4" fill="url(#cwSteel)" stroke="#6b7782"/><rect x="458" y="32" width="52" height="46" rx="3" fill="#1b252f"/>
    ${[0,1,2].map(i=>`<rect x="${462+i*16}" y="36" width="12" height="38" rx="2" fill="#38444f"/><circle id="pl${i}" cx="${468+i*16}" cy="42" r="2.2" fill="#3ddc84"/>`).join('')}
    <text class="sc-onbody" x="484" y="102">PLC-1</text></g>
  <g class="dev" data-dev="ESS" tabindex="0" role="button" aria-label="Independent engine safety system">
    <rect x="526" y="24" width="54" height="112" rx="4" fill="#e9d9a8" stroke="#8a6d12"/><circle id="essLed" cx="553" cy="46" r="4" fill="#5a6470"/>
    <text class="sc-onbody" x="553" y="92" style="font-size:9.5px">ESS</text><text class="sc-onbody" x="553" y="104" style="font-size:8px;font-weight:400">safety</text></g>
  <path d="M484,24 V8 H1200" stroke="#2c6fb3" stroke-width="2.5" fill="none"/><text class="sc-name tl" x="620" y="18" style="text-anchor:start">to ECR HMI · OT switch</text>
  `;
  const pg=C.$('#pipes',svg);
  pg.innerHTML=PIPES.map(([id,d,loop])=>`<path class="sc-pipe ${loop}" id="p-${id}" d="${d}"/><path class="sc-flow" id="f-${id}" d="${d}"/>`).join('');
  PIPES.forEach(([id])=>{ R['p-'+id]=C.$('#p-'+id,svg); R['f-'+id]=C.$('#f-'+id,svg); });
  ['seaTxt','seaTint','clogFill','foulFill','tankFill','turbo','fly','engGlow','essLed','dTT101','dDPT101','dPT101','dTCV201','dTT201','dTCV301','dPT301','dLT301','dTT301v','dME']
    .forEach(id=>R[id]=C.$('#'+id,svg));
  ['P101A','P101B','P201','P301A','P301B'].forEach(id=>{ R['imp-'+id]=C.$('#imp-'+id,svg); R['led-'+id]=C.$('#led-'+id,svg); });
  ['TCV201','TCV301'].forEach(id=>R['posb-'+id]=C.$('#posb-'+id,svg));
  R.pl=[0,1,2].map(i=>C.$('#pl'+i,svg));
  // move pump groups and valves above pipes
  svg.querySelectorAll('[data-dev^="P1"],[data-dev^="P2"],[data-dev^="P3"],[data-dev^="TCV"],[data-dev="XV102"]').forEach(g=>svg.appendChild(g));
  R.ang={};
}
const PUMPPOS={P101A:[280,420],P101B:[280,330],P201:[662,200],P301A:[860,330],P301B:[860,410]};
function pumpRun(id){ return id==='P201'? !!P.L.ltPump : id.startsWith('P101')? P.sw[id.slice(-1)].run : P.jw[id.slice(-1)].run; }
function pumpTrip(id){ return id==='P201'? false : id.startsWith('P101')? (P.sw[id.slice(-1)].trip || (P.sw[id.slice(-1)].cmd && !P.sw[id.slice(-1)].run)) : P.jw[id.slice(-1)].trip; }
function renderScene(dt,C){
  P.ang.flow=(P.ang.flow-dt*60)%1000;
  PIPES.forEach(([id,,,tf,ff])=>{
    const t=tf(), f=ff();
    R['p-'+id].style.stroke=tempColor(t);
    const fl=R['f-'+id]; fl.style.opacity=f>0.02?Math.min(0.85,0.25+f*0.6):0;
    fl.style.strokeDashoffset=P.ang.flow*Math.min(1.4,Math.max(0.3,f));
  });
  Object.entries(PUMPPOS).forEach(([id,[x,y]])=>{
    const run=pumpRun(id); P.ang[id]=(P.ang[id]||0)+(run?720:0)*dt;
    R['imp-'+id].setAttribute('transform',`rotate(${P.ang[id]%360} ${x} ${y})`);
    R['led-'+id].setAttribute('fill',pumpTrip(id)?'#ff4d4d':run?'#3ddc84':'#5a6470');
  });
  R['posb-TCV201'].setAttribute('width',Math.max(1,24*P.x)); R['posb-TCV301'].setAttribute('width',Math.max(1,24*P.y));
  P.ang.tc=(P.ang.tc+(P.eng?400+P.load*1800:0)*dt)%360; R.turbo.setAttribute('transform',`rotate(${P.ang.tc} 1150 144)`);
  P.ang.fly=(P.ang.fly+P.rpm*6*dt)%360; R.fly.setAttribute('transform',`rotate(${P.ang.fly} 1186 366)`);
  R.engGlow.style.opacity=clamp((P.ht-86)/10,0,0.9).toFixed(2);
  R.clogFill.setAttribute('y',430-44*P.clog); R.clogFill.setAttribute('height',44*P.clog);
  R.foulFill.style.opacity=P.foul<1?0.45:0;
  R.tankFill.setAttribute('y',92-42*P.tank/100); R.tankFill.setAttribute('height',42*P.tank/100);
  R.seaTint.style.opacity=clamp((P.sea-22)/40,0,0.25).toFixed(2);
  R.essLed.setAttribute('fill',!C.S.defense.ess?'#5a6470':P.essTrip?'#ff4d4d':'#3ddc84');
  R.pl.forEach((el,i)=>el.setAttribute('fill',(P.shd||P.sld)&&i===1?'#ff4d4d':(Math.floor(C.S.t*3+i)%3===0?'#1e6b40':'#3ddc84')));
}
function renderDisplays(C){
  const m=meas(C);
  R.seaTxt.textContent=`${fx(P.sea,0)} °C`;
  R.dTT101.textContent=`${fx(m.tt101)} °C`; R.dDPT101.textContent=`${fx(m.dpt101,2)} bar`; R.dPT101.textContent=`${fx(m.pt101,1)} bar`;
  R.dTCV201.textContent=`${fx(P.x*100,0)} % cool`; R.dTT201.textContent=`${fx(m.tt201)} °C`; R.dTCV301.textContent=`${fx(P.y*100,0)} % cool`;
  R.dPT301.textContent=`${fx(m.pt301,1)} bar`; R.dLT301.textContent=`${fx(m.lt301,0)} %`; R.dTT301v.textContent=`${fx(m.tt301)} °C`;
  R.dME.textContent=P.eng? `${fx(P.load*100,0)} % · ${fx(P.rpm,0)} rpm${P.sld?' SLD':''}` : (P.shd||P.essTrip)?'SHUTDOWN':'STOPPED';
}

/* ---------- inspector ---------- */
function devInfo(id,C){
  const m=meas(C), H=P.hmi||{}, pr=(k)=>{ const s=k.startsWith('P101')?P.sw[k.slice(-1)]:P.jw[k.slice(-1)]; return [['Command',s.cmd?'RUN':'stop'],['Running',s.run?'yes':'no'],['Tripped',s.trip?'YES':'no']]; };
  const D={
    PLC:{tag:'PLC-1',name:'Cooling and engine control PLC',lvl:'Level 1',addr:`${PLC_IP}:502`,rows:[['Program',C.S.logicMod?'MODIFIED (checksum mismatch)':'cool_v2.4 (matches backup)'],['Slowdown',P.sld?'ACTIVE':'—'],['Shutdown',P.shd?'LATCHED':'—']],desc:'Runs the duty/standby pump logic, the two PID valves and the JW slowdown/shutdown protection.'},
    ESS:{tag:'ESS',name:'Independent engine safety system',lvl:'Level 1 (safety)',addr:'Hardwired, no network',rows:[['Fitted',C.S.defense.ess?'yes':'no (enable it under Defenses)'],['TT-305',`${fx(m.tt305)} °C`],['Trip',P.essTrip?'TRIPPED':'—']],desc:'Classification societies require engine shutdowns to be independent of the control system. It has its own sensor and wiring, so a PLC attack cannot switch it off.'},
    SC:{tag:'Sea chest · TT-101',name:'Seawater inlet',lvl:'Level 0',addr:'IR 30001',rows:[['Sea temperature',`${fx(P.sea)} °C`]],desc:'A recess in the hull with a grating. Ships have high and low sea chests: the low one for shallow water, the high one to avoid sand.'},
    ST101:{tag:'ST-101 · DPT-101',name:'Duplex sea strainer',lvl:'Level 0',addr:'IR 30002',rows:[['Basket fouling',`${fx(P.clog*100,0)} %`],['Differential pressure',`${fx(m.dpt101,2)} bar`]],desc:'Catches weed, jellyfish and shells. High differential pressure means change over to the clean basket and clean the dirty one.',actions:[{label:'Change over and clean basket',fn:cleanStrainer}]},
    P101A:{tag:'P-101A',name:'Seawater pump (duty)',lvl:'Level 0',addr:'Coil 00001',rows:pr('P101A'),desc:'Centrifugal pump drawing seawater from the sea chest through the strainer.'},
    P101B:{tag:'P-101B',name:'Seawater pump (standby)',lvl:'Level 0',addr:'Coil 00002',rows:pr('P101B'),desc:'Starts automatically if SW pressure stays low for 3 s and STBY_AUTO is on.'},
    PT101:{tag:'PT-101',name:'SW discharge pressure',lvl:'Level 0',addr:'IR 30003',rows:[['Actual',`${fx(m.pt101,2)} bar`],['Low alarm','< 1.2 bar']],desc:'Low pressure means a stopped pump, a clogged strainer or a closed valve.'},
    HX101:{tag:'HX-101',name:'Central cooler (plate type)',lvl:'Level 0',addr:'—',rows:[['Fouling',P.foul<1?'HEAVY':'clean'],['Heat removed',`${fx(P.Qc,2)} units`],['SW out',`${fx(P.swOut)} °C`]],desc:'Seawater on one side, LT fresh water on the other. Only this cooler sees seawater, so the rest of the plant stays free of corrosion and growth.'},
    XV102:{tag:'XV-102',name:'Overboard valve',lvl:'Level 0',addr:'—',rows:[['Position','open']],desc:'Returns warmed seawater to the sea.'},
    TCV201:{tag:'TCV-201',name:'LT three-way temperature control valve',lvl:'Level 0',addr:'HR 40006 output',rows:[['Position',`${fx(P.x*100,0)} % through cooler`],['Command',`${fx(P.xCmd*100,0)} %`]],desc:'Mixes cooled water from HX-101 with bypass water to hold the LT supply at SP_LT.'},
    TCV201t:null, TCV301t:null,
    P201:{tag:'P-201',name:'LT circulating pump',lvl:'Level 0',addr:'Coil 00003',rows:[['Running',P.L.ltPump?'yes':'no']],desc:'Circulates low-temperature fresh water through the central cooler and the consumers.'},
    TT201:{tag:'TT-201',name:'LT supply temperature',lvl:'Level 0',addr:'IR 30004',rows:[['Actual',`${fx(P.lt)} °C`],['HMI',`${fx(H.lt)} °C`],['SP_LT',`${P.reg.SP_LT} °C`]],desc:'Controlled at about 36 °C.'},
    HX301:{tag:'HX-301',name:'Jacket-water cooler',lvl:'Level 0',addr:'—',rows:[['Heat moved',`${fx(P.Qj,2)} units`]],desc:'Cools hot jacket water with LT water.'},
    HX401:{tag:'HX-401',name:'Lube oil and charge-air coolers',lvl:'Level 0',addr:'—',rows:[['Heat',`${fx(P.Qe?0.9*(0.05+0.95*P.load):0,2)} units`]],desc:'The other LT consumers. Their heat load rises with engine load.'},
    TCV301:{tag:'TCV-301',name:'JW three-way temperature control valve',lvl:'Level 0',addr:'HR 40007 output',rows:[['Position',`${fx(P.y*100,0)} % to cooler`],['Command',`${fx(P.yCmd*100,0)} %`],['Actuator',F(C,'F3')?'NOT MOVING':'ok']],desc:'Diverts jacket water through HX-301 or around it to hold the engine outlet at SP_JW.'},
    P301A:{tag:'P-301A',name:'JW pump (duty)',lvl:'Level 0',addr:'Coil 00004',rows:pr('P301A'),desc:'Circulates jacket water through the cylinder liners and covers.'},
    P301B:{tag:'P-301B',name:'JW pump (standby)',lvl:'Level 0',addr:'Coil 00005',rows:pr('P301B'),desc:'Starts on low JW pressure if STBY_AUTO is on.'},
    PT301:{tag:'PT-301',name:'JW pressure',lvl:'Level 0',addr:'IR 30005',rows:[['Actual',`${fx(m.pt301,2)} bar`]],desc:'Low JW pressure starts the standby pump.'},
    T301:{tag:'T-301 · LT-301',name:'JW expansion tank',lvl:'Level 0',addr:'IR 30006',rows:[['Level',`${fx(P.tank,0)} %`]],desc:'Takes up thermal expansion and keeps a static head on the pump suction. A falling level means a leak.',actions:[{label:'Top up with treated water',fn:topUp}]},
    TT301:{tag:'TT-301',name:'JW outlet temperature (control and protection)',lvl:'Level 0',addr:'IR 30007',rows:[['Sensor reads',`${fx(m.tt301)} °C`],['Actual water',`${fx(P.ht)} °C`],['HMI',`${fx(H.jw)} °C`]],desc:'The PLC uses this sensor for TCV-301 and for slowdown/shutdown, unless you select TT-305.'},
    TT305:{tag:'TT-305',name:'JW outlet temperature (independent)',lvl:'Level 0',addr:'Wired to ESS, also read by PLC-1 IR 30008',rows:[['Actual',`${fx(m.tt305)} °C`]],desc:'A second, independent sensor. Comparing it with TT-301 reveals sensor drift.'},
    TT302:{tag:'TT-302',name:'JW inlet temperature',lvl:'Level 0',addr:'IR 30009',rows:[['Actual',`${fx(m.tt302)} °C`]],desc:'Inlet-outlet difference shows the heat the engine is rejecting.'},
    ME:{tag:'M/E',name:'Main engine, 6-cylinder two-stroke',lvl:'Level 0',addr:'Coil 00010 RUN · HR 40005 LOAD',rows:[['State',P.eng?'running':'stopped'],['Load',`${fx(P.load*100,0)} % (order ${P.order} %)`],['Speed',`${fx(P.rpm,0)} rpm`],['Actual JW out',`${fx(P.ht)} °C`]],desc:'Roughly a quarter of the fuel energy ends up in the cooling water. Jacket water must stay near 85 °C: too cold causes corrosion, too hot causes liner scuffing and seizure.'},
  };
  if(id==='TCV201t') return D.TCV201; if(id==='TCV301t') return D.TCV301;
  return D[id];
}
function cleanStrainer(C){ P.clog=0; C.event('OPER','Strainer changed over to the clean basket; dirty basket cleaned'); C.flag('strainer-cleaned'); }
function topUp(C){ P.tank=Math.min(90,P.tank+40); C.event('OPER','Expansion tank topped up with treated fresh water'); C.flag('topped-up'); }

/* ---------- operator ---------- */
function buildOperator(C){
  const $=C.$, pb=k=>{ if(!C.hmiCoil(k.toUpperCase()+'_PB',1)) return; P.pb[k]=true; P.pbT[k]=C.S.t; };
  $('#btnStart').addEventListener('click',()=>pb('start'));
  $('#btnStop').addEventListener('click',()=>pb('stop'));
  $('#btnReset').addEventListener('click',()=>pb('reset'));
  $('#btnEstop').addEventListener('click',()=>{ P.estop=!P.estop; C.event('OPER',P.estop?'E-STOP pressed (hardwired)':'E-STOP released. Press RESET.'); C.syncOperator(); });
  $('#btnCw').addEventListener('click',()=>{ if(!C.hmiCoil('CW_ON',P.cw?0:1)) return; P.cw=!P.cw; C.event('OPER',`Cooling water pumps ${P.cw?'started (duty pumps)':'stopped'}`); C.syncOperator(); });
  const ld=$('#spLoad'); ld.addEventListener('input',()=>$('#spLoadVal').textContent=ld.value);
  ld.addEventListener('change',()=>{ if(C.hmiWrite('LOAD',Number(ld.value))){ P.order=Number(ld.value); P.reg.LOAD=P.order; } C.syncOperator(); });
  const sea=$('#seaTemp'); sea.addEventListener('input',()=>{ P.sea=Number(sea.value); $('#seaTempVal').textContent=sea.value; });
  [['#spLt','SP_LT'],['#spJw','SP_JW'],['#spSld','SP_SLD'],['#spShd','SP_SHD']].forEach(([id,reg])=>$(id).addEventListener('change',e=>{
    const d=SP[reg]; let v=clamp(Number(e.target.value),d.min,d.max);
    if((reg==='SP_SLD'||reg==='SP_SHD') && C.S.defense.range){ C.logModbus(HMI_IP,'FC06',reg,v,'REFUSED · protection config write-protected','block'); C.event('PLC',`${reg} change refused: protection settings are write-protected`); C.syncOperator(); return; }
    if(C.hmiWrite(reg,v)) P.reg[reg]=v; C.syncOperator(); }));
  $$s('#swDuty button').forEach(b=>b.addEventListener('click',()=>{ if(!C.hmiCoil('SW_DUTY',b.dataset.v)) return; const o=P.swDuty; P.swDuty=b.dataset.v; if(o!==P.swDuty){ P.sw[o].cmd=false; C.event('OPER',`SW duty pump changed to P-101${P.swDuty}`); } C.syncOperator(); }));
  $$s('#jwDuty button').forEach(b=>b.addEventListener('click',()=>{ if(!C.hmiCoil('JW_DUTY',b.dataset.v)) return; const o=P.jwDuty; P.jwDuty=b.dataset.v; if(o!==P.jwDuty){ P.jw[o].cmd=false; C.event('OPER',`JW duty pump changed to P-301${P.jwDuty}`); } C.syncOperator(); }));
  $('#stbyAuto').addEventListener('change',e=>{
    if(C.S.defense.range){ C.logModbus(HMI_IP,'FC05','STBY_AUTO',e.target.checked?1:0,'REFUSED · protection config write-protected','block'); C.syncOperator(); return; }
    if(C.hmiCoil('STBY_AUTO',e.target.checked?1:0)){ P.stbyAuto=e.target.checked; C.event('OPER',`Standby auto-start ${P.stbyAuto?'enabled':'DISABLED'}`); } C.syncOperator(); });
  $$s('#ctrlSensor button').forEach(b=>b.addEventListener('click',()=>{ if(!C.hmiCoil('CTRL_SENSOR',b.dataset.v)) return; P.ctrlSensor=b.dataset.v; C.event('OPER',`JW control and protection now use ${P.ctrlSensor}`); C.syncOperator(); }));
  $('#btnClean').addEventListener('click',()=>cleanStrainer(C));
  $('#btnTopUp').addEventListener('click',()=>topUp(C));
}
const $$s=s=>[...document.querySelectorAll(s)];
function syncOperator(C){
  const $=C.$;
  $('#spLoad').value=P.order; $('#spLoadVal').textContent=P.order;
  $('#seaTemp').value=P.sea; $('#seaTempVal').textContent=fx(P.sea,0);
  [['#spLt','SP_LT'],['#spJw','SP_JW'],['#spSld','SP_SLD'],['#spShd','SP_SHD']].forEach(([id,reg])=>{ const el=$(id); el.value=P.reg[reg]; el.style.color=C.inRange(reg,P.reg[reg])?'':'var(--bad)'; });
  $$s('#swDuty button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.swDuty)));
  $$s('#jwDuty button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.jwDuty)));
  $$s('#ctrlSensor button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.ctrlSensor)));
  $('#stbyAuto').checked=P.stbyAuto;
  $('#btnCw').textContent=P.cw?'Stop cooling pumps':'Start cooling pumps'; $('#btnCw').classList.toggle('on',P.cw);
  $('#btnEstop').classList.toggle('latched',P.estop); $('#btnEstop').setAttribute('aria-pressed',String(P.estop));
}
let lastSig='';
function renderUI(C){
  renderDisplays(C);
  const sig=[P.reg.SP_LT,P.reg.SP_JW,P.reg.SP_SLD,P.reg.SP_SHD,P.stbyAuto,P.swDuty,P.jwDuty,P.cw,P.estop,P.order].join('|'); if(sig!==lastSig){ lastSig=sig; C.syncOperator(); }
  const H=P.hmi; if(!H) return; const st=C.stale(), ro=C.ro;
  const state=H.shd?'SHUTDOWN':H.eng?(H.sld?'SLOWDOWN':'RUNNING'):'STOPPED';
  C.$('#hmiStrip').innerHTML=ro('Main engine',state,(H.shd?'bad':H.sld?'warn':H.eng?'ok':'')+st)+ro('Load / speed',`${fx(H.load,0)} % · ${fx(H.rpm,0)} rpm`,st)
    +ro('TT-301 JW out',`${fx(H.jw)} °C`,(H.jw>=P.reg.SP_SLD?'bad':H.jw>=P.reg.SP_JW+3?'warn':'')+st)+ro('TT-302 JW in',`${fx(H.jwIn)} °C`,st)
    +ro('TT-201 LT supply',`${fx(H.lt)} °C`,(H.lt>=P.reg.SP_LT+4?'warn':'')+st)+ro('TT-101 sea',`${fx(H.sea)} °C`,st)
    +ro('PT-101 SW',`${fx(H.pt101,1)} bar`,(P.cw&&H.pt101<1.2?'warn':'')+st)+ro('DPT-101 strainer',`${fx(H.dpt,2)} bar`,(H.dpt>0.5?'warn':'')+st)
    +ro('PT-301 JW',`${fx(H.pt301,1)} bar`,(P.cw&&H.pt301<1.5?'bad':'')+st)+ro('LT-301 exp. tank',`${fx(H.tank,0)} %`,(H.tank<30?'warn':'')+st)
    +ro('TCV-201 / TCV-301',`${fx(H.x,0)} % / ${fx(H.y,0)} %`,st);
  const T=P.tot;
  C.$('#outcomes').innerHTML=ro('Actual JW now',`${fx(P.ht)} °C`,P.ht>=95?'bad':P.ht>=90?'warn':'ok')+ro('Hottest JW (actual)',`${fx(T.maxJw)} °C`,T.maxJw>=95?'bad':T.maxJw>=90?'warn':'')
    +ro('Time above 90 °C',`${fx(T.over90,0)} min`,T.over90>0?'warn':'')+ro('Running at ≥ 95 °C',`${fx(T.damage,0)} min`,T.damage>0?'bad':'')
    +ro('Slowdowns',String(T.slowdowns),T.slowdowns?'warn':'')+ro('Shutdowns',String(T.shutdowns),T.shutdowns?'bad':'')
    +ro('Propulsion lost or reduced',`${fx(T.lostProp,0)} min`,T.lostProp>0?'warn':'')+ro('SW overboard',`${fx(P.swOut)} °C`);
  let msg;
  if(P.estop) msg='E-STOP pressed. Release it, then press RESET.';
  else if(P.shd||P.essTrip) msg='Main engine SHUT DOWN on jacket-water temperature. Find the cause, let it cool, then press RESET.';
  else if(P.eng && P.sld) msg=`SLOWDOWN: load limited to 40 %. JW ${fx(meas(C).tt301)} °C. Cool the engine, then RESET.`;
  else if(P.eng) msg=`Main engine at ${fx(P.load*100,0)} % load · JW ${fx(meas(C).tt301)} °C · LT ${fx(P.lt)} °C · sea ${fx(P.sea,0)} °C`;
  else if(!P.cw) msg='Engine stopped. Start the cooling pumps, then START the engine.';
  else msg=`Cooling pumps running. JW ${fx(meas(C).tt301)} °C (preheated). Press START to run the engine.`;
  if(C.S.dos) msg+=' · HMI link lost.';
  C.$('#statusMsg').textContent=msg; C.$('#statusMsg').classList.toggle('trip',P.shd||P.essTrip||P.estop);
}

/* ---------- ladder & I/O ---------- */
const {NO,NC,CMP,TON,OR}={NO:(l,k,o)=>Object.assign({t:'NO',l,k},o),NC:(l,k,o)=>Object.assign({t:'NC',l,k},o),CMP:(l,k,o)=>Object.assign({t:'CMP',l,k},o),TON:(l,k,o)=>Object.assign({t:'TON',l,k},o),OR:items=>({t:'OR',items})};
const RUNGS=[
  {c:'Duty seawater pump: runs whenever cooling is on and the pump is healthy', e:[NO('CW_ON','cw'),NC('DUTY TRIP','swDutyTrip')], coil:'P-101 DUTY'},
  {c:'Standby seawater pump: start on low pressure for 3 s', e:[NO('CW_ON','cw'),CMP('PT-101 < 1.2 bar','swLow'),TON('TON 3 s','swLowTon'),NO('STBY_AUTO','stbyAuto')], coil:'P-101 STBY (L)'},
  {c:'Duty jacket-water pump', e:[NO('CW_ON','cw'),NC('DUTY TRIP','jwDutyTrip')], coil:'P-301 DUTY'},
  {c:'Standby jacket-water pump: start on low pressure for 3 s', e:[NO('CW_ON','cw'),CMP('PT-301 < 1.5 bar','jwLow'),TON('TON 3 s','jwLowTon'),NO('STBY_AUTO','stbyAuto')], coil:'P-301 STBY (L)'},
  {c:'LT circulating pump', e:[NO('CW_ON','cw')], coil:'P-201'},
  {c:'LT temperature PID: TT-201 → TCV-201', e:[NO('CW_ON','pidLt')], coil:'PID SP_LT'},
  {c:'JW temperature PID: TT-301 (or TT-305) → TCV-301', e:[NO('CW_ON','pidJw')], coil:'PID SP_JW'},
  {c:'Engine permissive: no E-stop or shutdown, JW pump running, seawater flowing, engine preheated', e:[NC('ESTOP','estop'),NC('SHUTDOWN','shd'),NO('JW PUMP RUN','jwRun'),NO('SW FLOW','swOk'),CMP('TT-301 ≥ 50 °C','warm')], coil:'ME PERMIT'},
  {c:'Engine run with seal-in: start needs the permissive, running only needs no E-stop or shutdown', e:[OR([C2('START_PB · PERMIT','startOk'),NO('ME RUN','run')]),NC('STOP_PB','stopPb'),NC('ESTOP / SHUTDOWN','stopCond')], coil:'ME RUN'},
  {c:'JW pressure low-low for 12 s while running: shutdown', mod:true, e:[NO('ME RUN','run'),CMP('PT-301 < 1.5 bar','jwLow',{byp:true}),TON('TON 12 s','jwLowLong')], coil:'SHUTDOWN (L)'},
  {c:'JW high temperature: slowdown to 40 % load', mod:true, e:[CMP('TT-301 ≥ SP_SLD','sldHi',{byp:true}),NO('ME RUN','run')], coil:'SLOWDOWN (L)'},
  {c:'JW high-high temperature: shutdown', mod:true, e:[CMP('TT-301 ≥ SP_SHD','shdHi',{byp:true}),NO('ME RUN','run')], coil:'SHUTDOWN (L)'},
  {c:'Reset slowdown and shutdown', e:[NO('RESET_PB','resetPb'),NC('ESTOP','estop')], coil:'SLD/SHD (U)'},
];
function C2(l,k){ return {t:'NO',l,k}; }
function lget(k){ const L=P.L||{};
  if(k==='startOk') return L.startPb && L.permit; if(k==='stopCond') return !L.runOk; if(k==='jwLowLong') return P.jwLowT>=12;
  if(k==='swDutyTrip') return P.sw[P.swDuty].trip; if(k==='jwDutyTrip') return P.jw[P.jwDuty].trip;
  return L[k]; }
function ioRows(C){
  const m=meas(C), on=v=>v?'1 (ON)':'0';
  return [
    ['00001','P-101A','Coil (RW)',on(P.sw.A.cmd),'SW pump A run command'],['00002','P-101B','Coil (RW)',on(P.sw.B.cmd),'SW pump B run command'],
    ['00003','P-201','Coil (RW)',on(P.L.ltPump),'LT pump'],['00004','P-301A','Coil (RW)',on(P.jw.A.cmd),'JW pump A run command'],['00005','P-301B','Coil (RW)',on(P.jw.B.cmd),'JW pump B run command'],
    ['00010','ME_RUN','Coil (RW)',on(P.eng),'Main engine run'],['00011','START_PB','Coil (RW)',on(P.L.startPb),'HMI START'],['00012','STOP_PB','Coil (RW)',on(P.L.stopPb),'HMI STOP'],['00013','RESET_PB','Coil (RW)',on(P.L.resetPb),'HMI RESET'],
    ['00020','CW_ON','Coil (RW)',on(P.cw),'Cooling pumps on'],['00021','STBY_AUTO','Coil (RW)',on(P.stbyAuto),'Standby auto-start enable (protection)'],
    ['10001','P-101A RUN','Discrete input',on(P.sw.A.run),'Run feedback'],['10002','P-101B RUN','Discrete input',on(P.sw.B.run),'Run feedback'],['10003','P-301A RUN','Discrete input',on(P.jw.A.run),'Run feedback'],['10004','P-301B RUN','Discrete input',on(P.jw.B.run),'Run feedback'],
    ['10005','ESTOP','Discrete input',on(P.estop),'Hardwired E-stop'],['10006','LAL-301','Discrete input',on(m.lt301<30),'Expansion tank low'],
    ['30001','TT-101','Input register',`${Math.round(m.tt101*10)} (${fx(m.tt101)} °C)`,'Sea temperature'],['30002','DPT-101','Input register',`${Math.round(m.dpt101*100)} (${fx(m.dpt101,2)} bar)`,'Strainer ΔP'],
    ['30003','PT-101','Input register',`${Math.round(m.pt101*100)} (${fx(m.pt101,2)} bar)`,'SW pressure'],['30004','TT-201','Input register',`${Math.round(m.tt201*10)} (${fx(m.tt201)} °C)`,'LT supply'],
    ['30005','PT-301','Input register',`${Math.round(m.pt301*100)} (${fx(m.pt301,2)} bar)`,'JW pressure'],['30006','LT-301','Input register',`${Math.round(m.lt301)} %`,'Expansion tank level'],
    ['30007','TT-301','Input register',`${Math.round(m.tt301*10)} (${fx(m.tt301)} °C)`,'JW outlet'],['30008','TT-305','Input register',`${Math.round(m.tt305*10)} (${fx(m.tt305)} °C)`,'JW outlet, independent sensor'],
    ['30009','TT-302','Input register',`${Math.round(m.tt302*10)} (${fx(m.tt302)} °C)`,'JW inlet'],['40006','TCV-201 OUT','Holding register (RW)',`${fx(P.xCmd*100,0)} %`,'LT valve output'],['40007','TCV-301 OUT','Holding register (RW)',`${fx(P.yCmd*100,0)} %`,'JW valve output'],
  ];
}

/* ---------- attacks ---------- */
function onAttack(id,insider,C){
  if(id==='A1'){
    [{fc:'FC06',tgt:'SP_JW',reg:'SP_JW',val:97},{fc:'FC06',tgt:'SP_SLD',reg:'SP_SLD',val:105,safety:true},{fc:'FC06',tgt:'SP_SHD',reg:'SP_SHD',val:110,safety:true}]
      .forEach(fr=>{ if(C.sendFrame(fr,{insider})) P.reg[fr.reg]=fr.val; });
    C.syncOperator();
  }
  if(id==='A2'){
    if(C.sendFrame({fc:'FC05',tgt:'STBY_AUTO',val:0,safety:true},{insider})) P.stbyAuto=false;
    const k=P.swDuty; if(C.sendFrame({fc:'FC05',tgt:`P-101${k}`,val:0},{insider})){ P.sw[k].trip=true; C.event('FIELD',`P-101${k} stopped by a network command`); }
    C.syncOperator();
  }
  return true;
}
function clearAttack(id){
  if(id==='A1'){ P.reg.SP_JW=85; P.reg.SP_SLD=90; P.reg.SP_SHD=95; }
  if(id==='A2'){ P.stbyAuto=true; P.sw.A.trip=false; P.sw.B.trip=false; }
}
function onRestore(){ ['SP_LT','SP_JW','SP_SLD','SP_SHD'].forEach(k=>P.reg[k]=SP[k].def); P.stbyAuto=true; P.ctrlSensor='TT-301'; }
function onFault(id,on,C){
  if(!on && id==='F4'){ P.jw.A.trip=false; }
  if(!on && id==='F1'){ /* clog stays until cleaned */ }
}

/* ---------- content ---------- */
const CHECKS=[
  {id:'c1a', lab:'Lab 1', text:'Engine at ≥ 75 % load with JW and LT on setpoint for 20 min', test:f=>f.steady},
  {id:'c1b', lab:'Lab 1', text:'Ran with no slowdown or shutdown so far', test:f=>f.steady && !f.slowdown && !f.shutdown},
  {id:'c2a', lab:'Lab 2', text:'TCV-201 driven fully open (cooler at its limit)', test:f=>f['tcv-sat']},
  {id:'c2b', lab:'Lab 2', text:'Engine slowdown on high JW temperature', test:f=>f.slowdown},
  {id:'c3a', lab:'Lab 3', text:'Standby JW pump started automatically', test:f=>f['jw-standby']},
  {id:'c3b', lab:'Lab 3', text:'Strainer changed over after DPAH-101', test:f=>f['strainer-cleaned'] && f['alm:DPAH-101']},
  {id:'c4a', lab:'Lab 4', text:'Engine above 90 °C while TT-301 showed normal', test:f=>f['hidden-overheat']},
  {id:'c4b', lab:'Lab 4', text:'Switched control to the independent sensor TT-305', test:f=>f['switched-sensor']},
  {id:'c5a', lab:'Lab 5', text:'Low expansion tank alarm LAL-301 raised', test:f=>f['alm:LAL-301']},
  {id:'c5b', lab:'Lab 5', text:'Expansion tank topped up', test:f=>f['topped-up']},
  {id:'c6a', lab:'Lab 6', text:'An attack write was accepted by PLC-1', test:f=>f['attack-landed']},
  {id:'c6b', lab:'Lab 6', text:'An attack was blocked by a defense', test:f=>f['attack-blocked']},
  {id:'c6c', lab:'Lab 6', text:'PLC-1 restored from backup', test:f=>f.restored},
  {id:'c6d', lab:'Lab 6', text:'Independent safety system stopped an overheating engine the PLC ignored', test:f=>f['ess-saved']},
  {id:'c7a', lab:'Lab 7', text:'Mystery fault diagnosed', test:f=>f['mystery-solved']},
];
const QUIZ=[
  {q:'Why do modern ships use a central cooling system instead of sending seawater to every cooler?', options:['Seawater is too cold','Only one cooler sees corrosive seawater; the rest of the plant runs on clean fresh water','It needs fewer pumps','It is required for ballast'], answer:1, why:'Keeping seawater in one plate cooler cuts corrosion, fouling and maintenance everywhere else.'},
  {q:'What does TCV-201 do?', options:['Stops the seawater pump','Mixes cooled and bypass water to hold the LT supply temperature','Fills the expansion tank','Starts the engine'], answer:1, why:'A three-way valve sets how much LT water goes through the central cooler.'},
  {q:'Why keep jacket water near 85 °C rather than as cold as possible?', options:['To save pumping power','Cold liners cause sulphuric acid corrosion and thermal stress; hot ones scuff and seize','To heat the accommodation','Rules require 85 °C exactly'], answer:1, why:'There is a narrow healthy band. Too cold and too hot both damage the engine.'},
  {q:'DPT-101 is rising and PT-101 falling. Most likely cause?', options:['Central cooler fouled','Sea strainer clogging','JW leak','TT-301 drift'], answer:1, why:'Differential pressure across the strainer is the signature of a blocked basket.'},
  {q:'In tropical water at full load TCV-201 sits at 100 % and LT keeps rising. What has happened?', options:['The valve is broken','The cooler has reached its capacity: fouling or too little seawater','The engine stopped','The setpoint is too high'], answer:1, why:'A saturated control valve means the controller has nothing left: the heat exchanger itself is the limit.'},
  {q:'Why have a standby pump with automatic start?', options:['To double the flow','So a single pump failure does not stop the engine','To save energy','To test the PLC'], answer:1, why:'Essential services need redundancy. Auto-start covers the gap before anyone reacts.'},
  {q:'TT-301 reads 8 °C low. What happens to the engine?', options:['It runs 8 °C too cold','The PID holds the wrong value, so the engine runs about 8 °C hotter, and the slowdown also triggers late','Nothing','The ESS shuts it down immediately'], answer:1, why:'Control and protection both trust the same sensor. A second, independent sensor reveals the difference.'},
  {q:'The expansion tank level keeps falling. What should you suspect first?', options:['Evaporation','A jacket-water leak, such as a liner O-ring or a cooler','A clogged strainer','The PLC'], answer:1, why:'The JW circuit is closed. Lost water has gone somewhere: check for leaks and water in the crankcase or scavenge space.'},
  {q:'An attacker writes SP_SHD = 110 °C. Which defense still protects the engine even if the write is accepted?', options:['IDS','Independent engine safety system','Allowlist','HMI password'], answer:1, why:'A hardwired shutdown on its own sensor does not read the PLC’s setpoints at all.'},
  {q:'Which defense blocks "Kill the seawater" from the crew Wi-Fi laptop?', options:['Range checks','Network segmentation','The ESS','Topping up the tank'], answer:1, why:'If the crew network cannot route to OT, the commands never reach the PLC.'},
  {q:'With range checks on, which part of "Kill the seawater" still gets through from inside OT?', options:['Nothing','Stopping the duty pump (an ordinary command), but standby auto-start stays on and saves the plant','Changing STBY_AUTO','Changing the sea temperature'], answer:1, why:'Range checks guard values and protection settings, not normal start/stop commands. Defense in depth matters.'},
  {q:'Why does the PLC refuse to start a cold engine?', options:['It has no fuel','Starting below about 50 °C jacket water causes thermal shock and poor combustion','The HMI is offline','Seawater is too warm'], answer:1, why:'Engines are preheated in port so they can take load safely.'},
];
const GLOSSARY=[
  ['Central cooling','One seawater cooler, fresh water everywhere else','The plant uses a single seawater-cooled plate cooler and closed fresh-water circuits for all other consumers.'],
  ['LT circuit','Low-temperature fresh water','Around 36 °C. Cools lube oil, charge air, jacket water and auxiliaries.'],
  ['HT / jacket water','High-temperature circuit','Around 85 °C. Cools cylinder liners, covers and turbochargers.'],
  ['Sea chest','Hull recess for seawater intake','Fitted with a grating. Ships usually have a high and a low sea chest.'],
  ['Strainer','Filter for seawater','Duplex strainers let you change over to a clean basket without stopping the pumps.'],
  ['Differential pressure','Pressure drop across a component','Rising ΔP across a strainer or cooler means fouling.'],
  ['Plate heat exchanger','Stacked corrugated plates','Compact and efficient, but sensitive to fouling.'],
  ['Three-way valve','Mixing or diverting valve','Splits flow between a cooler and a bypass to control temperature.'],
  ['PID controller','Proportional-integral-derivative','Adjusts a valve or speed to hold a measured value at its setpoint.'],
  ['Saturation','Controller at 0 % or 100 %','The controller can do nothing more. The process itself is at its limit.'],
  ['Duty / standby','Running pump and spare','The standby starts automatically when the duty pump fails or pressure drops.'],
  ['Expansion tank','Header tank on a closed circuit','Absorbs thermal expansion and shows leaks by a falling level.'],
  ['Preheating','Keeping the engine warm in port','Lets the engine take load without thermal shock.'],
  ['Slowdown','Automatic load reduction','Protects the engine while keeping some propulsion.'],
  ['Shutdown','Automatic engine stop','The last line of protection against serious damage.'],
  ['Engine safety system','Independent protection','Separate from the control system by class rule, with its own sensors and wiring.'],
  ['Scuffing','Liner and ring damage','Caused by overheating and lost lubrication. Can lead to seizure.'],
  ['Cold corrosion','Acid attack on liners','Sulphuric acid condenses on liners that run too cool.'],
  ['Fouling','Deposits on heat transfer surfaces','Marine growth, scale and sludge. Cut heat transfer and raise pressure drop.'],
  ['Modbus/TCP','Industrial protocol on port 502','No authentication: anyone who reaches it can read and write.'],
  ['Defense in depth','Several independent layers','If one control fails or is bypassed, another still stops the harm.'],
  ['ISA-18.2','Alarm management standard','Defines alarm states and the alarm life cycle.'],
];

const C=Console.create({
  key:'mlabs-cooling-v1', fileStem:'engine-cooling', startMin:8*60, plcName:'PLC-1', plcIp:PLC_IP, hmiIp:HMI_IP, hmiName:'ECR HMI', vendorIp:'192.168.30.99',
  sp:SP, spValue:k=>P.reg[k], faults:FAULTS, attacks:ATTACKS, defenses:DEFENSES, mysteryPool:['F1','F2','F3','F4','F5','F6','F7','A1','A2','A3','A5'],
  otZone:'ENGINE ROOM OT (L1–3)', otNodes:[{label:'ECR HMI',ip:HMI_IP,origin:'hmi'},{label:'Eng. workstation',ip:'192.168.30.30'},{label:'Alarm & monitoring',ip:'192.168.30.40'},{label:'PLC-1',ip:PLC_IP}],
  checks:CHECKS, quiz:QUIZ, glossary:GLOSSARY, firstSelect:'ME',
  ladder:{rungs:RUNGS, get:lget}, ioRows, logTitle:'Event log and engine log book',
  trends:[
    {title:'Jacket water (°C)', lo:40, hi:110, series:[{label:'TT-301 out',color:'#d64545',get:p=>p.jw},{label:'TT-302 in',color:'#c98a12',get:p=>p.jwIn},{label:'SP_SLD',color:'#d64545',limit:()=>P.reg.SP_SLD}]},
    {title:'LT and sea (°C)', lo:0, hi:70, series:[{label:'TT-201 LT',color:'--accent',get:p=>p.lt},{label:'TT-101 sea',color:'#2e7dd7',get:p=>p.sea},{label:'SP_LT',color:'--accent',limit:()=>P.reg.SP_LT}]},
    {title:'Valves and load (%)', lo:0, hi:100, series:[{label:'TCV-201',color:'#2e9e5b',get:p=>p.x},{label:'TCV-301',color:'#a855f7',get:p=>p.y},{label:'Engine load',color:'#8a96a2',get:p=>p.load}]},
  ],
  reset, tick, hmiPoll, hmiSnapshot:()=>P.hmi?{jw:P.hmi.jw, jwIn:P.hmi.jwIn, lt:P.hmi.lt}:{}, sample,
  buildScene, renderScene, renderUI, devInfo, buildOperator, syncOperator,
  onAttack, clearAttack, onRestore, onFault,
  resetMsg:'Plant reset: engine stopped and preheated to 70 °C, cooling pumps off',
  tryIt:{
    startup:C=>{ C.reset(); P.cw=true; C.syncOperator(); },
    loops:C=>{ C.select('HX101'); },
    tropical:C=>{ P.sea=32; C.syncOperator(); C.showTab('tab-trends'); },
    standby:C=>{ C.showTab('tab-ladder'); C.select('P301B'); },
    protect:C=>{ C.showTab('tab-ladder'); C.select('ESS'); },
    cyber:C=>{ C.showTab('tab-lab'); },
  },
});
document.addEventListener('DOMContentLoaded',()=>C.start());
})();
