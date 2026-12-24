/* Lab 05 — Power Management & Generator Sync: three diesel generators, switchboard, PMS PLC, scene and lab content */
(function(){
'use strict';
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const wrapA=a=>((a%360)+540)%360-180;
const PLC_IP='192.168.50.10', HMI_IP='192.168.50.20';
const PR=1000;          // rated kW per generator
const DROOP=2.4;        // Hz from no load to full load (4 % droop)
const PT1=150, PT2=200, BTKW=1200;
const GX=[0,170,420,670];

const SP={
  SYNC_WIN:{hr:40001, def:10, min:5, max:20, unit:'°', desc:'Sync-check phase window for breaker closing'},
  STBY_SP:{hr:40002, def:85, min:60, max:95, unit:'%', desc:'Start the standby generator above this load'},
  PT_SP:{hr:40003, def:100, min:90, max:110, unit:'%', desc:'Preferential trip: shed non-essential load above this generator load'},
};
const FAULTS=[
  {id:'F1', name:'DG-2 fuel rack stuck at zero', desc:'DG-2 gets no fuel. On the busbar it is driven as a motor by the others.'},
  {id:'F2', name:'DG-1 AVR failure', desc:'The automatic voltage regulator fails. DG-1 makes only 380 V.'},
  {id:'F3', name:'DG-3 fails to start', desc:'A hidden failure: low starting-air pressure. The standby set cranks but never fires.'},
  {id:'F4', name:'Breaker CB-2 fails to close', desc:'The closing spring mechanism is jammed.'},
  {id:'F5', name:'DG-1 governor ignores lower pulses', desc:'The speed setting creeps up and the PMS cannot bring it down. DG-1 hogs the load.'},
  {id:'F6', name:'Sync-check function failed (always permits)', desc:'A hidden failure: breakers can be closed at any phase angle.'},
];
const ATTACKS=[
  {id:'A1', name:'Open all generator breakers (blackout)', desc:'FC05 CB-1 = 0, CB-2 = 0, CB-3 = 0. The ship loses all main power.'},
  {id:'A2', name:'Overload the plant', desc:'FC05 STBY_AUTO = 0 and PT_AUTO = 0, then BT_START = 1. The bow thruster starts with no spare generator and no load shedding.'},
  {id:'A3', name:'Out-of-phase close (Aurora-style)', desc:'FC06 SYNC_WIN = 180°, starts DG-3, speeds it up and closes CB-3 at about 120° out of phase.', persist:true},
  {id:'A4', name:'Spoof the HMI (man-in-the-middle)', desc:'ARP poisoning freezes the frequency, voltage and kW shown on the switchboard HMI.', kind:'mitm'},
  {id:'A5', name:'Flood Modbus/TCP (denial of service)', desc:'The HMI times out. Breaker and engine commands from the HMI fail.', kind:'dos'},
  {id:'A6', name:'Malicious PLC program download', desc:'New logic removes standby start, preferential trips and the software sync check.', kind:'prog', frame:{val:'pms_v5.2 → v5.2-x'}},
];
const DEFENSES=[
  {id:'seg',   name:'Network segmentation', desc:'Firewall blocks the business and crew network from routing to OT.'},
  {id:'allow', name:'Modbus allowlist', desc:'Only the switchboard HMI and the engineering workstation may talk to PMS-1.'},
  {id:'range', name:'PLC range checks and write-protected safety config', desc:'Rejects out-of-range setpoints and network writes to protection settings.'},
  {id:'key',   name:'PLC key switch in RUN', desc:'Program downloads are refused unless the key is turned to PROG.'},
  {id:'ids',   name:'OT intrusion detection (IDS)', desc:'Alarms on unknown hosts, downloads, floods and abnormal writes it can see.'},
  {id:'sbo',   name:'Select-before-operate with local confirm', desc:'A network breaker command must be confirmed at the switchboard before it operates.'},
  {id:'hw25',  name:'Hardwired sync-check relay (ANSI 25)', desc:'A relay in the closing circuit blocks any close beyond 15°, whatever the PLC says.'},
];

/* ---------- plant ---------- */
let P;
function gen(on){ return {cmd:on, st:on?'running':'stopped', tSt:0, fset:61.26, f:on?60:0, V:on?440:0, cb:on, ph:0, P:on?525:0, rpT:0, ocT:0, damaged:false, sync:false, syncBy:'', ang:0}; }
function reset(C){
  P={ g:[null,gen(true),gen(true),gen(false)], fbus:60, Vbus:440, live:true, prevLive:true, auto:true, base:700, pt1:true, pt2:true, bt:0, btOn:false, btReq:false, btWait:false,
    stbyAuto:true, ptAuto:true, sel:3, ufT:0, hiT:0, ptT:0, deadT:0, black0:-1,
    reg:Object.fromEntries(Object.entries(SP).map(([k,d])=>[k,d.def])),
    tot:{blackouts:0, blackSec:0, oop:0, damaged:[], shed:0, maxLoad:52, lastRestore:null}, shareT:0, manualSynced:0, a3:null, L:{}, hmi:null, ang:{bt:0} };
}
const F=(C,id)=>C.fault(id);
const onBus=()=>[1,2,3].filter(i=>P.g[i].cb && P.g[i].st==='running');
function load(){ return P.live? P.base+(P.pt1?PT1:0)+(P.pt2?PT2:0)+P.bt : 0; }
function capacity(){ return onBus().length*PR; }
function dphi(i){ return P.live? P.g[i].ph : 0; }
function genName(i){ return `DG-${i}`; }

function tryClose(C,i,who){
  const g=P.g[i], S=C.S;
  if(g.cb) return true;
  if(g.st!=='running'){ C.event('PLC',`CB-${i} close refused: ${genName(i)} not running`); return false; }
  if(i===2 && F(C,'F4')){ C.event('FIELD','CB-2 did not close: closing mechanism jammed'); return false; }
  if(P.live){
    const df=g.f-P.fbus, dv=Math.abs(g.V-P.Vbus), ph=Math.abs(dphi(i));
    const swOk= S.logicMod || F(C,'F6') || (ph<=P.reg.SYNC_WIN && Math.abs(df)<=0.2 && dv<=22);
    if(!swOk){ C.event('PLC',`CB-${i} close refused by sync check: Δφ ${fx(ph,0)}°, Δf ${fx(df,2)} Hz, ΔV ${fx(dv,0)} V`); return false; }
    if(S.defense.hw25 && (ph>15 || Math.abs(df)>0.3)){ C.event('PLC',`CB-${i} close blocked by the hardwired sync-check relay (Δφ ${fx(ph,0)}°)`); if(who==='ATTACK') C.flag('hw25-saved'); return false; }
    g.cb=true; g.P=0;
    if(ph>30){ P.tot.oop++; C.flag('oop'); C.event('TRIP',`OUT-OF-PHASE CLOSE on CB-${i} at ${fx(ph,0)}°: current and torque surge`);
      P.fbus-=Math.min(2.5,ph/60);
      if(ph>60){ g.damaged=true; g.cb=false; g.cmd=false; g.st='stopped'; P.tot.damaged.push(genName(i)); C.event('TRIP',`${genName(i)} DAMAGED: coupling and stator windings. Breaker tripped on overcurrent, engine stopped.`); return false; } }
    else C.event(who==='OPER'?'OPER':'PLC',`CB-${i} closed: ${genName(i)} synchronised at Δφ ${fx(ph,0)}°, Δf ${fx(df,2)} Hz`);
    if(who==='OPER' && ph<=10){ C.flag('manual-sync-good'); P.manualSynced=i; }
    if(who==='PMS') C.flag('auto-sync');
  } else {
    if(g.V<400){ C.event('PLC',`CB-${i} dead-bus close refused: voltage ${fx(g.V,0)} V`); return false; }
    g.cb=true; P.live=true; P.fbus=g.f; C.event(who==='OPER'?'OPER':'PLC',`CB-${i} closed onto the dead bus: ${genName(i)} supplying the switchboard`);
  }
  g.sync=false; return true;
}
function openCb(C,i,why){ const g=P.g[i]; if(!g.cb) return; g.cb=false; C.event(why.startsWith('OPER')?'OPER':'TRIP',`CB-${i} opened: ${why.replace(/^OPER:?\s*/,'')}`); }
function startGen(C,i,who){ const g=P.g[i]; if(g.damaged){ C.event('PLC',`${genName(i)} cannot start: damaged`); return; } if(g.cmd) return; g.cmd=true; g.st='cranking'; g.tSt=C.S.t; g.fset=60.3; C.event(who==='OPER'?'OPER':'PLC',`${genName(i)} start${who==='OPER'?'':' (PMS)'}`); }

function pms(dt,C){
  const S=C.S, mod=S.logicMod, L=P.L, B=onBus(), ld=load(), cap=capacity(), pct=cap?100*ld/cap:0;
  L.auto=P.auto; L.stbyAuto=P.stbyAuto; L.ptAuto=P.ptAuto; L.dead=!P.live;
  L.hiLoad=pct>P.reg.STBY_SP; P.hiT=L.hiLoad?P.hiT+dt:0; L.hiTon=P.hiT>=5;
  const nextStby=()=>[1,2,3].find(i=>!P.g[i].cmd && !P.g[i].damaged);
  // standby start on high load or blackout
  if(P.stbyAuto && !mod && P.auto && (L.hiTon || (L.dead && ![1,2,3].some(i=>P.g[i].st==='running'||P.g[i].st==='cranking')))){
    const n=nextStby(); if(n){ startGen(C,n,'PMS'); P.g[n].sync=true; P.g[n].syncBy='PMS'; C.event('PLC',L.dead?`Blackout: standby ${genName(n)} started`:`Load ${fx(pct,0)} % > STBY_SP: standby ${genName(n)} started`); P.hiT=0; }
  }
  // dead-bus close
  P.deadT= L.dead? P.deadT+dt : 0;
  if(L.dead && P.auto && P.stbyAuto && !mod && P.deadT>1){ const r=[1,2,3].find(i=>P.g[i].st==='running' && !P.g[i].cb && P.g[i].V>=400); if(r) tryClose(C,r,'PMS'); }
  // auto-synchroniser
  [1,2,3].forEach(i=>{ const g=P.g[i];
    if(!g.sync || g.cb || g.st!=='running' || !P.live) return;
    if(!P.auto && g.syncBy==='PMS'){ g.sync=false; return; }
    g.fset+= clamp((P.fbus+0.1)-g.fset,-0.5*dt,0.5*dt);
    const ph=Math.abs(dphi(i)); if(ph<4 && Math.abs(g.f-P.fbus)<0.2) tryClose(C,i,'PMS');
  });
  // load sharing and frequency control
  L.share=P.auto && B.length>0;
  if(L.share){ const pav=ld/B.length;
    B.forEach(i=>{ const g=P.g[i]; let d=dt*(0.25*(60-P.fbus)+0.0006*(pav-g.P)); if(i===1 && F(C,'F5')) d=Math.max(0,d); g.fset=clamp(g.fset+d,58,63); }); }
  if(F(C,'F5') && P.g[1].st==='running') P.g[1].fset=Math.min(63,P.g[1].fset+0.02*dt);
  // preferential trips
  const maxP=B.length? Math.max(...B.map(i=>P.g[i].P)) : 0;
  L.over=maxP>P.reg.PT_SP*PR/100; P.ptT=L.over?P.ptT+dt:0; L.ptTon=P.ptT>=3;
  if(L.ptTon && P.ptAuto && !mod){
    if(P.pt1){ P.pt1=false; P.ptT=0; P.tot.shed++; C.flag('pref-trip'); C.event('PLC',`Preferential trip 1: galley and A/C shed (${PT1} kW), generator load ${fx(maxP/10,0)} %`); }
    else if(P.pt2){ P.pt2=false; P.ptT=0; P.tot.shed++; C.flag('pref-trip'); C.event('PLC',`Preferential trip 2: reefer group shed (${PT2} kW)`); }
  }
  // heavy consumer: bow thruster start request
  L.btReq=P.btReq; L.btSpare=cap-ld-(P.btOn?0:BTKW)>=0 && (ld+(P.btOn?0:BTKW))<=0.85*cap;
  if(P.btReq && !P.btOn){
    if(L.btSpare){ P.btOn=true; P.btReq=false; C.event('PLC',`Bow thruster start permitted: ${fx(cap-ld,0)} kW spare`); if(P.btWait) C.flag('bt-ok'); P.btWait=false; }
    else if(!P.btWait){ P.btWait=true; const n=nextStby(); if(n && P.auto){ startGen(C,n,'PMS'); P.g[n].sync=true; P.g[n].syncBy='PMS'; C.event('PLC',`Bow thruster request: not enough spare power, starting ${genName(n)} first`); } else C.event('PLC','Bow thruster request blocked: not enough spare power and no standby generator'); }
  }
  // protection relays (in PMS-1)
  B.forEach(i=>{ const g=P.g[i];
    g.rpT= g.P<-0.08*PR? g.rpT+dt : 0; if(g.rpT>=5){ g.rpT=0; openCb(C,i,`reverse power on ${genName(i)} (${fx(g.P,0)} kW)`); C.flag('rp-trip'); g.rpAlarm=C.S.t; }
    g.ocT= g.P>1.1*PR? g.ocT+dt : 0; if(g.ocT>=6){ g.ocT=0; openCb(C,i,`overcurrent on ${genName(i)} (${fx(g.P/10,0)} % load)`); }
  });
  L.uf=P.live && P.fbus<57; P.ufT=L.uf?P.ufT+dt:0;
  if(P.ufT>=2){ P.ufT=0; B.forEach(i=>openCb(C,i,`under-frequency ${fx(P.fbus,1)} Hz`)); }
  L.rpAny=B.some(i=>P.g[i].rpT>0); L.syncWin=true;
}

function physics(dt,C){
  const S=C.S;
  [1,2,3].forEach(i=>{ const g=P.g[i];
    if(g.cmd && g.st==='cranking' && S.t-g.tSt>=6){ if(i===3 && F(C,'F3')){ if(S.t-g.tSt>=12){ g.cmd=false; g.st='stopped'; C.event('FIELD','DG-3 failed to start: start attempt timed out'); g.failT=S.t; } } else { g.st='running'; g.f=g.fset; C.event('PLC',`${genName(i)} running at ${fx(g.f,1)} Hz`); } }
    if(!g.cmd && g.st!=='stopped'){ g.st='stopped'; if(g.cb) openCb(C,i,`${genName(i)} stopped`); }
    const tgtV= g.st==='running'? (i===1&&F(C,'F2')?380:440) : 0; g.V+=(tgtV-g.V)*Math.min(1,dt/0.8);
    if(g.st!=='running'){ g.f=Math.max(0,g.f-dt*6); g.P=0; }
    else if(!g.cb){ g.f+=(g.fset-g.f)*Math.min(1,dt/1.5); g.P=0; }
  });
  const B=onBus();
  const wasLive=P.prevLive;
  if(!B.length){ P.live=false; }
  if(P.live){
    const ld=load(); let fixedP=0; const norm=[];
    B.forEach(i=>{ if(i===2 && F(C,'F1')) fixedP+=-110; else norm.push(i); });
    const fT= norm.length? (norm.reduce((s,i)=>s+P.g[i].fset,0)-DROOP*(ld-fixedP)/PR)/norm.length : 45;
    P.fbus+=(fT-P.fbus)*Math.min(1,dt/0.6);
    B.forEach(i=>{ const g=P.g[i]; g.f=P.fbus; g.P= (i===2&&F(C,'F1'))? -110 : (g.fset-P.fbus)/DROOP*PR; });
    P.Vbus=B.reduce((s,i)=>s+P.g[i].V,0)/B.length;
    if(P.fbus<52){ B.forEach(i=>openCb(C,i,'bus collapse')); P.live=false; }
  }
  if(!P.live){ P.fbus=0; P.Vbus=0; P.bt=0; P.btOn=false; }
  if(wasLive && !P.live){ P.black0=S.t; P.tot.blackouts++; C.flag('blackout'); C.event('TRIP','BLACKOUT: main switchboard dead. Emergency generator supplies emergency lighting and steering.'); P.pt1=false; P.pt2=false; }
  if(!wasLive && P.live && P.black0>=0){ const d=S.t-P.black0; P.tot.lastRestore=d; C.event('PLC',`Power restored after ${fx(d,0)} s (SOLAS: within 45 s)`); if(d<=45) C.flag('blackout-recovered'); P.black0=-1; }
  if(!P.live) P.tot.blackSec+=dt;
  P.prevLive=P.live;
  // phase of off-bus machines relative to the bus
  [1,2,3].forEach(i=>{ const g=P.g[i]; if(!g.cb && g.st==='running' && P.live){ g.ph=wrapA(g.ph+360*(g.f-P.fbus)*dt); } else if(g.cb) g.ph=0; g.ang=(g.ang+g.f*6*dt)%360; });
  // bow thruster ramp
  const tgt=P.btOn&&P.live?BTKW:0; P.bt+=clamp(tgt-P.bt,-400*dt,240*dt);
  // statistics
  const cap=capacity(); if(cap) P.tot.maxLoad=Math.max(P.tot.maxLoad,100*load()/cap);
  if(!P.auto && P.manualSynced && P.g[P.manualSynced].cb && B.length>=2){ const ps=B.map(i=>P.g[i].P); if(Math.max(...ps)-Math.min(...ps)<0.05*PR && Math.abs(P.fbus-60)<0.3){ P.shareT+=dt; if(P.shareT>=20) C.flag('shared'); } else P.shareT=0; }
  // A3 attack sequence
  const a=P.a3;
  if(a && C.attackOn('A3')){
    const g=P.g[3];
    if(a.phase==='start'){ if(g.cb && C.sendFrame({fc:'FC05',tgt:'CB-3',val:0,cb:true},{insider:a.insider})) openCb(C,3,'network command'); if(!g.cmd && C.sendFrame({fc:'FC05',tgt:'DG3_START',val:1},{insider:a.insider})) startGen(C,3,'PMS'); g.sync=false; a.phase='wait'; }
    else if(a.phase==='wait' && g.st==='running' && !g.cb && P.live){ g.fset=P.fbus+0.15; const ph=g.ph; if(g.V>430 && Math.abs(g.f-P.fbus)<0.2 && ph>110 && ph<130){ a.phase='done';
      if(C.sendFrame({fc:'FC05',tgt:'CB-3',val:1,cb:true,idsMsg:'FC05 close CB-3 from {src}'},{insider:a.insider})){ const ok=tryClose(C,3,'ATTACK'); if(!ok && !C.S.defense.hw25) C.flag('attack-blocked'); } } }
  }
}
function evalAlarms(C){
  const A=(id,on,txt,pr)=>C.setAlarm(id,on,txt,pr), B=onBus(), cap=capacity(), pct=cap?100*load()/cap:0;
  A('BLACKOUT',!P.live,'Main switchboard dead',1);
  A('FAL',P.live && P.fbus<58.5,'Bus frequency low',1);
  A('VAL',P.live && P.Vbus<410,'Bus voltage low',2);
  A('XA-LOAD',P.live && pct>95,'Generators overloaded',1);
  [1,2,3].forEach(i=>{ const g=P.g[i];
    A('RP-'+i, g.rpAlarm!=null && C.S.t-g.rpAlarm<20, `${genName(i)} reverse power trip`,1);
    A('VAL-'+i, g.st==='running' && g.V<410 && C.S.t-g.tSt>10, `${genName(i)} voltage low (AVR)`,2);
    A('XA-DG'+i, g.damaged || (g.failT!=null && C.S.t-g.failT<30), g.damaged?`${genName(i)} damaged`:`${genName(i)} failed to start`,1); });
  A('PT-TRIP',P.live && (!P.pt1||!P.pt2),'Preferential trip: non-essential load shed',3);
}
function tick(dt,C){ pms(dt,C); physics(dt,C); evalAlarms(C); }

/* ---------- HMI ---------- */
function hmiPoll(C){
  const M=C.S.mitm;
  P.hmi={ f:M?M.f:P.fbus, V:M?M.V:P.Vbus, kw:M?M.kw:load(), g:[0,1,2,3].map(i=>i?{st:P.g[i].st, cb:P.g[i].cb, P:M?M.g[i]:P.g[i].P, f:P.g[i].f, V:P.g[i].V}:null),
    cap:capacity(), bt:P.bt, pt1:P.pt1, pt2:P.pt2, auto:P.auto };
}
function sample(){ const h=P.hmi; if(!h) return null; return {f:h.live===false?0:h.f, p1:h.g[1].P/10, p2:h.g[2].P/10, p3:h.g[3].P/10, kw:h.kw/10, ph:P.g[P.sel].cb?0:P.g[P.sel].ph}; }

/* ---------- scene ---------- */
const R={};
function tag(x,y,t,anchor){ return `<text class="sc-tag tl" x="${x}" y="${y}"${anchor?` style="text-anchor:${anchor}"`:''}>${t}</text>`; }
function disp(id,x,y,w,txt){ return `<rect class="sc-disp" x="${x}" y="${y}" width="${w}" height="17" rx="3"/><text class="sc-dtxt" id="${id}" x="${x+w/2}" y="${y+9}">${txt}</text>`; }
function genset(i){
  const x=GX[i];
  return `<g class="dev" data-dev="DG${i}" tabindex="0" role="button" aria-label="Diesel generator DG-${i}">
    <rect x="${x-110}" y="52" width="112" height="70" rx="6" fill="url(#pmEng)" stroke="#2b343c"/>
    ${[0,1,2,3,4,5].map(k=>`<rect x="${x-104+k*17}" y="42" width="13" height="14" rx="2" fill="url(#pmSteel)" stroke="#6b7782"/>`).join('')}
    <rect x="${x-100}" y="70" width="80" height="10" rx="2" fill="#3b4650"/><circle id="gled${i}" cx="${x-94}" cy="106" r="4" fill="#5a6470"/>
    <text class="sc-light" x="${x-54}" y="110">DG-${i}</text>
    <rect x="${x+2}" y="58" width="68" height="58" rx="10" fill="url(#pmAlt)" stroke="#2b343c"/>
    <g id="fan${i}">${[0,1,2,3,4,5].map(k=>`<line x1="${x+36}" y1="87" x2="${x+36}" y2="69" stroke="#cfd8df" stroke-width="2" transform="rotate(${k*60} ${x+36} 87)"/>`).join('')}</g>
    <circle cx="${x+36}" cy="87" r="5" fill="#cfd8df"/>
    ${tag(x-40,34,`DG-${i} · 1000 kW`)}</g>
  ${disp('dKw'+i,x-110,128,66,'0 kW')}${disp('dHz'+i,x-40,128,116,'60.00 Hz 440 V')}
  <line id="cab${i}" x1="${x+36}" y1="116" x2="${x+36}" y2="172" stroke="#9aa6b1" stroke-width="4"/>
  <g class="dev" data-dev="CB${i}" tabindex="0" role="button" aria-label="Generator breaker CB-${i}">
    <rect x="${x+16}" y="172" width="40" height="44" rx="4" fill="#f3f5f7" stroke="#56626c" stroke-width="1.4"/>
    <line id="cbk${i}" x1="${x+36}" y1="178" x2="${x+36}" y2="210" stroke="#d64545" stroke-width="4" stroke-linecap="round"/>
    <circle cx="${x+36}" cy="210" r="3" fill="#56626c"/>
    ${tag(x+62,198,`CB-${i}`,'start')}</g>
  <line id="cab${i}b" x1="${x+36}" y1="216" x2="${x+36}" y2="246" stroke="#9aa6b1" stroke-width="4"/>`;
}
function feeder(id,x,label,kw,cb){
  return `<line id="fd${id}" x1="${x}" y1="256" x2="${x}" y2="${cb?286:350}" stroke="#9aa6b1" stroke-width="3"/>
    ${cb?`<g class="dev" data-dev="${id}CB" tabindex="0" role="button" aria-label="${label} breaker"><rect x="${x-14}" y="286" width="28" height="30" rx="3" fill="#f3f5f7" stroke="#56626c"/><line id="fk${id}" x1="${x}" y1="290" x2="${x}" y2="312" stroke="#d64545" stroke-width="3" stroke-linecap="round"/></g>
    <line id="fd${id}b" x1="${x}" y1="316" x2="${x}" y2="350" stroke="#9aa6b1" stroke-width="3"/>`:''}`;
}
function buildScene(C){
  const svg=C.$('#scene');
  const ticks=[]; for(let a=0;a<360;a+=15){ ticks.push(`<line x1="1030" y1="${140-86}" x2="1030" y2="${140-(a%45===0?74:80)}" stroke="#d9e2ea" stroke-width="${a%45===0?2:1}" transform="rotate(${a} 1030 140)"/>`); }
  svg.innerHTML=`
  <defs>
    <linearGradient id="pmSteel" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f1f4f6"/><stop offset=".55" stop-color="#c4cdd5"/><stop offset="1" stop-color="#8f9ba7"/></linearGradient>
    <linearGradient id="pmEng" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6f8a9e"/><stop offset="1" stop-color="#3b5163"/></linearGradient>
    <linearGradient id="pmAlt" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#8a9a6a"/><stop offset="1" stop-color="#4f5d3a"/></linearGradient>
    <radialGradient id="pmLamp" cx=".5" cy=".5" r=".5"><stop offset="0" stop-color="#fff4c2"/><stop offset="1" stop-color="#f2b33d"/></radialGradient>
  </defs>
  <rect class="sc-wall" x="0" y="0" width="1200" height="520"/>
  ${[...Array(8)].map((_,i)=>`<rect class="sc-rib" x="${60+i*110}" y="0" width="6" height="520"/>`).join('')}
  <text class="sc-name tl" x="16" y="18" style="text-anchor:start">ENGINE ROOM · generators</text>
  ${genset(1)}${genset(2)}${genset(3)}
  <g class="dev" data-dev="BUS" tabindex="0" role="button" aria-label="Main switchboard busbar">
    <rect id="bus" x="40" y="246" width="800" height="10" rx="2" fill="#9aa6b1"/>
    <text class="sc-name tl" x="44" y="240" style="text-anchor:start">MAIN SWITCHBOARD 440 V 60 Hz</text></g>
  ${disp('dBus',742,262,96,'60.00 Hz 440 V')}
  ${feeder('BASE',150,'Essential load',0,false)}${feeder('PT1',330,'Galley and A/C',PT1,true)}${feeder('PT2',510,'Reefer group',PT2,true)}${feeder('BT',710,'Bow thruster',BTKW,true)}
  <g class="dev" data-dev="BASE" tabindex="0" role="button" aria-label="Essential load">
    <rect id="ldBASE" x="90" y="350" width="120" height="76" rx="6" fill="#f3f5f7" stroke="#56626c" stroke-width="1.4"/>
    <text class="sc-onbody" x="150" y="372">ENGINE ROOM</text><text class="sc-onbody" x="150" y="386">&amp; HOTEL</text><text class="sc-tag" x="150" y="402" style="font-size:8.5px">essential</text>
    ${disp('dBASE',112,434,76,'700 kW')}</g>
  <g class="dev" data-dev="PT1" tabindex="0" role="button" aria-label="Galley and air conditioning, preferential trip 1">
    <rect id="ldPT1" x="270" y="350" width="120" height="76" rx="6" fill="#f3f5f7" stroke="#56626c" stroke-width="1.4"/>
    <text class="sc-onbody" x="330" y="372">GALLEY &amp; A/C</text><text class="sc-tag" x="330" y="402" style="font-size:8.5px">pref. trip 1</text>
    ${disp('dPT1',292,434,76,'150 kW')}</g>
  <g class="dev" data-dev="PT2" tabindex="0" role="button" aria-label="Reefer group, preferential trip 2">
    <rect id="ldPT2" x="450" y="350" width="120" height="76" rx="6" fill="#f3f5f7" stroke="#56626c" stroke-width="1.4"/>
    <text class="sc-onbody" x="510" y="372">REEFER GROUP</text><text class="sc-tag" x="510" y="402" style="font-size:8.5px">pref. trip 2</text>
    ${disp('dPT2',472,434,76,'200 kW')}</g>
  <g class="dev" data-dev="BT" tabindex="0" role="button" aria-label="Bow thruster">
    <rect id="ldBT" x="640" y="350" width="140" height="76" rx="6" fill="#f3f5f7" stroke="#56626c" stroke-width="1.4"/>
    <rect x="652" y="380" width="116" height="34" rx="16" fill="#cfe6f2" stroke="#56626c"/>
    <g id="btProp">${[0,1,2,3].map(k=>`<ellipse cx="710" cy="${385}" rx="4" ry="11" fill="#c98a12" transform="rotate(${k*90} 710 397)"/>`).join('')}</g><circle cx="710" cy="397" r="4" fill="#56626c"/>
    <text class="sc-onbody" x="710" y="370">BOW THRUSTER 1200 kW</text>
    ${disp('dBT',672,434,76,'0 kW')}</g>
  ${tag(150,476,'ESSENTIAL')}${tag(330,476,'PT-1')}${tag(510,476,'PT-2')}${tag(710,476,'BT')}

  <rect x="860" y="0" width="340" height="520" style="fill:var(--sc-rib)"/><line x1="860" y1="0" x2="860" y2="520" stroke="#56626c" stroke-width="2"/>
  <text class="sc-name tl" x="872" y="18" style="text-anchor:start">SWITCHBOARD · synchronising panel and PMS</text>
  <g class="dev" data-dev="SYNC" tabindex="0" role="button" aria-label="Synchroscope">
    <circle cx="1030" cy="140" r="96" fill="#13202b" stroke="#56626c" stroke-width="2"/>
    ${ticks.join('')}
    <path d="M1030,44 L1024,32 L1036,32 Z" fill="#3ddc84"/>
    <text class="sg-card" x="1068" y="104" style="font-size:9px">FAST ↻</text><text class="sg-card" x="992" y="104" style="font-size:9px">↺ SLOW</text>
    <line id="syncPtr" x1="1030" y1="140" x2="1030" y2="62" stroke="#ffb020" stroke-width="5" stroke-linecap="round"/><circle cx="1030" cy="140" r="7" fill="#d9e2ea"/>
    <text id="syncTitle" class="sg-card" x="1030" y="182" style="font-size:10px">DG-3 → BUS</text>
    <text id="syncDphi" class="sg-big" x="1030" y="204">—</text></g>
  <g class="dev" data-dev="LAMPS" tabindex="0" role="button" aria-label="Synchronising lamps">
    ${[0,1,2].map(k=>`<circle cx="${990+k*40}" cy="258" r="11" fill="#3b4650" stroke="#56626c"/><circle id="lamp${k}" cx="${990+k*40}" cy="258" r="9" fill="url(#pmLamp)" opacity="0"/>`).join('')}
    ${tag(1030,284,'SYNC LAMPS (dark = in phase)')}</g>
  ${disp('dDf',876,300,98,'Δf —')}${disp('dDv',981,300,98,'ΔV —')}${disp('dWin',1086,300,104,'window 10°')}
  <path d="M915,352 V340 H1196" stroke="#2c6fb3" stroke-width="2.5" fill="none"/><text class="sc-name tl" x="1192" y="334" style="text-anchor:end">to switchboard HMI · OT switch</text>
  <g class="dev" data-dev="PLC" tabindex="0" role="button" aria-label="Power management PLC PMS-1">
    <rect x="880" y="352" width="70" height="128" rx="4" fill="url(#pmSteel)" stroke="#6b7782"/><rect x="886" y="360" width="58" height="46" rx="3" fill="#1b252f"/>
    ${[0,1,2].map(i=>`<rect x="${890+i*18}" y="364" width="14" height="38" rx="2" fill="#38444f"/><circle id="pl${i}" cx="${897+i*18}" cy="370" r="2.2" fill="#3ddc84"/>`).join('')}
    <text class="sc-onbody" x="915" y="432">PMS-1</text><text class="sc-onbody" x="915" y="446" style="font-size:8px;font-weight:400">power mgmt PLC</text></g>
  <g class="dev" data-dev="HMI" tabindex="0" role="button" aria-label="Switchboard HMI">
    <rect x="962" y="364" width="126" height="88" rx="6" fill="#2a3640" stroke="#56626c"/><rect x="970" y="372" width="110" height="56" rx="3" fill="#0d1a12"/>
    <text id="hmiL1" class="sg-lcd" x="1025" y="390" style="font-size:10px">PMS AUTO</text><text id="hmiL2" class="sg-lcd" x="1025" y="405" style="font-size:9px">2 × DG · 52 %</text><text id="hmiL3" class="sg-lcd" x="1025" y="420" style="font-size:9px">RESERVE 950 kW</text>
    <text class="sc-light" x="1025" y="444" style="font-size:9px">SWITCHBOARD HMI</text></g>
  <g class="dev" data-dev="R25" tabindex="0" role="button" aria-label="Hardwired sync-check relay">
    <rect x="1100" y="364" width="88" height="88" rx="6" fill="#e9d9a8" stroke="#8a6d12"/><circle id="r25led" cx="1144" cy="384" r="5" fill="#5a6470"/>
    <text class="sc-onbody" x="1144" y="414" style="font-size:13px">25</text><text class="sc-onbody" x="1144" y="430" style="font-size:8px;font-weight:400">sync-check relay</text><text class="sc-onbody" x="1144" y="442" style="font-size:8px;font-weight:400">hardwired</text></g>
  `;
  ['bus','dBus','syncPtr','syncTitle','syncDphi','dDf','dDv','dWin','r25led','hmiL1','hmiL2','hmiL3','btProp','dBASE','dPT1','dPT2','dBT','ldBASE','ldPT1','ldPT2','ldBT','fdBASE','fdPT1','fdPT1b','fdPT2','fdPT2b','fdBT','fdBTb','fkPT1','fkPT2','fkBT']
    .forEach(id=>R[id]=C.$('#'+id,svg));
  [1,2,3].forEach(i=>['gled','fan','dKw','dHz','cab','cbk'].forEach(k=>R[k+i]=C.$('#'+k+i,svg)));
  [1,2,3].forEach(i=>R['cab'+i+'b']=C.$('#cab'+i+'b',svg));
  R.lamp=[0,1,2].map(k=>C.$('#lamp'+k,svg)); R.pl=[0,1,2].map(i=>C.$('#pl'+i,svg));
}
const LIVE='#d9480f', DEAD='#9aa6b1';
function renderScene(dt,C){
  const S=C.S;
  [1,2,3].forEach(i=>{ const g=P.g[i], x=GX[i];
    R['fan'+i].setAttribute('transform',`rotate(${g.ang} ${x+36} 87)`);
    R['gled'+i].setAttribute('fill',g.damaged?'#ff4d4d':g.st==='running'?'#3ddc84':g.st==='cranking'?(Math.floor(S.t*4)%2?'#ffb020':'#5a6470'):'#5a6470');
    R['cab'+i].setAttribute('stroke',g.V>200?LIVE:DEAD); R['cab'+i+'b'].setAttribute('stroke',P.live?LIVE:DEAD);
    R['cbk'+i].setAttribute('transform',g.cb?'':`rotate(-35 ${x+36} 210)`); R['cbk'+i].setAttribute('stroke',g.cb?'#d64545':'#2e9e5b');
  });
  R.bus.setAttribute('fill',P.live?LIVE:DEAD);
  const fd=(id,x,closed)=>{ const on=P.live&&closed; R['fd'+id].setAttribute('stroke',P.live?LIVE:DEAD); if(R['fd'+id+'b']) R['fd'+id+'b'].setAttribute('stroke',on?LIVE:DEAD);
    if(R['fk'+id]){ R['fk'+id].setAttribute('transform',closed?'':`rotate(-35 ${x} 312)`); R['fk'+id].setAttribute('stroke',closed?'#d64545':'#2e9e5b'); }
    R['ld'+id].style.opacity=on?1:0.45; };
  fd('BASE',150,true); fd('PT1',330,P.pt1); fd('PT2',510,P.pt2); fd('BT',710,P.btOn||P.bt>1);
  P.ang.bt=(P.ang.bt+P.bt*0.6*dt)%360; R.btProp.setAttribute('transform',`rotate(${P.ang.bt} 710 397)`);
  const g=P.g[P.sel], show=g.st==='running' && !g.cb && P.live;
  R.syncPtr.setAttribute('transform',`rotate(${show?g.ph:0} 1030 140)`); R.syncPtr.style.opacity=show?1:0.25;
  const br=show? Math.abs(Math.sin(g.ph*Math.PI/360)) : 0; R.lamp.forEach(l=>l.setAttribute('opacity',fx(br,2)));
  R.r25led.setAttribute('fill',S.defense.hw25?'#3ddc84':'#5a6470');
  R.pl.forEach((el,i)=>el.setAttribute('fill',(S.logicMod&&i===2)?'#ff4d4d':(Math.floor(S.t*3+i)%3===0?'#1e6b40':'#3ddc84')));
}
function renderDisplays(C){
  [1,2,3].forEach(i=>{ const g=P.g[i]; R['dKw'+i].textContent= g.cb? `${fx(g.P,0)} kW` : g.damaged?'DAMAGED': g.st==='cranking'?'STARTING': g.st==='running'?'off bus':'stopped';
    R['dHz'+i].textContent= g.st==='stopped'&&g.V<5? '— Hz  — V' : `${fx(g.f,2)} Hz ${fx(g.V,0)} V`; });
  R.dBus.textContent=P.live? `${fx(P.fbus,2)} Hz ${fx(P.Vbus,0)} V` : 'DEAD BUS';
  R.dBASE.textContent=`${P.live?P.base:0} kW`; R.dPT1.textContent=P.live&&P.pt1?`${PT1} kW`:'shed'; R.dPT2.textContent=P.live&&P.pt2?`${PT2} kW`:'shed'; R.dBT.textContent=`${fx(P.bt,0)} kW${P.btReq&&!P.btOn?' · wait':''}`;
  const g=P.g[P.sel], show=g.st==='running' && !g.cb && P.live;
  R.syncTitle.textContent=`DG-${P.sel} → BUS`;
  R.syncDphi.textContent= g.cb? 'ON BUS' : show? `${fx(g.ph,0)}°` : P.live? 'not running' : 'dead bus';
  R.dDf.textContent= show? `Δf ${g.f-P.fbus>=0?'+':''}${fx(g.f-P.fbus,2)} Hz` : 'Δf —';
  R.dDv.textContent= show? `ΔV ${fx(g.V-P.Vbus,0)} V` : 'ΔV —';
  R.dWin.textContent=`window ${P.reg.SYNC_WIN}°`;
  const cap=capacity(), ld=load();
  R.hmiL1.textContent=`PMS ${P.auto?'AUTO':'MANUAL'}`; R.hmiL2.textContent=`${onBus().length} × DG · ${cap?fx(100*ld/cap,0):'—'} %`; R.hmiL3.textContent= P.live?`RESERVE ${fx(cap-ld,0)} kW`:'BLACKOUT';
}

/* ---------- inspector ---------- */
function devInfo(id,C){
  const gi=i=>{ const g=P.g[i]; return [['Engine',g.damaged?'DAMAGED':g.st],['Breaker',g.cb?'closed':'open'],['Power',`${fx(g.P,0)} kW (${fx(g.P/10,0)} %)`],['Frequency',`${fx(g.f,2)} Hz`],['Voltage',`${fx(g.V,0)} V`],['Speed setting (no load)',`${fx(g.fset,2)} Hz`]]; };
  const cbr=i=>{ const g=P.g[i]; return [['State',g.cb?'CLOSED':'open'],['Phase to bus',g.cb?'0°':(g.st==='running'&&P.live?`${fx(g.ph,0)}°`:'—')],['Sync window (PLC)',`${P.reg.SYNC_WIN}°`],['Hardwired relay 25',C.S.defense.hw25?'fitted (15°)':'not fitted']]; };
  const D={
    DG1:{tag:'DG-1',name:'Diesel generator 1, 1000 kW',lvl:'Level 0',addr:'Coil 00001 START · HR 40011 speed',rows:gi(1),desc:'A four-stroke diesel driving a 440 V, 60 Hz alternator. Its governor uses 4 % droop, so speed falls a little as load rises; that is what lets generators share load.',actions:[{label:'Auto-synchronise DG-1',fn:()=>autoSync(C,1)}]},
    DG2:{tag:'DG-2',name:'Diesel generator 2, 1000 kW',lvl:'Level 0',addr:'Coil 00002 START · HR 40012 speed',rows:gi(2),desc:'Same as DG-1.',actions:[{label:'Auto-synchronise DG-2',fn:()=>autoSync(C,2)}]},
    DG3:{tag:'DG-3',name:'Diesel generator 3, 1000 kW (standby)',lvl:'Level 0',addr:'Coil 00003 START · HR 40013 speed',rows:gi(3),desc:'The standby set. The PMS starts it on high load, on a heavy-consumer request or after a blackout.',actions:[{label:'Auto-synchronise DG-3',fn:()=>autoSync(C,3)}]},
    CB1:{tag:'CB-1',name:'Air circuit breaker, DG-1',lvl:'Level 0',addr:'Coil 00011',rows:cbr(1),desc:'Connects DG-1 to the busbar. Closing it out of phase hits the machine with a huge current and torque.'},
    CB2:{tag:'CB-2',name:'Air circuit breaker, DG-2',lvl:'Level 0',addr:'Coil 00012',rows:cbr(2),desc:'Connects DG-2 to the busbar.'},
    CB3:{tag:'CB-3',name:'Air circuit breaker, DG-3',lvl:'Level 0',addr:'Coil 00013',rows:cbr(3),desc:'Connects DG-3 to the busbar.'},
    BUS:{tag:'Busbar',name:'Main switchboard, 440 V 60 Hz',lvl:'Level 0',addr:'IR 30001 Hz · 30002 V · 30003 kW',rows:[['State',P.live?'live':'DEAD'],['Frequency',`${fx(P.fbus,2)} Hz`],['Voltage',`${fx(P.Vbus,0)} V`],['Load',`${fx(load(),0)} kW`],['Online capacity',`${capacity()} kW`]],desc:'Every generator on the busbar turns in step. Frequency falls when load exceeds what the governors give.'},
    BASE:{tag:'Essential load',name:'Engine room auxiliaries and hotel',lvl:'Level 0',addr:'—',rows:[['Load',`${P.live?P.base:0} kW`]],desc:'Pumps, fans, steering, lighting and accommodation. Set it with the base load slider.'},
    PT1:{tag:'PT-1',name:'Galley and air conditioning',lvl:'Level 0',addr:'Coil 00021',rows:[['State',P.pt1?'on':'SHED']],desc:'First to go when generators overload: comfort loads.'},
    PT2:{tag:'PT-2',name:'Reefer container group',lvl:'Level 0',addr:'Coil 00022',rows:[['State',P.pt2?'on':'SHED']],desc:'Second stage of load shedding. Reefers tolerate a short outage, but not a long one.'},
    PT1CB:null, PT2CB:null, BTCB:null,
    BT:{tag:'Bow thruster',name:'Tunnel thruster, 1200 kW',lvl:'Level 0',addr:'Coil 00030 BT_START · Coil 00031 BT_REQ',rows:[['Power',`${fx(P.bt,0)} kW`],['Request',P.btReq?'waiting for power':'—']],desc:'A heavy consumer. The PMS only lets it start when there is enough spare generator capacity.'},
    SYNC:{tag:'Synchroscope',name:'Phase angle between the incoming generator and the busbar',lvl:'Level 2',addr:'—',rows:[['Generator',`DG-${P.sel}`],['Δφ',P.g[P.sel].cb?'on bus':`${fx(P.g[P.sel].ph,0)}°`],['Δf',`${fx(P.g[P.sel].f-P.fbus,2)} Hz`]],desc:'The pointer turns clockwise when the incoming machine is faster. Close the breaker just before 12 o\'clock while it turns slowly clockwise.'},
    LAMPS:{tag:'Sync lamps',name:'Dark-lamp method',lvl:'Level 0',addr:'—',rows:[['Brightness',fx(Math.abs(Math.sin(P.g[P.sel].ph*Math.PI/360))*100,0)+' %']],desc:'Lamps across the open breaker: dark when the voltages are in phase. A backup to the synchroscope.'},
    PLC:{tag:'PMS-1',name:'Power management PLC',lvl:'Level 1',addr:`${PLC_IP}:502`,rows:[['Program',C.S.logicMod?'MODIFIED (checksum mismatch)':'pms_v5.2 (matches backup)'],['Mode',P.auto?'AUTO':'MANUAL']],desc:'Starts and synchronises generators, shares load, sheds load, checks heavy consumers and runs generator protection.'},
    HMI:{tag:'Switchboard HMI',name:'Operator panel',lvl:'Level 2',addr:`${HMI_IP}`,rows:[['Link',C.S.dos?'TIMEOUT':'ok']],desc:'Sends start, stop, breaker and speed commands to PMS-1 over Modbus/TCP.'},
    R25:{tag:'Relay 25',name:'Hardwired sync-check relay',lvl:'Level 0 (protection)',addr:'Hardwired in the closing circuit',rows:[['Fitted',C.S.defense.hw25?'yes':'no (enable it under Defenses)'],['Window','15°, 0.3 Hz']],desc:'Checks phase, frequency and voltage itself. A close command from anywhere, including a hacked PLC, cannot get through outside the window.'},
  };
  if(id==='PT1CB') return D.PT1; if(id==='PT2CB') return D.PT2; if(id==='BTCB') return D.BT;
  return D[id];
}
function autoSync(C,i){ const g=P.g[i]; if(g.cb) return; if(!C.hmiCoil(`DG${i}_SYNC`,1)) return; if(!g.cmd) startGen(C,i,'OPER'); g.sync=true; g.syncBy='OPER'; P.sel=i; C.event('OPER',`Auto-synchroniser selected for ${genName(i)}`); C.syncOperator(); }

/* ---------- operator ---------- */
const $$s=s=>[...document.querySelectorAll(s)];
function buildOperator(C){
  const $=C.$;
  $('#genRows').innerHTML=[1,2,3].map(i=>`<div class="gen-row"><b>DG-${i}</b>
    <button class="btn sm" type="button" id="gs${i}">Start</button><button class="btn sm" type="button" id="cb${i}">Close CB</button>
    <button class="btn sm" type="button" id="lw${i}" aria-label="Lower DG-${i} speed">−</button><button class="btn sm" type="button" id="rs${i}" aria-label="Raise DG-${i} speed">+</button>
    <button class="btn sm" type="button" id="as${i}">Auto-sync</button></div>`).join('');
  [1,2,3].forEach(i=>{ const g=()=>P.g[i];
    $('#gs'+i).addEventListener('click',()=>{ if(!C.hmiCoil(`DG${i}_START`,g().cmd?0:1)) return; if(g().cmd){ if(g().cb) openCb(C,i,'OPER: generator stopped by operator'); g().cmd=false; g().sync=false; C.event('OPER',`${genName(i)} stop`); } else startGen(C,i,'OPER'); P.sel=i; C.syncOperator(); });
    $('#cb'+i).addEventListener('click',()=>{ if(!C.hmiCoil(`CB${i}`,g().cb?0:1)) return; P.sel=i; if(g().cb) openCb(C,i,'OPER: opened by operator'); else tryClose(C,i,'OPER'); C.syncOperator(); });
    $('#lw'+i).addEventListener('click',()=>{ if(!C.hmiCoil(`DG${i}_LOWER`,1)) return; if(i===1&&F(C,'F5')){ C.event('FIELD','DG-1 governor did not respond to lower'); return; } g().fset-=0.05; P.sel=i; });
    $('#rs'+i).addEventListener('click',()=>{ if(!C.hmiCoil(`DG${i}_RAISE`,1)) return; g().fset+=0.05; P.sel=i; });
    $('#as'+i).addEventListener('click',()=>autoSync(C,i));
  });
  $$s('#pmsMode button').forEach(b=>b.addEventListener('click',()=>{ if(!C.hmiCoil('PMS_AUTO',b.dataset.v==='AUTO'?1:0)) return; P.auto=b.dataset.v==='AUTO'; C.event('OPER',`PMS ${P.auto?'AUTO':'MANUAL'}`); C.syncOperator(); }));
  $$s('#syncSel button').forEach(b=>b.addEventListener('click',()=>{ P.sel=Number(b.dataset.v); C.syncOperator(); }));
  const bs=$('#base'); bs.addEventListener('input',()=>{ P.base=Number(bs.value); $('#baseVal').textContent=bs.value; });
  $('#btReq').addEventListener('click',()=>{ if(P.btOn||P.btReq){ if(!C.hmiCoil('BT_START',0)) return; P.btOn=false; P.btReq=false; P.btWait=false; C.event('OPER','Bow thruster stopped'); } else { if(!C.hmiCoil('BT_REQ',1)) return; P.btReq=true; C.event('OPER','Bow thruster start requested'); } C.syncOperator(); });
  $('#ptReset').addEventListener('click',()=>{ if(!C.hmiCoil('PT_RESET',1)) return; if(!P.live) return; P.pt1=true; P.pt2=true; C.event('OPER','Preferential trips reset: galley, A/C and reefers reconnected'); });
  [['#syncWin','SYNC_WIN',true],['#stbySp','STBY_SP',false],['#ptSp','PT_SP',true]].forEach(([id,reg,safe])=>$(id).addEventListener('change',e=>{
    const d=SP[reg]; const v=clamp(Number(e.target.value)||d.def,d.min,d.max);
    if(safe && C.S.defense.range){ C.logModbus(HMI_IP,'FC06',reg,v,'REFUSED · protection config write-protected','block'); C.syncOperator(); return; }
    if(C.hmiWrite(reg,v)) P.reg[reg]=v; C.syncOperator(); }));
  const prot=(id,key,tag,label)=>$(id).addEventListener('change',e=>{
    if(C.S.defense.range){ C.logModbus(HMI_IP,'FC05',tag,e.target.checked?1:0,'REFUSED · protection config write-protected','block'); C.syncOperator(); return; }
    if(C.hmiCoil(tag,e.target.checked?1:0)){ P[key]=e.target.checked; C.event('OPER',`${label} ${P[key]?'enabled':'DISABLED'}`); } C.syncOperator(); });
  prot('#stbyAuto','stbyAuto','STBY_AUTO','Standby generator auto-start'); prot('#ptAuto','ptAuto','PT_AUTO','Preferential tripping');
}
function syncOperator(C){
  const $=C.$;
  [1,2,3].forEach(i=>{ const g=P.g[i]; $('#gs'+i).textContent=g.cmd?'Stop':'Start'; $('#gs'+i).classList.toggle('on',g.cmd); $('#cb'+i).textContent=g.cb?'Open CB':'Close CB'; $('#cb'+i).classList.toggle('stop',g.cb);
    $('#as'+i).classList.toggle('on',g.sync); $('#as'+i).disabled=g.cb; });
  $$s('#pmsMode button').forEach(b=>b.setAttribute('aria-pressed',String((b.dataset.v==='AUTO')===P.auto)));
  $$s('#syncSel button').forEach(b=>b.setAttribute('aria-pressed',String(Number(b.dataset.v)===P.sel)));
  $('#base').value=P.base; $('#baseVal').textContent=P.base;
  $('#btReq').textContent=P.btOn?'Stop bow thruster':P.btReq?'Cancel bow thruster request':'Request bow thruster';
  $('#syncWin').value=P.reg.SYNC_WIN; $('#stbySp').value=P.reg.STBY_SP; $('#ptSp').value=P.reg.PT_SP;
  $('#stbyAuto').checked=P.stbyAuto; $('#ptAuto').checked=P.ptAuto;
}
let lastSig='';
function renderUI(C){
  renderDisplays(C);
  const sig=[1,2,3].map(i=>[P.g[i].cmd,P.g[i].cb,P.g[i].sync].join()).join('|')+[P.auto,P.sel,P.btOn,P.btReq,P.reg.SYNC_WIN,P.reg.STBY_SP,P.reg.PT_SP,P.stbyAuto,P.ptAuto].join('|');
  if(sig!==lastSig){ lastSig=sig; C.syncOperator(); }
  const H=P.hmi; if(!H) return; const st=C.stale(), ro=C.ro, pct=H.cap?100*H.kw/H.cap:0;
  const gs=i=>{ const g=H.g[i]; return g.cb? `${fx(g.P,0)} kW · ${fx(g.P/10,0)} %` : g.st==='running'?'running, off bus':g.st==='cranking'?'starting':'stopped'; };
  C.$('#hmiStrip').innerHTML=ro('Bus frequency',P.live||C.S.mitm?`${fx(H.f,2)} Hz`:'DEAD',(!P.live&&!C.S.mitm?'bad':H.f<58.5?'bad':Math.abs(H.f-60)>0.5?'warn':'ok')+st)
    +ro('Bus voltage',`${fx(H.V,0)} V`,(H.V<410?'warn':'')+st)+ro('Total load',`${fx(H.kw,0)} kW · ${fx(pct,0)} %`,(pct>95?'bad':pct>85?'warn':'')+st)
    +ro('DG-1',gs(1),(H.g[1].P<-50?'bad':'')+st)+ro('DG-2',gs(2),(H.g[2].P<-50?'bad':'')+st)+ro('DG-3',gs(3),(H.g[3].P<-50?'bad':'')+st)
    +ro('Reserve',`${fx(H.cap-H.kw,0)} kW`,(H.cap-H.kw<200?'warn':'')+st)+ro('Bow thruster',`${fx(H.bt,0)} kW`,st)
    +ro('Pref. trips',H.pt1&&H.pt2?'all on':!H.pt1&&!H.pt2?'PT-1 + PT-2 shed':'PT-1 shed',(H.pt1&&H.pt2?'':'warn')+st)+ro('PMS',H.auto?'AUTO':'MANUAL',st);
  const T=P.tot;
  C.$('#outcomes').innerHTML=ro('Bus now',P.live?`${fx(P.fbus,2)} Hz`:'DEAD',P.live?'ok':'bad')+ro('Blackouts',String(T.blackouts),T.blackouts?'bad':'')
    +ro('Time without power',`${fx(T.blackSec,0)} s`,T.blackSec>0?'warn':'')+ro('Last restore',T.lastRestore==null?'—':`${fx(T.lastRestore,0)} s`,T.lastRestore==null?'':T.lastRestore<=45?'ok':'bad')
    +ro('Out-of-phase closes',String(T.oop),T.oop?'bad':'')+ro('Damaged generators',T.damaged.join(', ')||'none',T.damaged.length?'bad':'')
    +ro('Load-shed events',String(T.shed),T.shed?'warn':'')+ro('Peak generator load',`${fx(T.maxLoad,0)} %`,T.maxLoad>100?'bad':T.maxLoad>90?'warn':'');
  let msg;
  if(!P.live) msg='BLACKOUT: the main switchboard is dead. '+(P.auto&&P.stbyAuto&&!C.S.logicMod?'The PMS is restoring power.':'Start a generator and close its breaker onto the dead bus.');
  else { const inc=[1,2,3].find(i=>P.g[i].st==='running'&&!P.g[i].cb); msg=`${onBus().length} generator${onBus().length===1?'':'s'} on the bus · ${fx(load(),0)} kW of ${capacity()} kW · ${fx(P.fbus,2)} Hz`+(inc?` · DG-${inc} running off the bus, Δφ ${fx(P.g[inc].ph,0)}°`:''); }
  if(C.S.dos) msg+=' · HMI link lost.';
  C.$('#statusMsg').textContent=msg; C.$('#statusMsg').classList.toggle('trip',!P.live);
}

/* ---------- ladder & I/O ---------- */
const {NO,NC,CMP,TON}={NO:(l,k,o)=>Object.assign({t:'NO',l,k},o),NC:(l,k,o)=>Object.assign({t:'NC',l,k},o),CMP:(l,k,o)=>Object.assign({t:'CMP',l,k},o),TON:(l,k,o)=>Object.assign({t:'TON',l,k},o)};
const RUNGS=[
  {c:'Standby start on high load: load above STBY_SP for 5 s', mod:true, e:[NO('PMS AUTO','auto'),CMP('LOAD > STBY_SP','hiLoad'),TON('TON 5 s','hiTon'),NO('STBY_AUTO','stbyAuto',{byp:true})], coil:'START STBY DG'},
  {c:'Blackout: start standby and close onto the dead bus', mod:true, e:[NO('DEAD BUS','dead'),NO('STBY_AUTO','stbyAuto',{byp:true})], coil:'BLACKOUT START'},
  {c:'Sync check: phase within SYNC_WIN, Δf < 0.2 Hz, ΔV < 5 %', mod:true, e:[CMP('|Δφ| ≤ SYNC_WIN','syncWin',{byp:true}),CMP('|Δf|, |ΔV| ok','syncWin',{byp:true})], coil:'CB CLOSE PERMIT'},
  {c:'Load sharing and frequency control (secondary control)', e:[NO('PMS AUTO','share')], coil:'GOV RAISE/LOWER'},
  {c:'Preferential trip: generator load above PT_SP for 3 s', mod:true, e:[CMP('DG LOAD > PT_SP','over'),TON('TON 3 s','ptTon'),NO('PT_AUTO','ptAuto',{byp:true})], coil:'SHED PT-1, then PT-2'},
  {c:'Heavy consumer: bow thruster only with enough spare capacity', e:[NO('BT_REQ','btReq'),CMP('SPARE ≥ 1200 kW','btSpare')], coil:'BT START'},
  {c:'Reverse power protection: below −8 % for 5 s', e:[CMP('P < −80 kW','rpAny')], coil:'TRIP CB (32)'},
  {c:'Under-frequency: below 57 Hz for 2 s', e:[CMP('f < 57 Hz','uf')], coil:'TRIP ALL CB (81)'},
];
function lget(k){ return P.L[k]; }
function ioRows(C){
  const on=v=>v?'1 (ON)':'0', r=[];
  [1,2,3].forEach(i=>{ const g=P.g[i]; r.push([`0000${i}`,`DG${i}_START`,'Coil (RW)',on(g.cmd),`${genName(i)} run command`],[`0001${i}`,`CB${i}`,'Coil (RW)',on(g.cb),`Breaker CB-${i}`],[`3001${i}`,`DG${i}_KW`,'Input register',`${fx(g.P,0)} kW`,`${genName(i)} power`],[`4001${i}`,`DG${i}_SPD`,'Holding register (RW)',`${fx(g.fset,2)} Hz`,`${genName(i)} governor speed setting`]); });
  r.push(['00020','PMS_AUTO','Coil (RW)',on(P.auto),'PMS automatic mode'],['00021','PT1','Coil (RW)',on(P.pt1),'Galley and A/C feeder'],['00022','PT2','Coil (RW)',on(P.pt2),'Reefer group feeder'],
    ['00023','STBY_AUTO','Coil (RW)',on(P.stbyAuto),'Standby start (protection)'],['00024','PT_AUTO','Coil (RW)',on(P.ptAuto),'Preferential tripping (protection)'],
    ['00030','BT_START','Coil (RW)',on(P.btOn),'Bow thruster contactor'],['00031','BT_REQ','Coil (RW)',on(P.btReq),'Bow thruster start request'],
    ['30001','BUS_HZ','Input register',`${Math.round(P.fbus*100)} (${fx(P.fbus,2)} Hz)`,'Bus frequency'],['30002','BUS_V','Input register',`${fx(P.Vbus,0)} V`,'Bus voltage'],['30003','BUS_KW','Input register',`${fx(load(),0)} kW`,'Total load']);
  return r;
}

/* ---------- attacks ---------- */
function onAttack(id,insider,C){
  if(id==='A1'){ [1,2,3].forEach(i=>{ if(C.sendFrame({fc:'FC05',tgt:`CB-${i}`,val:0,cb:true},{insider})) openCb(C,i,'network command'); }); }
  if(id==='A2'){
    if(C.sendFrame({fc:'FC05',tgt:'STBY_AUTO',val:0,safety:true},{insider})) P.stbyAuto=false;
    if(C.sendFrame({fc:'FC05',tgt:'PT_AUTO',val:0,safety:true},{insider})) P.ptAuto=false;
    if(C.sendFrame({fc:'FC05',tgt:'BT_START',val:1},{insider})){ P.btOn=true; P.btReq=false; C.event('FIELD','Bow thruster started by a network command'); }
    C.syncOperator();
  }
  if(id==='A3'){
    if(C.sendFrame({fc:'FC06',tgt:'SYNC_WIN',reg:'SYNC_WIN',val:180,safety:true},{insider})) P.reg.SYNC_WIN=180;
    P.a3={phase:'start',insider}; C.syncOperator();
  }
  return true;
}
function extraBlock(fr,origin){ return fr.cb && C.S.defense.sbo? 'Select-before-operate: no local confirm at the switchboard' : null; }
function clearAttack(id){ if(id==='A2'){ P.stbyAuto=true; P.ptAuto=true; } if(id==='A3'){ P.reg.SYNC_WIN=10; P.a3=null; } }
function onRestore(){ Object.entries(SP).forEach(([k,d])=>P.reg[k]=d.def); P.stbyAuto=true; P.ptAuto=true; }

/* ---------- content ---------- */
const CHECKS=[
  {id:'c1a', lab:'Lab 1', text:'Synchronised a generator by hand within 10°', test:f=>f['manual-sync-good']},
  {id:'c1b', lab:'Lab 1', text:'Shared load evenly by hand for 20 s at 60 Hz', test:f=>f.shared},
  {id:'c2a', lab:'Lab 2', text:'PMS auto-synchronised and connected a generator', test:f=>f['auto-sync']},
  {id:'c2b', lab:'Lab 2', text:'Bow thruster started after the PMS added a generator', test:f=>f['bt-ok']},
  {id:'c3a', lab:'Lab 3', text:'Preferential trip shed non-essential load', test:f=>f['pref-trip']},
  {id:'c3b', lab:'Lab 3', text:'Power restored within 45 s after a blackout', test:f=>f['blackout-recovered']},
  {id:'c4a', lab:'Lab 4', text:'Reverse power trip on a generator', test:f=>f['rp-trip']},
  {id:'c4b', lab:'Lab 4', text:'Saw an out-of-phase close', test:f=>f.oop},
  {id:'c5a', lab:'Lab 5', text:'An attack was accepted', test:f=>f['attack-landed']},
  {id:'c5b', lab:'Lab 5', text:'An attack was blocked by a defense', test:f=>f['attack-blocked']},
  {id:'c5c', lab:'Lab 5', text:'PMS-1 restored from backup', test:f=>f.restored},
  {id:'c5d', lab:'Lab 5', text:'The hardwired sync-check relay stopped an attacker’s out-of-phase close', test:f=>f['hw25-saved']},
  {id:'c6a', lab:'Lab 6', text:'Mystery fault diagnosed', test:f=>f['mystery-solved']},
];
const QUIZ=[
  {q:'Before closing a generator breaker onto a live bus, what must match?', options:['Only voltage','Voltage, frequency and phase angle (and phase sequence)','Only frequency','Nothing, the breaker handles it'], answer:1, why:'The incoming machine must be in step with the busbar, or a huge current and torque surge results.'},
  {q:'On the synchroscope the pointer turns slowly clockwise. What does that mean?', options:['The incoming generator is slower','The incoming generator is slightly faster than the bus, which is ideal for closing','The breaker is closed','Voltage is low'], answer:1, why:'Slightly fast means the new machine picks up a little load straight away instead of motoring.'},
  {q:'What makes two generators share load in proportion to their rating?', options:['The breakers','Governor droop: each set slows a little as its load rises','The AVR','The busbar'], answer:1, why:'With the same droop and speed settings, each set takes the share that matches its rating. The PMS fine-tunes the settings.'},
  {q:'Why does the PMS start a generator before letting the bow thruster start?', options:['Tradition','So the large load step does not overload the running sets and black out the ship','To warm the engine','It does not'], answer:1, why:'Heavy consumers are blocked until there is enough spare capacity: this is the heavy-consumer start request.'},
  {q:'What is a preferential trip?', options:['A generator trip','Automatic shedding of non-essential loads when generators overload','A breaker test','A blackout'], answer:1, why:'Shedding galley, A/C or reefers keeps propulsion and steering powered.'},
  {q:'How quickly must a passenger or cargo ship restore power after a blackout under SOLAS?', options:['5 minutes','Within 45 seconds, by the standby or emergency generator','1 hour','Never automatically'], answer:1, why:'SOLAS requires the emergency source to take essential loads automatically within 45 s, and the PMS aims to restore the main bus fast too.'},
  {q:'A generator loses fuel while on the bus. What protects it?', options:['Under-voltage','Reverse power relay (32): it trips the breaker when the generator starts motoring','The AVR','Preferential trip'], answer:1, why:'The other sets drive it as a motor. The reverse power relay disconnects it.'},
  {q:'What happens if a breaker closes at 120° out of phase?', options:['Nothing','Very high current and torque: coupling, shaft and winding damage','The bus voltage rises','The PMS ignores it'], answer:1, why:'This is the physics behind the 2007 Aurora test, where a generator was destroyed by repeated out-of-phase closing.'},
  {q:'Which defense stops an out-of-phase close even if the PLC is hacked?', options:['Range check','Hardwired sync-check relay (ANSI 25) in the closing circuit','IDS','Allowlist'], answer:1, why:'It checks the phase itself, outside the software.'},
  {q:'With range checks on, which part of "Out-of-phase close" fails?', options:['None','The write SYNC_WIN = 180°, so the PLC sync check still refuses the close','Starting DG-3','The ARP spoof'], answer:1, why:'Range checks protect setpoints and safety settings, but a hacked PLC program can still bypass them, which is why the hardwired relay matters.'},
  {q:'An attacker on the crew Wi-Fi sends "open all breakers". Which defense is enough?', options:['Range checks','Segmentation','The hardwired relay','The PMS mode'], answer:1, why:'If the crew network cannot reach OT, the command never arrives.'},
  {q:'DG-1 keeps taking more load and DG-2 drops toward reverse power, even though the PMS is in AUTO. What is likely?', options:['A blackout','DG-1 governor fault: it does not respond to lower pulses','Fuel too good','Bow thruster'], answer:1, why:'Load hogging comes from a governor that will not follow the PMS.'},
];
const GLOSSARY=[
  ['PMS','Power management system','Starts, stops, synchronises and loads generators; sheds load; checks heavy consumers.'],
  ['Busbar','Main switchboard conductors','Every generator and consumer connects to it.'],
  ['ACB','Air circuit breaker','Connects a generator to the busbar and protects it.'],
  ['Synchronising','Matching a generator to the bus','Same voltage, frequency, phase and phase sequence before closing.'],
  ['Synchroscope','Phase angle meter','Shows how far, and which way, the incoming machine is from the bus.'],
  ['Dark-lamp method','Lamps across the breaker','Dark when in phase. A backup to the synchroscope.'],
  ['Governor','Engine speed controller','Adds or removes fuel to hold speed.'],
  ['Droop','Speed falls as load rises','Typically 3–5 %. Lets sets share load without fighting.'],
  ['AVR','Automatic voltage regulator','Controls excitation to hold voltage and share reactive power.'],
  ['Load sharing','Splitting kW between sets','The PMS trims governor settings so each set carries its share.'],
  ['Preferential trip','Non-essential load shedding','Protects the generators and essential services from overload.'],
  ['Heavy consumer','Large motor such as a thruster','May only start when there is spare capacity.'],
  ['Reverse power (32)','Generator acting as a motor','Its relay trips the breaker to protect the engine.'],
  ['Under-frequency (81)','Frequency too low','A sign of overload. Trips to protect machines.'],
  ['Sync-check (25)','Closing permissive','Allows a close only inside the phase, frequency and voltage window.'],
  ['Out-of-phase close','Closing at the wrong angle','Causes current and torque surges that damage machines.'],
  ['Blackout','Dead main switchboard','Standby start and emergency generator must restore power quickly.'],
  ['Emergency generator','Independent power for essentials','Starts automatically and supplies emergency services within 45 s.'],
  ['Select-before-operate','Two-step command','A breaker command must be selected and then confirmed, often locally.'],
  ['Aurora test','2007 cyber-physical demonstration','Out-of-phase breaker commands destroyed a diesel generator.'],
];

const C=Console.create({
  key:'mlabs-power-v1', fileStem:'power-management', startMin:9*60, secClock:true, plcName:'PMS-1', plcIp:PLC_IP, hmiIp:HMI_IP, hmiName:'Switchboard HMI', vendorIp:'192.168.50.99',
  sp:SP, spValue:k=>P.reg[k], faults:FAULTS, attacks:ATTACKS, defenses:DEFENSES, mysteryPool:['F1','F2','F3','F4','F5','F6','A2','A6'],
  otZone:'ENGINE ROOM OT (L1–3)', otNodes:[{label:'Switchboard HMI',ip:HMI_IP,origin:'hmi'},{label:'Eng. workstation',ip:'192.168.50.30'},{label:'Alarm & monitoring',ip:'192.168.50.40'},{label:'PMS-1',ip:PLC_IP}],
  checks:CHECKS, quiz:QUIZ, glossary:GLOSSARY, firstSelect:'SYNC',
  ladder:{rungs:RUNGS, get:lget}, ioRows, logTitle:'Event log and engine log book',
  trends:[
    {title:'Bus frequency (Hz)', lo:54, hi:63, fmt:v=>v.toFixed(1), series:[{label:'Bus Hz',color:'#2e7dd7',get:p=>p.f||null},{label:'60 Hz',color:'#2e9e5b',limit:60},{label:'Under-frequency trip',color:'#d64545',limit:57}]},
    {title:'Generator load (%)', lo:-20, hi:120, series:[{label:'DG-1',color:'#d64545',get:p=>p.p1},{label:'DG-2',color:'#2e9e5b',get:p=>p.p2},{label:'DG-3',color:'#a855f7',get:p=>p.p3},{label:'Total kW ÷ 10',color:'#8a96a2',get:p=>p.kw}]},
    {title:'Synchroscope phase (°)', lo:-180, hi:180, series:[{label:'Δφ selected generator',color:'#c98a12',get:p=>p.ph},{label:'0°',color:'#2e9e5b',limit:0}]},
  ],
  reset, tick, hmiPoll, hmiSnapshot:()=>P.hmi?{f:P.hmi.f, V:P.hmi.V, kw:P.hmi.kw, g:[0,P.g[1].P,P.g[2].P,P.g[3].P]}:{}, sample,
  buildScene, renderScene, renderUI, devInfo, buildOperator, syncOperator,
  onAttack, onStopAttack:id=>{ if(id==='A3') P.a3=null; }, reevaluate:()=>true, extraBlock, clearAttack, onRestore,
  onFault:(id,on)=>{ if(id==='F5' && !on && P.g[1].fset>61.5) P.g[1].fset=61.3; },
  resetMsg:'Plant reset: DG-1 and DG-2 on the bus at 1050 kW, DG-3 on standby, PMS in AUTO',
  tryIt:{
    gens:C=>{ C.select('DG1'); },
    sync:C=>{ P.auto=false; P.sel=3; C.syncOperator(); C.select('SYNC'); },
    share:C=>{ C.showTab('tab-trends'); },
    pms:C=>{ C.showTab('tab-ladder'); C.select('PLC'); },
    protect:C=>{ C.select('R25'); },
    cyber:C=>{ C.showTab('tab-lab'); },
  },
});
document.addEventListener('DOMContentLoaded',()=>C.start());
})();
