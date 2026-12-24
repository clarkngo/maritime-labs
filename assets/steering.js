/* Lab 04 — Steering Gear: electro-hydraulic steering gear, autopilot, ship model, PLC, scene and lab content */
(function(){
'use strict';
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const wrap=a=>((a%360)+540)%360-180;
const h360=a=>((a%360)+360)%360;
const hdgTxt=a=>fx(h360(a),1).padStart(5,'0')+'°';
const rudTxt=v=>v<-0.25?`P ${fx(-v)}°`:v>0.25?`S ${fx(v)}°`:'0.0°';
const PLC_IP='192.168.40.10', HMI_IP='192.168.40.20';
const C0=70;                 // planned track, degrees true
const RATE=2.6;              // rudder rate per hydraulic system, °/s
const SHOAL=0.3;             // danger line, nm to starboard of the track

const SP={
  RUD_ORDER:{hr:40001, def:0, min:-35, max:35, unit:'°', desc:'Rudder order to the follow-up loop (written by the autopilot or the helm; port negative)'},
  COURSE:{hr:40002, def:C0, min:0, max:359, unit:'°', desc:'Autopilot course to steer'},
  RUD_LIM:{hr:40003, def:20, min:5, max:35, unit:'°', desc:'Autopilot rudder limit'},
  LAL_SP:{hr:40004, def:40, min:30, max:60, unit:'%', desc:'Low oil level: alarm and automatic isolation point'},
};
const FAULTS=[
  {id:'F1', name:'HPU-1 motor overload trip', desc:'The running hydraulic pump motor trips on overload.'},
  {id:'F2', name:'Hydraulic oil leak in system 1', desc:'A burst hose in system 1 drains tank T-1 while that system is pressurised.'},
  {id:'F3', name:'Feedback unit FB-1 reads 6° to port', desc:'The follow-up feedback transmitter slips on its linkage. The PLC thinks the rudder is 6° further to port than it is.'},
  {id:'F4', name:'Directional valve DV-1 spool stuck', desc:'The spool jams in the blocking position. With HPU-1 running, the rams are locked.'},
  {id:'F5', name:'Gyro compass drift', desc:'The gyro heading creeps up to 12° away from the true heading.'},
  {id:'F6', name:'HPU-2 fails to start', desc:'A hidden failure: a blown control fuse. The standby pump does nothing when it is called.'},
];
const ATTACKS=[
  {id:'A1', name:'Hard over to starboard', desc:'Floods FC06 RUD_ORDER = 35 faster than the autopilot and helm can write. The ship swings toward the shoal.', persist:true},
  {id:'A2', name:'Disable steering protection', desc:'FC05 STBY_AUTO = 0 and ISO_AUTO = 0, FC06 LAL_SP = 5 %. No standby start and no isolation when oil leaks.'},
  {id:'A3', name:'Heading spoof (NMEA injection)', desc:'Injects false $HEHDT sentences into the autopilot. The heading it sees creeps 20° off, so it steers the ship toward the shoal. Its own display shows on course and it raises no off-heading alarm.', persist:true},
  {id:'A4', name:'Spoof the HMI (man-in-the-middle)', desc:'ARP poisoning freezes heading, rudder angle and track shown on the bridge HMI.', kind:'mitm'},
  {id:'A5', name:'Flood Modbus/TCP (denial of service)', desc:'The PLC is too busy to accept orders. The rudder freezes at its last order in FU and AUTO.', kind:'dos'},
  {id:'A6', name:'Malicious PLC program download', desc:'New logic adds a hidden 8° starboard bias and removes standby start, isolation and hydraulic-lock alarm rungs.', kind:'prog', frame:{val:'steer_v3.1 → v3.1-x'}},
];
const DEFENSES=[
  {id:'seg',   name:'Network segmentation', desc:'Firewall blocks the business and crew network from routing to the bridge network.'},
  {id:'allow', name:'Allowlist', desc:'Only the bridge HMI, autopilot and helm may talk to SGC-1 and AP-1.'},
  {id:'range', name:'PLC range checks and write-protected safety config', desc:'Rejects out-of-range values and network writes to protection settings.'},
  {id:'key',   name:'PLC key switch in RUN', desc:'Program downloads are refused unless the key is turned to PROG.'},
  {id:'ids',   name:'OT intrusion detection (IDS)', desc:'Alarms on unknown hosts, downloads, floods and abnormal writes it can see.'},
  {id:'xcheck',name:'Autopilot heading cross-check', desc:'AP-1 compares its heading input with the magnetic compass and rejects input that disagrees.'},
];

/* ---------- plant ---------- */
let P;
function reset(C){
  P={ rud:0, helm:0, nfu:0, mode:'AUTO', fbSel:'FB-1', hdgSrc:'GYRO',
    hdg:C0, r:0, U:14, Uset:14, x:0, y:0, dist:-2.5, apI:2.5, apOrder:0,
    hpu:{1:{cmd:true,run:true,trip:false},2:{cmd:false,run:false,trip:false}}, oil:{1:85,2:85}, iso:{1:true,2:true},
    stbyAuto:true, isoAuto:true, gyroOff:0, spoof:0, order:0, dir:0, rate:0, lockT:0, lockSeen:false, stbyT:0, autoIsoT:-1,
    grounded:false, swing:null, swingLast:null, holdT:0, ccTarget:null, fbHidT:0, lostT0:0,
    reg:Object.fromEntries(Object.entries(SP).map(([k,d])=>[k,d.def])),
    sysOn:[true,false], tot:{maxXte:0, lost:0, hardOvers:0, hoLatch:false}, trail:[], trailAcc:0, L:{}, hmi:null, ang:{p1:0,p2:0,wake:0} };
}
const F=(C,id)=>C.fault(id);
function gyro(){ return P.hdg+P.gyroOff; }
function mag(t){ return P.hdg+0.6*Math.sin(t/9); }
function apInput(C){ return (P.hdgSrc==='GYRO'?gyro():mag(C.S.t))+P.spoof; }
function fbRead(C,sel){ return P.rud+((sel||P.fbSel)==='FB-1'&&F(C,'F3')?-6:0); }
function xte(){ const n=[Math.cos(C0*Math.PI/180),-Math.sin(C0*Math.PI/180)]; return P.x*n[0]+P.y*n[1]; }
function sysRate(C,i){ const h=P.hpu[i]; if(!h.run || !P.iso[i] || P.oil[i]<=10) return 0; return RATE; }
function locked(C){ return F(C,'F4') && P.hpu[1].run && P.iso[1]; }
function crewOrder(){ return P.mode==='AUTO'?P.apOrder : P.mode==='FU'?P.helm : null; }

function autopilot(dt,C){
  const e=wrap(P.reg.COURSE-apInput(C)), Kp=1.2, Kd=16, Ki=0.03, lim=P.reg.RUD_LIM;
  const raw=Kp*e-Kd*P.r+P.apI;
  if(Math.abs(e)<5 && Math.abs(raw)<lim) P.apI=clamp(P.apI+Ki*e*dt,-10,10);   // integrate only near the course (no wind-up in turns)
  P.apOrder=clamp(Kp*e-Kd*P.r+P.apI,-lim,lim);
}

function plcScan(dt,C){
  const S=C.S, mod=S.logicMod, L=P.L;
  // legitimate writers: autopilot in AUTO, helm encoder in FU (both over the bridge network)
  if(!S.dos){ if(P.mode==='AUTO') P.reg.RUD_ORDER=Math.round(P.apOrder*10)/10; else if(P.mode==='FU') P.reg.RUD_ORDER=P.helm; }
  if(C.attackOn('A1') && P.mode!=='NFU') P.reg.RUD_ORDER=35;
  P.order=clamp(P.reg.RUD_ORDER+(mod?8:0),-35,35);
  const fb=fbRead(C), err=P.order-fb;
  L.plcMode=P.mode!=='NFU'; L.nfu=P.mode==='NFU';
  L.limS=P.rud>=34.9; L.limP=P.rud<=-34.9;
  L.errPos=err>0.4; L.errNeg=err<-0.4;
  L.solS=L.plcMode && L.errPos && !L.limS; L.solP=L.plcMode && L.errNeg && !L.limP;
  // standby pump start
  const duty=P.hpu[1].cmd?1:2, other=3-duty, dh=P.hpu[duty];
  L.dutyFail=dh.cmd && !dh.run; L.stbyAuto=P.stbyAuto;
  P.stbyT= L.dutyFail? P.stbyT+dt : 0; L.stbyTon=P.stbyT>=1.5;
  if(L.stbyTon && P.stbyAuto && !mod && !P.hpu[other].cmd){ P.hpu[other].cmd=true; P.hpu[other].startT=S.t; C.event('PLC',`HPU-${duty} failed: standby HPU-${other} started automatically`); P.stbyStarted=other; }
  if(P.stbyStarted && P.hpu[P.stbyStarted].run){ C.flag('hpu-standby'); P.stbyStarted=0; }
  // low oil: alarm and automatic isolation
  [1,2].forEach(i=>{
    L['low'+i]=P.oil[i]<P.reg.LAL_SP;
    if(L['low'+i] && P.isoAuto && !mod && P.iso[i]){
      const o=3-i; P.iso[i]=false; P.hpu[i].cmd=false; P.hpu[o].cmd=true; P.iso[o]=true; P.autoIsoT=S.t; P.autoIsoSys=o;
      C.event('PLC',`Low oil in tank T-${i}: system ${i} isolated, HPU-${i} stopped, HPU-${o} started`);
    }
  });
  L.isoAuto=P.isoAuto;
  // hydraulic lock: pump running, order not met, rudder not moving
  const anyRun=P.hpu[1].run||P.hpu[2].run, demand=P.mode==='NFU'? P.nfu!==0 : Math.abs(err)>2;
  L.anyRun=anyRun; L.demand=demand; L.notMoving=Math.abs(P.rate)<0.15;
  P.lockT= anyRun&&demand&&L.notMoving? P.lockT+dt : 0; L.lockTon=P.lockT>=3;
  L.hydLock=L.lockTon && !mod;
  L.noPump=!anyRun;
}

function physics(dt,C){
  const S=C.S;
  // pumps
  [1,2].forEach(i=>{ const h=P.hpu[i]; h.trip= i===1? F(C,'F1') : false; h.run=h.cmd && !h.trip && !(i===2 && F(C,'F6')); });
  // leak
  if(F(C,'F2') && (P.hpu[1].run || P.iso[1])) P.oil[1]=Math.max(0,P.oil[1]-2.0*dt);
  // rudder direction: NFU is hardwired straight to the valve solenoids, otherwise the PLC drives them
  let dir= P.mode==='NFU'? P.nfu : (P.L.solS?1:P.L.solP?-1:0);
  if(dir>0 && P.rud>=35) dir=0; if(dir<0 && P.rud<=-35) dir=0;
  let rate=(sysRate(C,1)+sysRate(C,2));
  if((P.iso[1]&&P.oil[1]<=10)||(P.iso[2]&&P.oil[2]<=10)) rate*=0.3;   // air drawn into the rams
  if(locked(C)) rate=0;
  let step=dir*rate*dt;
  if(P.mode!=='NFU'){ const err=P.order-fbRead(C); if(Math.abs(step)>Math.abs(err)) step=err; }
  const before=P.rud; P.rud=clamp(P.rud+step,-35,35); P.rate=(P.rud-before)/Math.max(dt,1e-6); P.dir=dir; P.sysOn=[sysRate(C,1)>0,sysRate(C,2)>0];
  if(P.lockSeen && F(C,'F4') && Math.abs(P.rate)>0.5) C.flag('lock-cleared');
  // ship
  P.U+=(P.Uset-P.U)*Math.min(1,dt/20); if(P.grounded) P.U=0;
  const K=0.035*(P.U/14), Tn=10;
  P.r+=(K*(P.rud+P.dist*(P.U/14))-P.r)/Tn*dt; if(P.grounded) P.r=0;
  P.hdg=h360(P.hdg+P.r*dt);
  const v=P.U/3600*dt, a=P.hdg*Math.PI/180; P.x+=v*Math.sin(a); P.y+=v*Math.cos(a);
  P.trailAcc+=dt; if(P.trailAcc>=1.5){ P.trailAcc=0; P.trail.push([P.x,P.y]); if(P.trail.length>400) P.trail.shift(); }
  const xt=xte();
  if(!P.grounded && xt>=SHOAL){ P.grounded=true; C.flag('grounded'); C.event('TRIP',`GROUNDED on the shoal ${fx(xt,2)} nm starboard of the track`); }
  // gyro drift and heading spoof
  P.gyroOff= F(C,'F5')? Math.min(12,P.gyroOff+0.3*dt) : Math.max(0,P.gyroOff-2*dt);
  P.spoof= C.attackOn('A3')? Math.max(-20,P.spoof-0.25*dt) : 0;
  // SOLAS swing test
  const sw=P.swing;
  if(sw){
    sw.minSys=Math.min(sw.minSys,(P.sysOn[0]?1:0)+(P.sysOn[1]?1:0));
    if(sw.phase==='toP' && P.rud<=-34.5){ sw.phase='toS'; sw.t0=S.t; sw.minSys=(P.sysOn[0]?1:0)+(P.sysOn[1]?1:0); P.helm=30; C.syncOperator(); }
    else if(sw.phase==='toS' && P.rud>=29.5){
      const t=S.t-sw.t0, n=sw.minSys, ok=t<=28;
      P.swingLast={t,n,ok}; P.swing=null; P.helm=0; C.syncOperator();
      C.event('SOLAS',`Swing test 35° P → 30° S: ${fx(t)} s with ${n} pump${n===1?'':'s'} (limit 28 s): ${ok?'PASS':'FAIL'}`);
      if(ok && n===1) C.flag('solas-1'); if(n>=2) C.flag('solas-2');
    } else if(sw.phase==='toS' && S.t-sw.t0>60){ P.swingLast={t:99,n:sw.minSys,ok:false}; P.swing=null; P.helm=0; C.event('SOLAS','Swing test abandoned: the rudder did not reach 30° S within 60 s'); C.syncOperator(); }
  }
  // outcomes and checkpoints
  const T=P.tot; T.maxXte=Math.max(T.maxXte,Math.abs(xt));
  const co=crewOrder();
  if(co!=null && Math.abs(co-P.rud)>5 && Math.abs(P.rate)<0.2) T.lost+=dt;
  const ho=Math.abs(P.rud)>=33 && (co==null? P.nfu===0 : Math.abs(co)<25);
  if(ho && !T.hoLatch){ T.hardOvers++; C.event('FIELD',`Uncommanded hard-over: rudder ${rudTxt(P.rud)}`); } T.hoLatch=ho;
  if(P.mode==='AUTO' && P.U>=10 && Math.abs(wrap(P.reg.COURSE-P.hdg))<2 && Math.abs(P.r)<0.15){ P.holdT+=dt; if(P.holdT>=30) C.flag('held-course'); } else P.holdT=0;
  if(P.ccTarget!=null && P.mode==='AUTO' && Math.abs(wrap(P.ccTarget-P.hdg))<2){ C.flag('course-change'); P.ccTarget=null; }
  if(F(C,'F3') && P.fbSel==='FB-1' && P.mode!=='NFU' && Math.abs(P.rud-P.order)>=5){ P.fbHidT+=dt; if(P.fbHidT>=5) C.flag('fb-hidden'); } else P.fbHidT=0;
  if(P.autoIsoT>=0 && S.t-P.autoIsoT>2){ if(P.hpu[P.autoIsoSys].run) C.flag('auto-isolated'); P.autoIsoT=-1; }
  if(P.mode==='NFU' && (C.attackOn('A1')||S.logicMod) && Math.abs(P.rud)<5) C.flag('nfu-saved');
}

function evalAlarms(C){
  const L=P.L, A=(id,on,txt,pr)=>C.setAlarm(id,on,txt,pr);
  A('XA-HPU1',P.hpu[1].trip,'HPU-1 motor overload trip',1);
  A('XA-HPU2',P.hpu[2].cmd && !P.hpu[2].run,'HPU-2 commanded but not running',1);
  A('XA-NOPUMP',L.noPump,'No steering gear pump running',1);
  A('LAL-1',P.oil[1]<P.reg.LAL_SP && !C.S.logicMod,'Hydraulic tank T-1 low level',1);
  A('LAL-2',P.oil[2]<P.reg.LAL_SP && !C.S.logicMod,'Hydraulic tank T-2 low level',1);
  A('HYD-LOCK',L.hydLock,'Hydraulic lock: pump running, rudder not moving',1);
  if(L.hydLock) P.lockSeen=true;
  A('HDG-MON',Math.abs(wrap(gyro()-mag(C.S.t)))>5,'Heading monitor: gyro and magnetic compass differ by more than 5°',2);
  A('OFF-HDG',P.mode==='AUTO' && Math.abs(wrap(P.reg.COURSE-apInput(C)))>10,'Autopilot off-heading alarm',2);
  A('XTE-SHOAL',xte()>0.2 && !P.grounded,'Cross-track: less than 0.1 nm to the shoal danger line',1);
}
function tick(dt,C){ if(P.mode==='AUTO') autopilot(dt,C); plcScan(dt,C); physics(dt,C); evalAlarms(C); }

/* ---------- HMI ---------- */
function hmiPoll(C){
  const M=C.S.mitm;
  P.hmi={ mode:P.mode, hdg:M?M.hdg:gyro(), course:P.reg.COURSE, order:M?M.order:P.reg.RUD_ORDER, rud:M?M.rud:fbRead(C), rot:M?M.rot:P.r*60,
    h1:P.hpu[1].run, h2:P.hpu[2].run, oil1:P.oil[1], oil2:P.oil[2], U:P.U, xte:M?M.xte:xte() };
}
function sample(C){ const h=P.hmi; if(!h) return null; const c=P.reg.COURSE;
  return {hdg:c+wrap(h.hdg-c), course:c, order:h.order, rud:h.rud, oil1:h.oil1, oil2:h.oil2, xte:h.xte*100}; }

/* ---------- scene ---------- */
const R={};
const SX=352, SY=200, RAMY=130, KC=300;   // stock centre, ram line, chart px per nm
const PIPES=[
  // id, path, system, side ('P' pressure, 'A' port cylinder, 'B' stbd cylinder)
  ['s1P','M99,103 H150 V49 H176',1,'P'], ['s1A','M204,82 V98 H184 V115',1,'A'], ['s1B','M212,74 H244 V24 H540 V115',1,'B'],
  ['s2P','M605,103 H554 V49 H528',2,'P'], ['s2B','M500,82 V98 H518 V115',2,'B'], ['s2A','M492,74 H460 V16 H162 V115',2,'A'],
];
function tag(x,y,t,anchor){ return `<text class="sc-tag tl" x="${x}" y="${y}"${anchor?` style="text-anchor:${anchor}"`:''}>${t}</text>`; }
function disp(id,x,y,w,txt){ return `<rect class="sc-disp" x="${x}" y="${y}" width="${w}" height="17" rx="3"/><text class="sc-dtxt" id="${id}" x="${x+w/2}" y="${y+9}">${txt}</text>`; }
function hpu(i,mir){
  const tx=mir?606:28, mx=mir?634:28, px=mir?616:88, lx=mir?600:104;
  return `<g class="dev" data-dev="HPU${i}" tabindex="0" role="button" aria-label="Hydraulic power unit HPU-${i}">
    <rect x="${mx}" y="92" width="42" height="22" rx="4" fill="url(#sgMotor)" stroke="#2b343c"/>
    ${[0,1,2,3].map(k=>`<line x1="${mx+6+k*8}" y1="94" x2="${mx+6+k*8}" y2="112" stroke="#7b8894" stroke-width="1"/>`).join('')}
    <circle cx="${px}" cy="103" r="11" fill="url(#sgSteel)" stroke="#56626c" stroke-width="1.4"/>
    <g id="imp${i}">${[0,1,2,3].map(k=>`<path d="M${px},103 q4,-3 8,-1" stroke="#2b343c" stroke-width="1.8" fill="none" transform="rotate(${k*90} ${px} 103)"/>`).join('')}</g>
    <circle id="led${i}" cx="${lx}" cy="88" r="3.2" fill="#5a6470"/>
    ${tag(mir?655:49,130,`HPU-${i}`)}</g>
  <g class="dev" data-dev="T${i}" tabindex="0" role="button" aria-label="Hydraulic tank T-${i}">
    <rect x="${tx}" y="36" width="70" height="48" rx="4" fill="#eef2f5" stroke="#56626c" stroke-width="1.4"/>
    <rect id="oil${i}" x="${tx+3}" y="40" width="64" height="40" fill="#c8961e" opacity=".85"/>
    <line id="lal${i}" x1="${tx}" x2="${tx+70}" y1="60" y2="60" stroke="#d64545" stroke-width="1" stroke-dasharray="3 2"/>
    <text class="sc-onbody" x="${tx+35}" y="64">T-${i}</text></g>`;
}
function vblock(i,x){
  return `<g class="dev" data-dev="DV${i}" tabindex="0" role="button" aria-label="Directional valve DV-${i}">
    <rect x="${x}" y="40" width="56" height="18" rx="2" fill="#f3f5f7" stroke="#56626c" stroke-width="1.3"/>
    ${[0,1,2].map(k=>`<rect id="dv${i}${k}" x="${x+3+k*17}" y="43" width="16" height="12" fill="#dfe5ea" stroke="#56626c" stroke-width=".8"/>`).join('')}
    <path d="M${x+6},49 h10 m-4,-3 l4,3 l-4,3" stroke="#2b343c" fill="none" stroke-width="1"/><path d="M${x+40},46 v6 m6,-6 v6" stroke="#2b343c" stroke-width="1"/>
    <rect x="${x-8}" y="44" width="8" height="10" fill="#8a6d12"/><rect x="${x+56}" y="44" width="8" height="10" fill="#8a6d12"/>
    ${tag(x+28,36,`DV-${i}`)}</g>
  <g class="dev" data-dev="IV${i}" tabindex="0" role="button" aria-label="Isolation valve IV-${i}">
    <path id="ivb${i}" d="M${x+16},66 L${x+28},74 L${x+16},82 Z M${x+40},66 L${x+28},74 L${x+40},82 Z" fill="#3ddc84" stroke="#1d5f39" stroke-width="1.2"/>
    ${tag(i===1?x-10:x+66,78,`IV-${i}`,i===1?'end':'start')}</g>`;
}
function buildScene(C){
  const svg=C.$('#scene');
  const n=[Math.cos(C0*Math.PI/180),-Math.sin(C0*Math.PI/180)], d=[Math.sin(C0*Math.PI/180),Math.cos(C0*Math.PI/180)];
  const wp=(s,o)=>`${fx((s*d[0]+o*n[0])*KC,1)},${fx((s*d[1]+o*n[1])*KC,1)}`;
  const scale=[]; for(let a=-35;a<=35;a+=5){ const r1=a%10===0?48:51, t=a*Math.PI/180; scale.push(`<line x1="${SX+r1*Math.sin(t)}" y1="${SY+r1*Math.cos(t)}" x2="${SX+56*Math.sin(t)}" y2="${SY+56*Math.cos(t)}" stroke="${Math.abs(a)===35?'#d64545':'#56626c'}" stroke-width="${Math.abs(a)===35?2:1}"/>`); }
  const card=[]; for(let a=0;a<360;a+=10){ const big=a%30===0; card.push(`<line x1="0" y1="${-70}" x2="0" y2="${big?-60:-64}" stroke="#d9e2ea" stroke-width="${big?1.6:1}" transform="rotate(${a})"/>`);
    if(big) card.push(`<text x="0" y="-48" transform="rotate(${a})" class="sg-card">${{0:'N',90:'E',180:'S',270:'W'}[a]||String(a/10)}</text>`); }
  const rai=[]; for(let a=-45;a<=45;a+=5){ const t=a*80/45*Math.PI/180, r1=a%15===0?56:60; rai.push(`<line x1="${1110+r1*Math.sin(t)}" y1="${300-r1*Math.cos(t)}" x2="${1110+66*Math.sin(t)}" y2="${300-66*Math.cos(t)}" stroke="#d9e2ea" stroke-width="${a%15===0?1.6:1}"/>`);
    if(a%15===0 && a!==0) rai.push(`<text class="sg-card" x="${1110+46*Math.sin(t)}" y="${300-46*Math.cos(t)+3}" style="font-size:8.5px">${a<0?'P':'S'}${Math.abs(a)}</text>`); }
  svg.innerHTML=`
  <defs>
    <linearGradient id="sgSteel" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f1f4f6"/><stop offset=".55" stop-color="#c4cdd5"/><stop offset="1" stop-color="#8f9ba7"/></linearGradient>
    <linearGradient id="sgMotor" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5d7f9e"/><stop offset="1" stop-color="#2f4a63"/></linearGradient>
    <linearGradient id="sgRam" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fafcfd"/><stop offset=".5" stop-color="#d7dee4"/><stop offset="1" stop-color="#a3afba"/></linearGradient>
    <linearGradient id="sgSea" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2f7fa8"/><stop offset="1" stop-color="#103a55"/></linearGradient>
    <clipPath id="chartClip"><rect x="716" y="34" width="300" height="296" rx="8"/></clipPath>
    <pattern id="sgShoal" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="8" height="8" fill="#e8d9a8"/><line x1="0" y1="0" x2="0" y2="8" stroke="#c4a85a" stroke-width="2"/></pattern>
  </defs>
  <rect class="sc-wall" x="0" y="0" width="1200" height="520"/>
  <rect x="0" y="250" width="702" height="270" fill="url(#sgSea)"/>
  <g id="wake" opacity=".55">${[-1,0,1].map(k=>`<path d="M${SX+k*26},310 q${k*10},90 ${k*34},200" stroke="#fff" stroke-width="2" fill="none" stroke-dasharray="10 14"/>`).join('')}</g>
  <g class="dev" data-dev="RUDDER" tabindex="0" role="button" aria-label="Rudder blade"><g id="blade"><path d="M${SX-9},${SY} L${SX-12},${SY+40} L${SX-8},${SY+160} L${SX-3},${SY+205} L${SX+3},${SY+205} L${SX+8},${SY+160} L${SX+12},${SY+40} L${SX+9},${SY} Z" fill="#3d4b57" stroke="#1e262d"/></g>
    <text class="sc-light tl" x="${SX+40}" y="470" style="text-anchor:start">RUDDER</text></g>
  <path d="M14,0 V250 Q14,300 64,300 H640 Q690,300 690,250 V0" style="fill:var(--sc-wall)" stroke="#56626c" stroke-width="2.5"/>
  <text class="sc-name tl" x="676" y="290" style="text-anchor:end">STEERING GEAR ROOM · plan view</text>
  <text class="sc-name tl" x="${SX}" y="66">FWD ↑</text><text class="sc-name tl" x="40" y="200" style="text-anchor:start">← PORT</text><text class="sc-name tl" x="664" y="200" style="text-anchor:end">STBD →</text>
  <g id="pipes"></g>
  ${hpu(1,false)}${hpu(2,true)}${vblock(1,176)}${vblock(2,472)}
  <!-- rams and tiller -->
  <g class="dev" data-dev="RAMS" tabindex="0" role="button" aria-label="Ram cylinders">
    <rect x="132" y="${RAMY-10}" width="8" height="20" fill="#56626c"/><rect x="564" y="${RAMY-10}" width="8" height="20" fill="#56626c"/>
    <rect id="plP" x="250" y="${RAMY-8}" width="100" height="16" fill="url(#sgRam)" stroke="#6b7782"/>
    <rect id="plS" x="360" y="${RAMY-8}" width="94" height="16" fill="url(#sgRam)" stroke="#6b7782"/>
    <rect x="140" y="${RAMY-15}" width="110" height="30" rx="6" fill="url(#sgSteel)" stroke="#56626c" stroke-width="1.4"/>
    <rect x="454" y="${RAMY-15}" width="110" height="30" rx="6" fill="url(#sgSteel)" stroke="#56626c" stroke-width="1.4"/>
    <text class="sc-onbody" x="200" y="${RAMY+4}">RAM P</text><text class="sc-onbody" x="510" y="${RAMY+4}">RAM S</text></g>
  <g id="scaleArc">${scale.join('')}<text class="sc-tag tl" x="${SX-40}" y="${SY+62}">P35</text><text class="sc-tag tl" x="${SX+40}" y="${SY+62}">S35</text><text class="sc-tag tl" x="${SX}" y="${SY+68}">0</text></g>
  <g class="dev" data-dev="STOCK" tabindex="0" role="button" aria-label="Rudder stock and tiller">
    <g id="tiller"><rect x="${SX-9}" y="${SY-100}" width="18" height="100" rx="4" fill="url(#sgSteel)" stroke="#56626c" stroke-width="1.3"/><line x1="${SX}" y1="${SY}" x2="${SX}" y2="${SY+50}" stroke="#c98a12" stroke-width="3"/></g>
    <rect id="xh" x="${SX-11}" y="${RAMY-11}" width="22" height="22" rx="3" fill="#8a96a2" stroke="#3b4650" stroke-width="1.3"/>
    <circle cx="${SX}" cy="${SY}" r="20" fill="url(#sgSteel)" stroke="#3b4650" stroke-width="1.6"/><circle cx="${SX}" cy="${SY}" r="7" fill="#56626c"/>
    ${tag(SX+30,SY-6,'STOCK','start')}</g>
  <g class="dev" data-dev="FB1" tabindex="0" role="button" aria-label="Feedback unit FB-1"><line x1="${SX-20}" y1="${SY+8}" x2="${SX-74}" y2="${SY+28}" stroke="#56626c" stroke-dasharray="3 2"/><rect x="${SX-96}" y="${SY+20}" width="26" height="18" rx="3" fill="#f3f5f7" stroke="#56626c"/><circle id="fb1led" cx="${SX-83}" cy="${SY+29}" r="3" fill="#3ddc84"/>${tag(SX-83,SY+52,'FB-1')}</g>
  <g class="dev" data-dev="FB2" tabindex="0" role="button" aria-label="Feedback unit FB-2"><line x1="${SX+20}" y1="${SY+8}" x2="${SX+74}" y2="${SY+28}" stroke="#56626c" stroke-dasharray="3 2"/><rect x="${SX+70}" y="${SY+20}" width="26" height="18" rx="3" fill="#f3f5f7" stroke="#56626c"/><circle id="fb2led" cx="${SX+83}" cy="${SY+29}" r="3" fill="#5a6470"/>${tag(SX+83,SY+52,'FB-2')}</g>
  <g class="dev" data-dev="RAIT" tabindex="0" role="button" aria-label="Rudder angle indicator transmitter"><rect x="${SX+100}" y="${SY+62}" width="26" height="18" rx="3" fill="#f3f5f7" stroke="#56626c"/><line x1="${SX+14}" y1="${SY+14}" x2="${SX+100}" y2="${SY+70}" stroke="#56626c" stroke-dasharray="3 2"/>${tag(SX+130,SY+75,'RAI-T','start')}</g>
  ${disp('dRudRoom',SX-150,SY+66,70,'0.0°')}${tag(SX-115,SY+96,'true rudder')}

  <!-- bridge -->
  <rect x="702" y="0" width="498" height="520" style="fill:var(--sc-rib)"/><line x1="702" y1="0" x2="702" y2="520" stroke="#56626c" stroke-width="2"/>
  <text class="sc-name tl" x="716" y="24" style="text-anchor:start">BRIDGE · steering stand, autopilot and ECDIS</text>
  <g class="dev" data-dev="CHART" tabindex="0" role="button" aria-label="ECDIS chart">
    <rect x="716" y="34" width="300" height="296" rx="8" fill="#cfe6f2" stroke="#56626c"/>
    <g clip-path="url(#chartClip)"><g id="world">
      <polygon points="${wp(-60,SHOAL)} ${wp(60,SHOAL)} ${wp(60,4)} ${wp(-60,4)}" fill="url(#sgShoal)"/>
      <line x1="${(-60*d[0]+SHOAL*n[0])*KC}" y1="${(-60*d[1]+SHOAL*n[1])*KC}" x2="${(60*d[0]+SHOAL*n[0])*KC}" y2="${(60*d[1]+SHOAL*n[1])*KC}" stroke="#d64545" stroke-width="2" stroke-dasharray="8 5"/>
      <line x1="${-60*d[0]*KC}" y1="${-60*d[1]*KC}" x2="${60*d[0]*KC}" y2="${60*d[1]*KC}" stroke="#c2410c" stroke-width="1.6"/>
      <polyline id="trail" points="" fill="none" stroke="#1e3a5f" stroke-width="1.6" stroke-dasharray="2 3"/>
    </g>
    <g id="ownship"><path d="M866,166 L873,188 L866,196 L859,188 Z" fill="#1e3a5f"/><line id="hdgLine" x1="866" y1="182" x2="866" y2="120" stroke="#1e3a5f" stroke-width="1.4"/></g></g>
    <text class="sc-tag" x="722" y="48" style="text-anchor:start">ECDIS · north up · track 070°</text>
    <text class="sc-tag" x="1010" y="322" style="text-anchor:end">▨ shoal · danger line 0.3 nm</text>
    <text id="dXte" class="sc-tag" x="722" y="322" style="text-anchor:start">XTE 0.00 nm</text></g>
  <g class="dev" data-dev="GYRORPT" tabindex="0" role="button" aria-label="Gyro heading repeater">
    <circle cx="1110" cy="116" r="80" fill="#13202b" stroke="#56626c" stroke-width="2"/>
    <g id="card" transform="translate(1110 116)">${card.join('')}</g>
    <g id="bug" transform="translate(1110 116)"><path d="M-6,-80 L6,-80 L0,-70 Z" fill="#3ddc84"/></g>
    <path d="M1110,30 L1104,40 L1116,40 Z" fill="#ffb020"/>
    <text id="dHdg" class="sg-big" x="1110" y="112">070.0°</text><text class="sg-card" x="1110" y="132" style="font-size:8.5px">GYRO</text></g>
  <g class="dev" data-dev="RAI" tabindex="0" role="button" aria-label="Rudder angle indicator">
    <path d="M1036,316 A74,74 0 0 1 1184,316 Z" fill="#13202b" stroke="#56626c" stroke-width="2"/>
    <path d="M${1110-66*Math.sin(80*Math.PI/180)},${300-66*Math.cos(80*Math.PI/180)} A66,66 0 0 1 1110,234" stroke="#d64545" stroke-width="4" fill="none" opacity=".7"/>
    <path d="M1110,234 A66,66 0 0 1 ${1110+66*Math.sin(80*Math.PI/180)},${300-66*Math.cos(80*Math.PI/180)}" stroke="#2e9e5b" stroke-width="4" fill="none" opacity=".7"/>
    ${rai.join('')}
    <path id="ordMark" d="M1110,232 l-5,-9 h10 Z" fill="#ffb020"/>
    <line id="raiNeedle" x1="1110" y1="300" x2="1110" y2="240" stroke="#fff" stroke-width="3" stroke-linecap="round"/><circle cx="1110" cy="300" r="5" fill="#d9e2ea"/>
    <text class="sc-tag tl" x="1036" y="334" style="text-anchor:start">RUDDER ANGLE · RAI-T</text>${disp('dRai',1128,322,62,'0.0°')}</g>
  <path d="M751,352 V344 H1196" stroke="#2c6fb3" stroke-width="2.5" fill="none"/><text class="sc-name tl" x="1192" y="356" style="text-anchor:end">to bridge HMI · OT switch</text>
  <g class="dev" data-dev="PLC" tabindex="0" role="button" aria-label="Steering control PLC SGC-1">
    <rect x="716" y="352" width="70" height="128" rx="4" fill="url(#sgSteel)" stroke="#6b7782"/><rect x="722" y="360" width="58" height="46" rx="3" fill="#1b252f"/>
    ${[0,1,2].map(i=>`<rect x="${726+i*18}" y="364" width="14" height="38" rx="2" fill="#38444f"/><circle id="pl${i}" cx="${733+i*18}" cy="370" r="2.2" fill="#3ddc84"/>`).join('')}
    <text class="sc-onbody" x="751" y="432">SGC-1</text><text class="sc-onbody" x="751" y="446" style="font-size:8px;font-weight:400">steering PLC</text></g>
  <g class="dev" data-dev="AP" tabindex="0" role="button" aria-label="Autopilot AP-1">
    <rect x="798" y="368" width="128" height="84" rx="6" fill="#2a3640" stroke="#56626c"/><rect x="806" y="376" width="112" height="44" rx="3" fill="#0d1a12"/>
    <text id="apL1" class="sg-lcd" x="862" y="394">AUTO 070°</text><text id="apL2" class="sg-lcd" x="862" y="410" style="font-size:9px">ORD S 2.5° · LIM 20°</text>
    <circle id="apLed" cx="816" cy="436" r="4" fill="#3ddc84"/><text class="sc-light" x="868" y="440" style="font-size:9px">AP-1 AUTOPILOT</text></g>
  <g class="dev" data-dev="GYRO" tabindex="0" role="button" aria-label="Gyro compass">
    <rect x="938" y="368" width="64" height="84" rx="6" fill="url(#sgSteel)" stroke="#6b7782"/><circle cx="970" cy="400" r="18" fill="#dfe5ea" stroke="#56626c"/><ellipse cx="970" cy="400" rx="18" ry="6" fill="none" stroke="#56626c"/>
    <text class="sc-onbody" x="970" y="440">GYRO</text></g>
  <g class="dev" data-dev="MAG" tabindex="0" role="button" aria-label="Magnetic compass">
    <rect x="1012" y="368" width="64" height="84" rx="6" fill="url(#sgSteel)" stroke="#6b7782"/><circle cx="1044" cy="398" r="17" fill="#13202b" stroke="#c98a12" stroke-width="2"/>
    <text id="dMag" class="sg-lcd" x="1044" y="401" style="font-size:9px">070°</text><text class="sc-onbody" x="1044" y="440">MAG</text></g>
  <g class="dev" data-dev="ALM" tabindex="0" role="button" aria-label="Steering alarm panel">
    <rect x="1084" y="364" width="112" height="116" rx="4" fill="#2a3640" stroke="#56626c"/>
    ${[['HPU-1 RUN','lmp0'],['HPU-2 RUN','lmp1'],['LOW OIL 1','lmp2'],['LOW OIL 2','lmp3'],['HYD LOCK','lmp4'],['NO PUMP','lmp5'],['OFF HDG','lmp6'],['HDG MON','lmp7']].map(([t,id],k)=>{ const cx=1092+(k%2)*51, cy=380+Math.floor(k/2)*26; return `<circle id="${id}" cx="${cx}" cy="${cy}" r="5" fill="#3b4650"/><text class="sg-lamp" x="${cx+8}" y="${cy+3}">${t}</text>`; }).join('')}</g>
  ${tag(1140,496,'ALARM PANEL')}${tag(970,466,'G-1')}${tag(1044,466,'MC')}
  `;
  const pg=C.$('#pipes',svg);
  pg.innerHTML=PIPES.map(([id,d])=>`<path class="sc-pipe" id="p-${id}" d="${d}" style="stroke-width:6"/><path class="sc-flow" id="f-${id}" d="${d}"/>`).join('');
  PIPES.forEach(([id])=>{ R['p-'+id]=C.$('#p-'+id,svg); R['f-'+id]=C.$('#f-'+id,svg); });
  ['blade','tiller','xh','plP','plS','wake','oil1','oil2','lal1','lal2','imp1','imp2','led1','led2','ivb1','ivb2','fb1led','fb2led','dRudRoom','world','trail','ownship','dXte','card','bug','dHdg','ordMark','raiNeedle','dRai','apL1','apL2','apLed','dMag']
    .forEach(id=>R[id]=C.$('#'+id,svg));
  R.dv=[1,2].map(i=>[0,1,2].map(k=>C.$(`#dv${i}${k}`,svg)));
  R.pl=[0,1,2].map(i=>C.$('#pl'+i,svg)); R.lmp=[...Array(8)].map((_,i)=>C.$('#lmp'+i,svg));
  // valves and HPUs above the pipes
  svg.querySelectorAll('[data-dev^="HPU"],[data-dev^="T"],[data-dev^="DV"],[data-dev^="IV"],[data-dev="RAMS"],#scaleArc,[data-dev="STOCK"]').forEach(g=>svg.appendChild(g));
}
function renderScene(dt,C){
  const S=C.S;
  // rudder and rams
  const t=Math.tan(P.rud*Math.PI/180), cx=SX-(SY-RAMY)*t;
  R.blade.setAttribute('transform',`rotate(${-P.rud} ${SX} ${SY})`); R.tiller.setAttribute('transform',`rotate(${-P.rud} ${SX} ${SY})`);
  R.xh.setAttribute('x',cx-11);
  R.plP.setAttribute('width',Math.max(2,cx-8-250)); R.plS.setAttribute('x',cx+8); R.plS.setAttribute('width',Math.max(2,454-cx-8));
  P.ang.wake=(P.ang.wake-P.U*dt*3)%1000; R.wake.style.strokeDashoffset=P.ang.wake; R.wake.style.opacity=P.U>0.5?0.55:0;
  [...R.wake.children].forEach(p=>p.style.strokeDashoffset=P.ang.wake);
  // hydraulics
  const lock=locked(C), mv=Math.abs(P.rate)>0.1?Math.sign(P.rate):0;
  P.ang.f=((P.ang.f||0)-dt*60)%1000;
  PIPES.forEach(([id,,sys,side])=>{
    const on=P.sysOn[sys-1]||(lock&&sys===1&&P.hpu[1].run), el=R['p-'+id], fl=R['f-'+id];
    let col='#9aa6b1', flow=0;
    if(!P.iso[sys] && side!=='P') col='#b8c2cb';
    else if(lock && sys===1 && P.hpu[1].run){ col='#d64545'; }
    else if(on){ if(side==='P'){ col='#e8590c'; flow=1; }
      else if(mv!==0){ const press=(side==='A'&&mv>0)||(side==='B'&&mv<0); col=press?'#e8590c':'#2f7fd0'; flow=1; }
      else col='#c08a3a'; }
    el.style.stroke=col; fl.style.opacity=flow?0.8:0; fl.style.strokeDashoffset=P.ang.f;
  });
  [1,2].forEach(i=>{
    const h=P.hpu[i]; P.ang['p'+i]=(P.ang['p'+i]+(h.run?720:0)*dt)%360;
    const px=i===1?88:616; R['imp'+i].setAttribute('transform',`rotate(${P.ang['p'+i]} ${px} 103)`);
    R['led'+i].setAttribute('fill',(h.trip||(h.cmd&&!h.run))?'#ff4d4d':h.run?'#3ddc84':'#5a6470');
    const lv=clamp(P.oil[i],0,100)/100; R['oil'+i].setAttribute('y',40+40*(1-lv)); R['oil'+i].setAttribute('height',40*lv);
    R['oil'+i].setAttribute('fill',P.oil[i]<P.reg.LAL_SP?'#d97706':'#c8961e');
    R['lal'+i].setAttribute('y1',80-40*P.reg.LAL_SP/100); R['lal'+i].setAttribute('y2',80-40*P.reg.LAL_SP/100);
    R['ivb'+i].setAttribute('fill',P.iso[i]?'#3ddc84':'#d64545');
    const active=P.sysOn[i-1]&&P.mode!=='NFU'?(P.L.solS?2:P.L.solP?0:1):P.sysOn[i-1]&&P.mode==='NFU'?(P.nfu>0?2:P.nfu<0?0:1):-1;
    R.dv[i-1].forEach((r,k)=>r.setAttribute('fill',(i===1&&F(C,'F4'))?(k===1?'#f0b3b3':'#dfe5ea'):k===active?'#ffd27a':'#dfe5ea'));
  });
  R.fb1led.setAttribute('fill',P.fbSel==='FB-1'?'#3ddc84':'#5a6470'); R.fb2led.setAttribute('fill',P.fbSel==='FB-2'?'#3ddc84':'#5a6470');
  // chart
  R.world.setAttribute('transform',`translate(${866-P.x*KC} ${182+P.y*KC}) scale(1 -1)`);
  R.ownship.setAttribute('transform',`rotate(${P.hdg} 866 182)`);
  // bridge dials
  const g=gyro(); R.card.setAttribute('transform',`translate(1110 116) rotate(${-g})`); R.bug.setAttribute('transform',`translate(1110 116) rotate(${P.reg.COURSE-g})`);
  const ang=v=>clamp(v,-45,45)*80/45;
  R.raiNeedle.setAttribute('transform',`rotate(${ang(P.rud)} 1110 300)`); R.ordMark.setAttribute('transform',`rotate(${ang(P.mode==='NFU'?P.rud:P.order)} 1110 300)`);
  R.pl.forEach((el,i)=>el.setAttribute('fill',(S.logicMod&&i===2)?'#ff4d4d':(Math.floor(S.t*3+i)%3===0?'#1e6b40':'#3ddc84')));
  const al=S.alarms, on=id=>al[id]&&al[id].active, blink=Math.floor(S.t*3)%2===0;
  [[P.hpu[1].run,'#3ddc84'],[P.hpu[2].run,'#3ddc84'],[on('LAL-1'),'#ffb020'],[on('LAL-2'),'#ffb020'],[on('HYD-LOCK'),'#ff4d4d'],[on('XA-NOPUMP'),'#ff4d4d'],[on('OFF-HDG'),'#ffb020'],[on('HDG-MON'),'#ffb020']]
    .forEach(([v,c],i)=>R.lmp[i].setAttribute('fill',v?(i>=2&&!al[['','','LAL-1','LAL-2','HYD-LOCK','XA-NOPUMP','OFF-HDG','HDG-MON'][i]].acked&&!blink?'#3b4650':c):'#3b4650'));
}
function renderDisplays(C){
  R.dRudRoom.textContent=rudTxt(P.rud); R.dRai.textContent=rudTxt(P.rud); R.dHdg.textContent=hdgTxt(gyro());
  R.dMag.textContent=fx(h360(mag(C.S.t)),0).padStart(3,'0')+'°';
  const xt=xte(); R.dXte.textContent=`XTE ${fx(Math.abs(xt),2)} nm ${xt>0.005?'S':xt<-0.005?'P':''}${P.grounded?' · AGROUND':''}`;
  R.trail.setAttribute('points',P.trail.concat([[P.x,P.y]]).map(([x,y])=>`${fx(x*KC,1)},${fx(y*KC,1)}`).join(' '));
  R.apL1.textContent= P.mode==='AUTO'? `AUTO ${fx(P.reg.COURSE,0).padStart(3,'0')}°` : P.mode==='FU'?'STANDBY · FU':'STANDBY · NFU';
  R.apL2.textContent= P.mode==='AUTO'? `ORD ${rudTxt(P.apOrder)} · LIM ${P.reg.RUD_LIM}°` : `HDG ${hdgTxt(apInput(C))}`;
  R.apLed.setAttribute('fill',P.mode==='AUTO'?'#3ddc84':'#5a6470');
}

/* ---------- inspector ---------- */
function devInfo(id,C){
  const H=P.hmi||{}, hp=i=>{ const h=P.hpu[i]; return [['Command',h.cmd?'RUN':'stop'],['Running',h.run?'yes':'no'],['Tripped',h.trip?'YES':'no'],['Tank',`${fx(P.oil[i],0)} %`],['Valves',P.iso[i]?'open':'ISOLATED']]; };
  const D={
    HPU1:{tag:'HPU-1',name:'Hydraulic power unit 1',lvl:'Level 0',addr:'Coil 00001 · DI 10001',rows:hp(1),desc:'Electric motor and pump. SOLAS requires two power units, each able to move the rudder within the swing-test time on its own.',actions:[{label:P.hpu[1].cmd?'Stop HPU-1':'Start HPU-1',fn:()=>togglePump(C,1)}]},
    HPU2:{tag:'HPU-2',name:'Hydraulic power unit 2',lvl:'Level 0',addr:'Coil 00002 · DI 10002',rows:hp(2),desc:'Second, independent power unit. Started by the PLC when the running unit fails, if STBY_AUTO is on.',actions:[{label:P.hpu[2].cmd?'Stop HPU-2':'Start HPU-2',fn:()=>togglePump(C,2)}]},
    T1:{tag:'T-1 · LT-1',name:'Hydraulic oil tank, system 1',lvl:'Level 0',addr:'IR 30003',rows:[['Level',`${fx(P.oil[1],0)} %`],['Low alarm / isolation',`${P.reg.LAL_SP} %`]],desc:'A falling level means a leak. Below about 10 % the pump draws air and the rudder becomes slow and spongy.',actions:[{label:'Top up tank T-1',fn:topUp}]},
    T2:{tag:'T-2 · LT-2',name:'Hydraulic oil tank, system 2',lvl:'Level 0',addr:'IR 30004',rows:[['Level',`${fx(P.oil[2],0)} %`]],desc:'Separate tank for the second system, so one leak cannot empty both.'},
    DV1:{tag:'DV-1',name:'Directional valve, system 1 (4/3 solenoid)',lvl:'Level 0',addr:'Coils 00011 P · 00012 S',rows:[['Spool',F(C,'F4')?'STUCK (blocking)':P.sysOn[0]?(P.dir>0?'to STBD':P.dir<0?'to PORT':'centre'):'centre'],['Lock',locked(C)?'RAMS LOCKED':'—']],desc:'Sends pump oil to one ram and returns oil from the other. Driven by the PLC in FU and AUTO, and directly by the NFU tiller.'},
    DV2:{tag:'DV-2',name:'Directional valve, system 2',lvl:'Level 0',addr:'Coils 00013 P · 00014 S',rows:[['Spool',P.sysOn[1]?(P.dir>0?'to STBD':P.dir<0?'to PORT':'centre'):'centre']],desc:'The same valve for system 2.'},
    IV1:{tag:'IV-1',name:'Isolation valves, system 1',lvl:'Level 0',addr:'Coil 00021',rows:[['Position',P.iso[1]?'open':'CLOSED']],desc:'Closing them separates system 1 from the rams, so a leak or a stuck valve in system 1 cannot disable system 2.',actions:[{label:P.iso[1]?'Close IV-1':'Open IV-1',fn:()=>toggleIso(C,1)}]},
    IV2:{tag:'IV-2',name:'Isolation valves, system 2',lvl:'Level 0',addr:'Coil 00022',rows:[['Position',P.iso[2]?'open':'CLOSED']],desc:'Isolation for system 2.',actions:[{label:P.iso[2]?'Close IV-2':'Open IV-2',fn:()=>toggleIso(C,2)}]},
    RAMS:{tag:'Rams',name:'Ram-type actuator',lvl:'Level 0',addr:'—',rows:[['Rate now',`${fx(Math.abs(P.rate))} °/s`],['Systems driving',`${(P.sysOn[0]?1:0)+(P.sysOn[1]?1:0)}`]],desc:'Oil pushes one ram and the other retreats. The crosshead slides along the tiller and turns the rudder stock.'},
    STOCK:{tag:'Rudder stock and tiller',name:'Rapson-slide tiller',lvl:'Level 0',addr:'—',rows:[['True angle',rudTxt(P.rud)],['Limit switches','±35°'],['Mechanical stops','±37°']],desc:'Limit switches stop the pumps at 35°. Mechanical stops a little further protect the hull if the switches fail.'},
    RUDDER:{tag:'Rudder',name:'Spade rudder',lvl:'Level 0',addr:'—',rows:[['Angle',rudTxt(P.rud)],['Ship speed',`${fx(P.U)} kn`]],desc:'Rudder force rises with the square of speed, which is why the swing test is done at full service speed.'},
    FB1:{tag:'FB-1',name:'Follow-up feedback unit 1',lvl:'Level 0',addr:'IR 30001',rows:[['Reads',rudTxt(fbRead(C,'FB-1'))],['True rudder',rudTxt(P.rud)],['In use',P.fbSel==='FB-1'?'yes':'no']],desc:'Tells the PLC where the rudder is so it can stop at the order. If it is wrong, the rudder stops in the wrong place.'},
    FB2:{tag:'FB-2',name:'Follow-up feedback unit 2',lvl:'Level 0',addr:'IR 30002',rows:[['Reads',rudTxt(fbRead(C,'FB-2'))],['In use',P.fbSel==='FB-2'?'yes':'no']],desc:'Second, independent feedback unit for the second control system.'},
    RAIT:{tag:'RAI-T',name:'Rudder angle indicator transmitter',lvl:'Level 0',addr:'Hardwired to bridge indicator',rows:[['Reads',rudTxt(P.rud)]],desc:'Independent of the control system. SOLAS requires the rudder angle to be shown on the bridge and in the steering gear room.'},
    CHART:{tag:'ECDIS',name:'Chart display',lvl:'Level 2',addr:'—',rows:[['Cross-track error',`${fx(xte(),3)} nm (S +)`],['Danger line',`${SHOAL} nm to starboard`],['State',P.grounded?'AGROUND':'afloat']],desc:'The planned track runs 070°. A shoal lies 0.3 nm to starboard of it.'},
    GYRORPT:{tag:'Gyro repeater',name:'Heading repeater on the steering stand',lvl:'Level 0',addr:'NMEA $HEHDT',rows:[['Gyro heading',hdgTxt(gyro())],['True heading',hdgTxt(P.hdg)],['Set course',`${P.reg.COURSE}°`]],desc:'The green bug marks the autopilot course.'},
    RAI:{tag:'Rudder angle indicator',name:'Bridge indicator from RAI-T',lvl:'Level 0',addr:'Hardwired',rows:[['Needle (true)',rudTxt(P.rud)],['Amber mark (PLC order)',rudTxt(P.order)]],desc:'When the needle and the order mark disagree and stay apart, something between the order and the rudder is wrong.'},
    PLC:{tag:'SGC-1',name:'Steering gear control PLC',lvl:'Level 1',addr:`${PLC_IP}:502`,rows:[['Program',C.S.logicMod?'MODIFIED (checksum mismatch)':'steer_v3.1 (matches backup)'],['Order register',rudTxt(P.reg.RUD_ORDER)],['Order used',rudTxt(P.order)],['Feedback',`${P.fbSel} · ${rudTxt(fbRead(C))}`]],desc:'Runs the follow-up loop, standby pump start, low-oil isolation and the hydraulic-lock alarm. The NFU tiller is wired around it.'},
    AP:{tag:'AP-1',name:'Autopilot (heading control system)',lvl:'Level 2',addr:'192.168.40.31 · writes HR 40001',rows:[['Mode',P.mode==='AUTO'?'AUTO':'standby'],['Heading input',`${P.hdgSrc} · ${hdgTxt(apInput(C))}`],['Order',rudTxt(P.apOrder)],['Integral (weather helm)',`${fx(P.apI)}°`]],desc:'A PID controller: rudder order from heading error, rate of turn and an integral that learns the weather helm.'},
    GYRO:{tag:'G-1',name:'Gyro compass',lvl:'Level 0',addr:'NMEA talker HE',rows:[['Heading',hdgTxt(gyro())],['Error',`${fx(P.gyroOff)}°`]],desc:'Points to true north. It can drift after a power dip or a fault, which is why heading monitors compare it with the magnetic compass.'},
    MAG:{tag:'MC',name:'Magnetic compass with transmitting heading device',lvl:'Level 0',addr:'NMEA talker HC',rows:[['Heading',hdgTxt(mag(C.S.t))]],desc:'Needs no power and no network. Less precise, but independent.'},
    ALM:{tag:'Alarm panel',name:'Steering gear alarms on the bridge',lvl:'Level 2',addr:'—',rows:[['Active',Object.values(C.S.alarms).filter(a=>a.active).map(a=>a.id).join(', ')||'none']],desc:'SOLAS requires alarms on the bridge for power failure, low oil level and hydraulic lock.'},
  };
  return D[id];
}
function topUp(C){ P.oil[1]=85; C.event('OPER','Hydraulic tank T-1 topped up'); }
function togglePump(C,i){ const h=P.hpu[i]; h.cmd=!h.cmd; C.event('OPER',`HPU-${i} ${h.cmd?'start':'stop'} pressed on the steering stand`); C.syncOperator(); }
function toggleIso(C,i){ P.iso[i]=!P.iso[i]; C.event('OPER',`System ${i} isolation valves ${P.iso[i]?'opened':'CLOSED'} (by hand)`); C.syncOperator(); }

/* ---------- operator ---------- */
const $$s=s=>[...document.querySelectorAll(s)];
function setMode(C,m){
  if(m===P.mode) return; const o=P.mode; P.mode=m; P.nfu=0;
  if(m==='FU') P.helm=Math.round(P.rud);
  if(m==='AUTO'){ P.apI=clamp(P.rud-P.dist,-10,10); }
  if(P.swing){ P.swing=null; C.event('SOLAS','Swing test cancelled'); }
  C.event('OPER',`Steering mode ${o} → ${m}${m==='NFU'?' (hardwired: PLC bypassed)':''}`); C.syncOperator();
}
function buildOperator(C){
  const $=C.$;
  $$s('#modeSeg button').forEach(b=>b.addEventListener('click',()=>setMode(C,b.dataset.v)));
  const hl=$('#helm'); hl.addEventListener('input',()=>{ P.helm=Number(hl.value); if(P.swing){ P.swing=null; C.event('SOLAS','Swing test cancelled: helm moved'); } $('#helmVal').textContent=rudTxt(P.helm); });
  const nf=(id,v)=>{ const b=$(id), on=e=>{ e.preventDefault(); if(P.mode==='NFU'){ P.nfu=v; b.classList.add('on'); } }, off=()=>{ if(P.nfu===v) P.nfu=0; b.classList.remove('on'); };
    b.addEventListener('pointerdown',on); ['pointerup','pointerleave','pointercancel','blur'].forEach(ev=>b.addEventListener(ev,off));
    b.addEventListener('keydown',e=>{ if(e.key===' '||e.key==='Enter') on(e); }); b.addEventListener('keyup',off); };
  nf('#nfuP',-1); nf('#nfuS',1);
  const sp=$('#spd'); sp.addEventListener('input',()=>{ P.Uset=Number(sp.value); $('#spdVal').textContent=sp.value; });
  $('#course').addEventListener('change',e=>{ const v=h360(Math.round(Number(e.target.value)||0));
    if(C.hmiWrite('COURSE',v)){ if(Math.abs(wrap(v-P.reg.COURSE))>=20) P.ccTarget=v; P.reg.COURSE=v; C.event('OPER',`Autopilot course set to ${String(v).padStart(3,'0')}°`); } C.syncOperator(); });
  $('#rudLim').addEventListener('change',e=>{ const v=clamp(Math.round(Number(e.target.value)||20),5,35); if(C.hmiWrite('RUD_LIM',v)) P.reg.RUD_LIM=v; C.syncOperator(); });
  $$s('#hdgSrc button').forEach(b=>b.addEventListener('click',()=>{ if(!C.hmiCoil('HDG_SRC',b.dataset.v)) return; P.hdgSrc=b.dataset.v; if(P.hdgSrc==='MAG' && F(C,'F5')) C.flag('switched-hdg'); C.event('OPER',`Autopilot heading source: ${P.hdgSrc==='GYRO'?'gyro':'magnetic compass'}`); C.syncOperator(); }));
  $$s('#fbSel button').forEach(b=>b.addEventListener('click',()=>{ if(!C.hmiCoil('FB_SEL',b.dataset.v)) return; P.fbSel=b.dataset.v; if(P.fbSel==='FB-2' && F(C,'F3')) C.flag('switched-fb'); C.event('OPER',`Follow-up feedback: ${P.fbSel}`); C.syncOperator(); }));
  $('#swingTest').addEventListener('click',()=>{ if(P.mode!=='FU') setMode(C,'FU'); P.helm=-35; P.swing={phase:'toP',t0:C.S.t,minSys:2}; C.event('SOLAS','Swing test started: rudder to 35° port, then 30° starboard'); C.syncOperator(); });
  $('#hpu1').addEventListener('click',()=>togglePump(C,1)); $('#hpu2').addEventListener('click',()=>togglePump(C,2));
  $('#iso1').addEventListener('click',()=>toggleIso(C,1)); $('#iso2').addEventListener('click',()=>toggleIso(C,2));
  const prot=(id,key,tag,label)=>$(id).addEventListener('change',e=>{
    if(C.S.defense.range){ C.logModbus(HMI_IP,'FC05',tag,e.target.checked?1:0,'REFUSED · protection config write-protected','block'); C.syncOperator(); return; }
    if(C.hmiCoil(tag,e.target.checked?1:0)){ P[key]=e.target.checked; C.event('OPER',`${label} ${P[key]?'enabled':'DISABLED'}`); } C.syncOperator(); });
  prot('#stbyAuto','stbyAuto','STBY_AUTO','Standby pump auto-start'); prot('#isoAuto','isoAuto','ISO_AUTO','Automatic low-oil isolation');
  $('#topUp').addEventListener('click',()=>topUp(C));
}
function syncOperator(C){
  const $=C.$;
  $$s('#modeSeg button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.mode)));
  $('#helm').value=P.helm; $('#helm').disabled=P.mode!=='FU'; $('#helmVal').textContent=rudTxt(P.helm);
  $('#nfuP').disabled=$('#nfuS').disabled=P.mode!=='NFU';
  $('#spd').value=P.Uset; $('#spdVal').textContent=P.Uset;
  if(document.activeElement!==$('#course')) $('#course').value=P.reg.COURSE;
  $('#rudLim').value=P.reg.RUD_LIM;
  $$s('#hdgSrc button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.hdgSrc)));
  $$s('#fbSel button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===P.fbSel)));
  [1,2].forEach(i=>{ const b=$('#hpu'+i); b.textContent=`HPU-${i}: ${P.hpu[i].cmd?'RUN':'STOP'}`; b.classList.toggle('on',P.hpu[i].cmd);
    const v=$('#iso'+i); v.textContent=`System ${i} valves: ${P.iso[i]?'OPEN':'CLOSED'}`; v.classList.toggle('stop',!P.iso[i]); });
  $('#stbyAuto').checked=P.stbyAuto; $('#isoAuto').checked=P.isoAuto;
  const r=P.swingLast; $('#swingResult').textContent= P.swing?'Swing test running…' : r? `Last test: ${r.t>=99?'did not finish':fx(r.t)+' s'} with ${r.n} pump${r.n===1?'':'s'} · ${r.ok?'PASS':'FAIL'} (limit 28 s)` : 'SOLAS: 35° one side to 30° the other in 28 s or less, on one power unit.';
}
let lastSig='';
function renderUI(C){
  renderDisplays(C);
  const sig=[P.mode,P.helm,P.reg.COURSE,P.reg.RUD_LIM,P.hdgSrc,P.fbSel,P.hpu[1].cmd,P.hpu[2].cmd,P.iso[1],P.iso[2],P.stbyAuto,P.isoAuto,!!P.swing,P.swingLast&&P.swingLast.t].join('|'); if(sig!==lastSig){ lastSig=sig; C.syncOperator(); }
  const H=P.hmi; if(!H) return; const st=C.stale(), ro=C.ro;
  const he=Math.abs(wrap(H.course-H.hdg));
  C.$('#hmiStrip').innerHTML=ro('Mode',H.mode==='FU'?'FOLLOW-UP':H.mode,(H.mode==='NFU'?'warn':'')+st)+ro('Gyro heading',hdgTxt(H.hdg),(H.mode==='AUTO'&&he>10?'warn':'')+st)
    +ro('Set course',`${String(H.course).padStart(3,'0')}°`,st)+ro('Rudder order',rudTxt(H.order),st)
    +ro(`Rudder angle (${P.fbSel})`,rudTxt(H.rud),(Math.abs(H.rud)>=33?'bad':'')+st)+ro('Rate of turn',`${fx(H.rot,0).replace(/^-0$/,'0')} °/min`,st)
    +ro('HPU-1',`${H.h1?'RUN':'STOP'} · ${fx(H.oil1,0)} %`,(H.oil1<P.reg.LAL_SP?'warn':H.h1?'ok':'')+st)+ro('HPU-2',`${H.h2?'RUN':'STOP'} · ${fx(H.oil2,0)} %`,(H.oil2<P.reg.LAL_SP?'warn':H.h2?'ok':'')+st)
    +ro('Speed',`${fx(H.U)} kn`,st)+ro('Cross-track',`${fx(Math.abs(H.xte),2)} nm ${H.xte>0.005?'S':H.xte<-0.005?'P':''}`,(H.xte>0.2?'bad':H.xte>0.1?'warn':'')+st);
  const T=P.tot, xt=xte();
  C.$('#outcomes').innerHTML=ro('True heading',hdgTxt(P.hdg))+ro('True rudder (RAI)',rudTxt(P.rud),Math.abs(P.rud)>=33?'bad':'')
    +ro('Off track now',`${fx(Math.abs(xt),2)} nm ${xt>0.005?'S':xt<-0.005?'P':''}`,xt>0.2?'bad':xt>0.1?'warn':'ok')+ro('Worst off track',`${fx(T.maxXte,2)} nm`,T.maxXte>0.2?'warn':'')
    +ro('Steering not answering',`${fx(T.lost,0)} s`,T.lost>5?'warn':'')+ro('Uncommanded hard-overs',String(T.hardOvers),T.hardOvers?'bad':'')
    +ro('Ship',P.grounded?'AGROUND':'afloat',P.grounded?'bad':'ok')+ro('Swing test',P.swingLast?(P.swingLast.t>=99?'FAIL':`${fx(P.swingLast.t)} s · ${P.swingLast.n}P`):'—',P.swingLast?(P.swingLast.ok?'ok':'bad'):'');
  let msg;
  if(P.grounded) msg='The ship is AGROUND on the shoal. Find out why, then reset the plant.';
  else if(P.swing) msg=`SOLAS swing test: ${P.swing.phase==='toP'?'putting the rudder 35° to port':'swinging to 30° starboard · '+fx(C.S.t-P.swing.t0)+' s'}`;
  else if(P.mode==='NFU') msg=`NFU: hold PORT or STBD to move the rudder directly. Rudder ${rudTxt(P.rud)} · heading ${hdgTxt(P.hdg)}`;
  else if(P.mode==='FU') msg=`Follow-up: helm ${rudTxt(P.helm)} · rudder ${rudTxt(P.rud)} · heading ${hdgTxt(gyro())}`;
  else msg=`Autopilot holding ${String(P.reg.COURSE).padStart(3,'0')}° · heading ${hdgTxt(gyro())} · rudder ${rudTxt(P.rud)} · ${fx(P.U,0)} kn`;
  if(C.S.dos) msg+=' · PLC not answering: orders frozen.';
  C.$('#statusMsg').textContent=msg; C.$('#statusMsg').classList.toggle('trip',P.grounded||Math.abs(P.rud)>=33&&!P.swing);
}

/* ---------- ladder & I/O ---------- */
const {NO,NC,CMP,TON,OR}={NO:(l,k,o)=>Object.assign({t:'NO',l,k},o),NC:(l,k,o)=>Object.assign({t:'NC',l,k},o),CMP:(l,k,o)=>Object.assign({t:'CMP',l,k},o),TON:(l,k,o)=>Object.assign({t:'TON',l,k},o),OR:items=>({t:'OR',items})};
const RUNGS=[
  {c:'Order source: autopilot in AUTO, helm in FU (written to HR 40001 over the network)', e:[NO('MODE FU/AUTO','plcMode')], coil:'RUD_ORDER'},
  {c:'Follow-up to starboard: order ahead of feedback, not at the limit switch', e:[NO('MODE FU/AUTO','plcMode'),CMP('ORDER − FB > 0.4°','errPos'),NC('LIMIT S 35°','limS')], coil:'DV SOL STBD'},
  {c:'Follow-up to port', e:[NO('MODE FU/AUTO','plcMode'),CMP('ORDER − FB < −0.4°','errNeg'),NC('LIMIT P 35°','limP')], coil:'DV SOL PORT'},
  {c:'NFU selected: PLC outputs released, the tiller drives the solenoids directly (hardwired)', e:[NO('MODE NFU','nfu')], coil:'PLC OUT OFF'},
  {c:'Standby power unit: running unit failed for 1.5 s', mod:true, e:[NO('DUTY FAIL','dutyFail'),TON('TON 1.5 s','stbyTon'),NO('STBY_AUTO','stbyAuto',{byp:true})], coil:'START STBY HPU'},
  {c:'Low oil in tank 1: isolate system 1, stop HPU-1, start HPU-2', mod:true, e:[CMP('LT-1 < LAL_SP','low1'),NO('ISO_AUTO','isoAuto',{byp:true})], coil:'IV-1 CLOSE (L)'},
  {c:'Low oil in tank 2: isolate system 2', mod:true, e:[CMP('LT-2 < LAL_SP','low2'),NO('ISO_AUTO','isoAuto',{byp:true})], coil:'IV-2 CLOSE (L)'},
  {c:'Hydraulic lock alarm: pump running, order not met, rudder not moving for 3 s', mod:true, e:[NO('PUMP RUN','anyRun'),NO('DEMAND','demand'),NO('NOT MOVING','notMoving'),TON('TON 3 s','lockTon')], coil:'HYD-LOCK'},
  {c:'No pump running alarm', e:[NC('PUMP RUN','anyRun')], coil:'XA-NOPUMP'},
];
function lget(k){ return P.L[k]; }
function ioRows(C){
  const on=v=>v?'1 (ON)':'0', deg=v=>`${Math.round(v*10)} (${rudTxt(v)})`;
  return [
    ['00001','HPU-1','Coil (RW)',on(P.hpu[1].cmd),'Power unit 1 run'],['00002','HPU-2','Coil (RW)',on(P.hpu[2].cmd),'Power unit 2 run'],
    ['00011','DV SOL STBD','Coil (RW)',on(P.L.solS),'Valve solenoid to starboard (FU/AUTO)'],['00012','DV SOL PORT','Coil (RW)',on(P.L.solP),'Valve solenoid to port (FU/AUTO)'],
    ['00020','STBY_AUTO','Coil (RW)',on(P.stbyAuto),'Standby power unit auto-start (protection)'],['00021','ISO_AUTO','Coil (RW)',on(P.isoAuto),'Low-oil automatic isolation (protection)'],
    ['00022','IV-1','Coil (RW)',on(!P.iso[1]),'Close system 1 isolation valves'],['00023','IV-2','Coil (RW)',on(!P.iso[2]),'Close system 2 isolation valves'],
    ['10001','HPU-1 RUN','Discrete input',on(P.hpu[1].run),'Run feedback'],['10002','HPU-2 RUN','Discrete input',on(P.hpu[2].run),'Run feedback'],
    ['10003','LIMIT S','Discrete input',on(P.L.limS),'35° starboard limit switch'],['10004','LIMIT P','Discrete input',on(P.L.limP),'35° port limit switch'],
    ['10005','MODE NFU','Discrete input',on(P.mode==='NFU'),'Mode selector in NFU (hardwired)'],
    ['30001','FB-1','Input register',deg(fbRead(C,'FB-1')),'Follow-up feedback 1'],['30002','FB-2','Input register',deg(fbRead(C,'FB-2')),'Follow-up feedback 2'],
    ['30003','LT-1','Input register',`${fx(P.oil[1],0)} %`,'Tank T-1 level'],['30004','LT-2','Input register',`${fx(P.oil[2],0)} %`,'Tank T-2 level'],
    ['30005','ORDER USED','Input register',deg(P.order),'Order after PLC logic'],
  ];
}

/* ---------- attacks ---------- */
const A1F={fc:'FC06',tgt:'RUD_ORDER',reg:'RUD_ORDER',val:35,idsMsg:'FC06 RUD_ORDER flood from {src}'};
const A3F={fc:'NMEA 0183',tgt:'AP-1 heading input',val:'$HEHDT (offset creeping)',dest:'AP-1',nmea:true,idsMsg:'unknown NMEA talker {src} on the bridge network'};
function onAttack(id,insider,C){
  if(id==='A1') return C.sendFrame(A1F,{insider});
  if(id==='A3') return C.sendFrame(A3F,{insider});
  if(id==='A2'){
    if(C.sendFrame({fc:'FC05',tgt:'STBY_AUTO',val:0,safety:true},{insider})) P.stbyAuto=false;
    if(C.sendFrame({fc:'FC05',tgt:'ISO_AUTO',val:0,safety:true},{insider})) P.isoAuto=false;
    if(C.sendFrame({fc:'FC06',tgt:'LAL_SP',reg:'LAL_SP',val:5,safety:true},{insider})) P.reg.LAL_SP=5;
    C.syncOperator();
  }
  return true;
}
function reevaluate(id,C){ return id==='A1'? C.sendFrame(A1F,{log:false}) : id==='A3'? C.sendFrame(A3F,{log:false}) : true; }
function extraBlock(fr){ return fr.nmea && C.S.defense.xcheck? 'Heading cross-check: input disagrees with the magnetic compass, rejected' : null; }
function clearAttack(id){ if(id==='A2'){ P.stbyAuto=true; P.isoAuto=true; P.reg.LAL_SP=40; } if(id==='A3') P.spoof=0; }
function onRestore(){ P.reg.RUD_LIM=20; P.reg.LAL_SP=40; P.stbyAuto=true; P.isoAuto=true; P.fbSel='FB-1'; P.hdgSrc='GYRO'; }

/* ---------- content ---------- */
const CHECKS=[
  {id:'c1a', lab:'Lab 1', text:'Autopilot held course within 2° for 30 s', test:f=>f['held-course']},
  {id:'c1b', lab:'Lab 1', text:'Changed course by 20° or more with the autopilot', test:f=>f['course-change']},
  {id:'c2a', lab:'Lab 2', text:'SOLAS swing test passed on one power unit', test:f=>f['solas-1']},
  {id:'c2b', lab:'Lab 2', text:'Swing test run with both power units', test:f=>f['solas-2']},
  {id:'c3a', lab:'Lab 3', text:'Standby power unit started automatically', test:f=>f['hpu-standby']},
  {id:'c3b', lab:'Lab 3', text:'Hydraulic lock alarmed and cleared', test:f=>f['alm:HYD-LOCK'] && f['lock-cleared']},
  {id:'c4a', lab:'Lab 4', text:'Rudder sat 5° or more away from the order while FB-1 said all was well', test:f=>f['fb-hidden']},
  {id:'c4b', lab:'Lab 4', text:'Switched follow-up feedback to FB-2', test:f=>f['switched-fb']},
  {id:'c4c', lab:'Lab 4', text:'Heading monitor alarm, then autopilot switched to the magnetic compass', test:f=>f['alm:HDG-MON'] && f['switched-hdg']},
  {id:'c5a', lab:'Lab 5', text:'Low oil alarm LAL-1 raised', test:f=>f['alm:LAL-1']},
  {id:'c5b', lab:'Lab 5', text:'System 1 isolated automatically and steering kept on system 2', test:f=>f['auto-isolated']},
  {id:'c6a', lab:'Lab 6', text:'An attack was accepted', test:f=>f['attack-landed']},
  {id:'c6b', lab:'Lab 6', text:'An attack was blocked by a defense', test:f=>f['attack-blocked']},
  {id:'c6c', lab:'Lab 6', text:'SGC-1 restored from backup', test:f=>f.restored},
  {id:'c6d', lab:'Lab 6', text:'Took back the rudder with hardwired NFU during an attack', test:f=>f['nfu-saved']},
  {id:'c7a', lab:'Lab 7', text:'Mystery fault diagnosed', test:f=>f['mystery-solved']},
];
const QUIZ=[
  {q:'What does SOLAS require of the main steering gear on one power unit?', options:['35° to 35° in 10 s','35° on one side to 30° on the other in 28 s or less, at full speed','Any movement within a minute','15° each side'], answer:1, why:'SOLAS II-1 Regulation 29 sets this test at the deepest seagoing draught and full ahead service speed.'},
  {q:'What is the difference between follow-up (FU) and non-follow-up (NFU) steering?', options:['FU is faster','In FU the helm sets an angle and the rudder stops there; in NFU the rudder moves while you hold the button','NFU uses the autopilot','There is none'], answer:1, why:'FU closes the loop with a feedback unit. NFU is open loop: you watch the rudder angle indicator.'},
  {q:'Why is the NFU tiller often hardwired straight to the valve solenoids?', options:['It is cheaper','So steering still works when the control system, its feedback or its network fails','To make it faster','For the autopilot'], answer:1, why:'It bypasses the PLC, so a crashed, hacked or flooded controller cannot stop it.'},
  {q:'With HPU-1 running, the rudder will not move and pressure is high. HYD-LOCK is active. What should you do first?', options:['Start HPU-2 as well','Stop HPU-1 or isolate system 1, and steer on system 2','Top up the tank','Switch the gyro'], answer:1, why:'A stuck valve in system 1 blocks the rams. Taking system 1 out lets system 2 move them.'},
  {q:'Why does a ship carry two hydraulic tanks and isolation valves?', options:['To carry more oil','So one leak cannot drain both systems; the leaking one is isolated and steering continues','For trim','To cool the oil'], answer:1, why:'Tanker rules in SOLAS require automatic isolation so steering is regained after a single failure.'},
  {q:'FB-1 reads 6° to port of the truth. In FU with helm at midships, where does the rudder sit?', options:['Midships','About 6° to starboard','6° to port','Hard over'], answer:1, why:'The PLC drives until the feedback reads 0°, which is when the real rudder is 6° to starboard.'},
  {q:'Which instrument shows the true rudder angle when FB-1 is lying?', options:['The HMI rudder readout','The rudder angle indicator fed by its own transmitter RAI-T','The autopilot display','The ECDIS'], answer:1, why:'The rudder angle indicator has its own transmitter, separate from the control loop.'},
  {q:'The heading monitor alarm sounds: gyro and magnetic compass differ by 9°. What next?', options:['Ignore it','Cross-check with GNSS course or bearings, then steer on the good source','Switch off the alarm','Stop the engine'], answer:1, why:'One source is wrong. An independent third reference tells you which.'},
  {q:'An attacker floods RUD_ORDER = 35 from a compromised HMI. Range checks are on. Why does the write still land?', options:['Range checks are broken','35° is a legal order, so a range check cannot tell it apart from a real one','The key switch is in PROG','The IDS allowed it'], answer:1, why:'Range checks stop impossible values, not plausible but malicious ones. The fix is control of who may write, and a hardwired fallback.'},
  {q:'During a Modbus flood (DoS) the rudder stays where it was. Why?', options:['The pumps stopped','The autopilot and helm can no longer write new orders to the PLC, which keeps the last one','The rudder jammed','NFU is broken'], answer:1, why:'Frozen orders are dangerous in a turn. NFU still works because it does not use the network.'},
  {q:'Which defense stops the NMEA heading spoof from inside the bridge network?', options:['Segmentation','Autopilot heading cross-check against a second compass','PLC key switch','Range checks'], answer:1, why:'The spoof never touches the PLC. Cross-checking independent heading sources catches it.'},
  {q:'Why are the steering pump start and stop buttons hardwired from the bridge?', options:['Tradition','So the crew can start a power unit even if the control network is down','To save cable','They are not'], answer:1, why:'SOLAS requires power units to be started from the bridge, and the safest way is without depending on software.'},
];
const GLOSSARY=[
  ['Steering gear','The machinery that turns the rudder','Power units, actuator, control system and the rudder stock.'],
  ['Power unit','Motor and pump','SOLAS requires at least two for the main steering gear.'],
  ['Ram-type actuator','Hydraulic rams and a tiller','Oil pushes one ram while the other retreats, turning the tiller.'],
  ['Rapson slide','Crosshead sliding on the tiller','Gives more torque at larger rudder angles.'],
  ['Rotary vane','Compact actuator','An alternative to rams: vanes inside a housing on the stock.'],
  ['Directional valve','4/3 solenoid valve','Sends oil to port or starboard, or blocks the lines.'],
  ['Hydraulic lock','Rams blocked by trapped oil','Often a stuck valve. The pump runs but nothing moves.'],
  ['Isolation','Separating one hydraulic system','Stops a leak or failure in one system from disabling the other.'],
  ['Follow-up (FU)','Closed-loop steering','The rudder goes to the ordered angle and stops.'],
  ['Non-follow-up (NFU)','Open-loop steering','The rudder moves while you hold the lever.'],
  ['Feedback unit','Rudder angle sensor for the loop','Tells the controller where the rudder is.'],
  ['Rudder angle indicator','Independent display','Shows the true rudder angle on the bridge.'],
  ['Swing test','SOLAS steering test','35° one side to 30° the other within 28 s on one power unit.'],
  ['Autopilot','Heading control system','Turns heading error into a rudder order.'],
  ['Weather helm','Standing rudder angle','Rudder needed to hold course against wind and sea.'],
  ['Gyro compass','North-seeking gyroscope','The main heading source, needs power.'],
  ['Heading monitor','Compares two compasses','Alarms when they disagree.'],
  ['Cross-track error (XTE)','Distance off the planned track','Shown on ECDIS. Positive to starboard here.'],
  ['NMEA 0183','Serial sentences between bridge equipment','No authentication. $HEHDT carries gyro heading.'],
  ['Emergency steering','Local control in the steering gear room','Drilled every three months under SOLAS.'],
];

const C=Console.create({
  key:'mlabs-steering-v1', fileStem:'steering-gear', startMin:14*60, secClock:true, plcName:'SGC-1', plcIp:PLC_IP, hmiIp:HMI_IP, hmiName:'Bridge HMI', vendorIp:'192.168.40.99',
  sp:SP, spValue:k=>P.reg[k], faults:FAULTS, attacks:ATTACKS, defenses:DEFENSES, mysteryPool:['F1','F2','F3','F4','F5','F6','A2','A3','A6'],
  otZone:'BRIDGE OT (L1–3)', otNodes:[{label:'Bridge HMI',ip:HMI_IP,origin:'hmi'},{label:'Autopilot AP-1',ip:'192.168.40.31'},{label:'NMEA gateway',ip:'192.168.40.32'},{label:'SGC-1 PLC',ip:PLC_IP}],
  checks:CHECKS, quiz:QUIZ, glossary:GLOSSARY, firstSelect:'STOCK',
  ladder:{rungs:RUNGS, get:lget}, ioRows, logTitle:'Event log and deck log', trafficTitle:'Traffic to SGC-1 and AP-1 (writes and attacks)',
  trends:[
    {title:'Heading (°)', lo:()=>P.reg.COURSE-30, hi:()=>P.reg.COURSE+30, fmt:v=>fx(h360(v),0), series:[{label:'Gyro heading',color:'#2e7dd7',get:p=>p.hdg},{label:'Set course',color:'#2e9e5b',get:p=>p.course}]},
    {title:'Rudder (°, starboard +)', lo:-40, hi:40, series:[{label:'Order',color:'#c98a12',get:p=>p.order},{label:'Angle (feedback)',color:'#d64545',get:p=>p.rud}]},
    {title:'Hydraulics and track', lo:0, hi:100, series:[{label:'Tank T-1 %',color:'#a855f7',get:p=>p.oil1},{label:'Tank T-2 %',color:'#8a96a2',get:p=>p.oil2},{label:'XTE ×100 nm',color:'#d64545',get:p=>p.xte}]},
  ],
  reset, tick, hmiPoll, hmiSnapshot:()=>P.hmi?{hdg:P.hmi.hdg, rud:P.hmi.rud, rot:P.hmi.rot, xte:P.hmi.xte, order:P.hmi.order}:{}, sample,
  buildScene, renderScene, renderUI, devInfo, buildOperator, syncOperator,
  onAttack, onStopAttack:(id)=>clearAttack(id), reevaluate, extraBlock, clearAttack, onRestore,
  onFault:(id,on)=>{ if(id==='F1' && !on) P.hpu[1].trip=false; },
  resetMsg:'Plant reset: 14 kn on autopilot, course 070°, HPU-1 running, HPU-2 on standby',
  tryIt:{
    autopilot:C=>{ C.select('AP'); C.showTab('tab-trends'); },
    fu:C=>{ C.select('STOCK'); },
    solas:C=>{ C.select('HPU1'); },
    redundancy:C=>{ C.showTab('tab-ladder'); C.select('IV1'); },
    sensors:C=>{ C.select('RAI'); },
    cyber:C=>{ C.showTab('tab-lab'); },
  },
});
document.addEventListener('DOMContentLoaded',()=>C.start());
})();
