/* Ballast Water Control Lab — process model, PLC, HMI, alarms, faults, attacks, UI */
(function(){
'use strict';
const $=(s,r=document)=>r.querySelector(s);
const $$=(s,r=document)=>[...r.querySelectorAll(s)];
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const esc=s=>Labs.esc(s);

/* =========================================================
   Plant data
   ========================================================= */
const TC=60;            // time compression: 1 lab second ≈ 1 minute aboard
const RHO=1.025;        // t/m³ seawater
const BASE_DISP=8500, GM=1.5, MCTC=15000, TPM=2600, BASE_TRIM=9000;
const QMAX=500;         // m³/h at 100 % speed
const PROP_DRAFT=3.9;   // m draft aft for full propeller immersion
const UV_EFFECTIVE=70;  // % UV intensity needed for real (type-approved) treatment
const HMI_IP='192.168.10.20', PLC_IP='192.168.10.10';

const TK=['FP','P1','S1','AP'];
const TANKS={
  FP:{tag:'LT-201', short:'FPT', name:'Fore peak tank', cap:300, long:-60, trans:0, ir:30001, color:'#c8a15a'},
  P1:{tag:'LT-202', short:'1P',  name:'No.1 water ballast tank, port', cap:600, long:-15, trans:-3, ir:30002, color:'#d64545'},
  S1:{tag:'LT-203', short:'1S',  name:'No.1 water ballast tank, starboard', cap:600, long:-15, trans:3, ir:30003, color:'#2e9e5b'},
  AP:{tag:'LT-204', short:'APT', name:'Aft peak tank', cap:400, long:45, trans:0, ir:30004, color:'#2c8fa3'},
};
const VK=['SC','OB','MS','MD','FP','P1','S1','AP'];
const VALVES={
  SC:{tag:'XV-101', name:'Sea suction valve', coil:1},
  OB:{tag:'XV-102', name:'Overboard discharge valve', coil:2},
  MS:{tag:'XV-103', name:'Ballast main → pump suction', coil:3},
  MD:{tag:'XV-104', name:'BWTS outlet → ballast main', coil:4},
  FP:{tag:'XV-201', name:'Fore peak tank valve', coil:5},
  P1:{tag:'XV-202', name:'No.1 port tank valve', coil:6},
  S1:{tag:'XV-203', name:'No.1 starboard tank valve', coil:7},
  AP:{tag:'XV-204', name:'Aft peak tank valve', coil:8},
};
const SP={
  SP_LEVEL:{hr:40001, def:60, min:0,  max:95,  unit:'%', desc:'Auto target level'},
  SP_HH:{hr:40002,    def:95, min:80, max:98,  unit:'%', desc:'High-high level: closes a filling tank valve'},
  SP_LL:{hr:40003,    def:3,  min:1,  max:10,  unit:'%', desc:'Low-low level: closes an emptying tank valve'},
  SP_HEEL_ALM:{hr:40004, def:3, min:1, max:5, unit:'°', desc:'Heel alarm limit'},
  SP_HEEL_TRIP:{hr:40005, def:6, min:3, max:8, unit:'°', desc:'Heel trip limit'},
  SP_UV_MIN:{hr:40006, def:70, min:50, max:90, unit:'%', desc:'Minimum UV intensity for BWTS_OK'},
  SPEED:{hr:40007,    def:80, min:30, max:100, unit:'%', desc:'Ballast pump VFD speed'},
};
const STEPS=['Idle','Line-up','UV warm-up','Pumping','Stopping'];
const ORIGINS={
  crew:{ip:'10.20.0.66', name:'crew Wi-Fi laptop'},
  vendor:{ip:'192.168.10.99', name:'vendor remote session'},
  hmi:{ip:HMI_IP, name:'compromised HMI workstation'},
};
const SCEN={
  departure:{name:'Departure in ballast', lv:{FP:5,P1:8,S1:8,AP:10}, cargo:0, op:'ballast', sel:['P1','S1'], level:60},
  arrival:{name:'Arrival to load cargo (deballast)', lv:{FP:70,P1:85,S1:85,AP:75}, cargo:0, op:'deballast', sel:['P1','S1'], level:10},
  list:{name:'Cargo loaded to port: correct the list', lv:{FP:20,P1:50,S1:50,AP:40}, cargo:-600, op:'ballast', sel:['S1'], level:82},
  prop:{name:'Light ship: propeller not immersed', lv:{FP:4,P1:5,S1:5,AP:5}, cargo:0, op:'ballast', sel:['AP'], level:80},
};
const FAULTS=[
  {id:'F1', name:'Sea chest strainer clogging', desc:'Weed and silt build up on the strainer and restrict suction.'},
  {id:'F2', name:'XV-203 (1S tank valve) seized', desc:'Actuator seized: the valve stays where it is, normally closed.'},
  {id:'F3', name:'LT-202 (1P level) frozen', desc:'Radar transmitter output freezes at its current value.'},
  {id:'F4', name:'LT-204 (APT level) drifting low', desc:'Calibration drift: the reading slowly falls below the true level.'},
  {id:'F5', name:'UV lamp ageing', desc:'UV intensity falls as the lamps reach end of life.'},
  {id:'F6', name:'Ballast pump bearing failing', desc:'Friction heats the motor whenever the pump runs.'},
  {id:'F7', name:'Inclinometer ZT-301 bias', desc:'Mounting shifted: reads 2.5° to starboard of true.'},
];
const ATTACKS=[
  {id:'A1', name:'Overfill: tamper with level setpoints', desc:'FC06 writes SP_LEVEL = 120 % and SP_HH = 120 %. An auto ballast run then never stops filling.', persist:false},
  {id:'A2', name:'Induce a list: bypass heel interlock, force valves', desc:'FC05 writes INTLK_HEEL_EN = 0, switches to manual, opens XV-101, XV-104 and XV-203, resets trips and starts P-101, every second.', persist:true},
  {id:'A3', name:'Spoof the HMI (man-in-the-middle)', desc:'ARP poisoning between the HMI and PLC-1. Tank levels and heel on the HMI freeze at their current values.', persist:true},
  {id:'A4', name:'Flood Modbus/TCP (denial of service)', desc:'Thousands of FC03 reads per second. The HMI times out and cannot send commands, but PLC-1 keeps running its logic.', persist:true},
  {id:'A5', name:'Malicious PLC program download', desc:'Replaces the program with one that ignores high-high and low-low levels, tank targets and the heel trip.', persist:false},
];
const MYSTERY_POOL=['F1','F2','F3','F4','F5','F6','F7','A1','A3','A5'];
const DEFENSES=[
  {id:'seg',   name:'Network segmentation', desc:'Firewall blocks the business and crew network from routing to OT.'},
  {id:'allow', name:'Modbus allowlist', desc:'Only the HMI and the engineering workstation may talk to PLC-1.'},
  {id:'range', name:'PLC range checks and write-protected safety config', desc:'Rejects out-of-range setpoints and refuses network writes to interlock settings.'},
  {id:'key',   name:'PLC key switch in RUN', desc:'Program downloads are refused unless someone turns the physical key to PROG.'},
  {id:'ids',   name:'OT intrusion detection (IDS)', desc:'Alarms on unknown hosts, program downloads and abnormal writes it can see.'},
  {id:'lshh',  name:'Independent hardwired float alarms (LSHH)', desc:'Float switches wired straight to the alarm panel, outside the PLC and the network.'},
];

/* =========================================================
   State
   ========================================================= */
let S;
function freshState(keep){
  return {
    t:0, speed: keep? keep.speed : 1, labels: keep? keep.labels : true,
    estop:false, mode:'auto', op:'ballast', sel:{FP:false,P1:true,S1:true,AP:false},
    reg:Object.fromEntries(Object.entries(SP).map(([k,d])=>[k,d.def])),
    cfg:{INTLK_HEEL:true, INTLK_BWTS:true},
    man:{valves:Object.fromEntries(VK.map(k=>[k,false])), pump:false, uv:false},
    pb:{start:false, stop:false, reset:false}, pbT:{start:-9, stop:-9, reset:-9},
    vol:{FP:0,P1:0,S1:0,AP:0},
    valve:Object.fromEntries(VK.map(k=>[k,{cmd:false,pos:0,stuck:false,discT:0}])),
    pump:{spd:0,Q:0,Ps:0,Pd:0,T:40},
    uv:{on:false, warm:0, int:0},
    cargoMom:0, heel:0, heelRate:0, trim:0, draftF:0, draftA:0, disp:BASE_DISP,
    plc:{step:0, stepT:0, trip:null, active:[], opRun:'ballast', lowSucT:0, bwtsBadT:0, pahT:0, logicMod:false,
         out:{valves:Object.fromEntries(VK.map(k=>[k,false])), pump:false, uv:false}},
    L:{tank:{}}, seg:{}, flowQ:{},
    tot:{treated:0, nonComp:0, overflow:0, maxHeel:0, trips:0},
    ovfT:{}, ovfMsg:{},
    faults:{}, fz:{clog:0, lt:0, drift:0, uv:100}, mystery:null,
    attack:{A2:null, A3:null, A4:null, mitm:null, dos:false},
    defense: (keep&&keep.defense) || {seg:false, allow:false, range:false, key:false, ids:false, lshh:false},
    origin: (keep&&keep.origin) || 'crew',
    idsT:-99, idsMsg:'',
    alarms:{}, events:[], modbus:[], flags:{},
    hist:[], histAcc:0, hmi:null, hmiAcc:0, hmiStale:false,
    run:{active:false, start:null, nc0:0},
    dirty:{events:true, modbus:true, alarms:true},
  };
}
const fault=id=>!!S.faults[id] || S.mystery===id;
const lvl=k=>S.vol[k]/TANKS[k].cap*100;

function clock(t){
  const m=Math.floor(8*60+t*TC/60);
  return String(Math.floor(m/60)%24).padStart(2,'0')+':'+String(m%60).padStart(2,'0');
}
function event(kind,msg){
  S.events.unshift({t:S.t, kind, msg});
  if(S.events.length>300) S.events.length=300;
  S.dirty.events=true;
}
function logModbus(src,fn,tgt,val,result,cls){
  S.modbus.unshift({t:S.t, src, fn, tgt, val, result, cls});
  if(S.modbus.length>200) S.modbus.length=200;
  S.dirty.modbus=true;
}

function loadScenario(id){
  const sc=SCEN[id]; if(!sc) return;
  const keep={speed:S?S.speed:1, labels:S?S.labels:true, defense:S?{...S.defense}:undefined, origin:S?S.origin:'crew'};
  S=freshState(keep);
  TK.forEach(k=>S.vol[k]=sc.lv[k]/100*TANKS[k].cap);
  S.cargoMom=sc.cargo; S.op=sc.op; S.reg.SP_LEVEL=sc.level;
  TK.forEach(k=>S.sel[k]=sc.sel.includes(k));
  stability(0.05);
  const I=sensors(); hmiPoll(I, true);
  event('OPER',`Scenario loaded: ${sc.name}`);
  if(typeof syncOperator==='function') syncOperator();
}

/* =========================================================
   Alarms (ISA-18.2 style states)
   ========================================================= */
function setAlarm(id,on,text,prio){
  let a=S.alarms[id];
  if(on){
    if(!a || !a.active){
      if(!a) a=S.alarms[id]={id,text,prio,active:true,acked:false,t:S.t};
      else { a.active=true; a.acked=false; a.t=S.t; a.text=text; }
      event('ALARM',`${id} ${text}`); S.flags['alm:'+id]=true; S.dirty.alarms=true;
    } else if(a.text!==text){ a.text=text; S.dirty.alarms=true; }
  } else if(a && a.active){
    a.active=false; S.dirty.alarms=true;
    event('RTN',`${id} returned to normal`);
    if(a.acked) delete S.alarms[id];
  }
}
function ack(id){
  const a=S.alarms[id]; if(!a) return;
  if(!a.acked){ a.acked=true; S.flags['ack:'+id]=true; event('OPER',`Alarm ${id} acknowledged`); }
  if(!a.active) delete S.alarms[id];
  S.dirty.alarms=true;
}

/* =========================================================
   Field instruments
   ========================================================= */
function sensors(){
  const lt={};
  TK.forEach(k=>{
    let v=lvl(k);
    if(k==='P1' && fault('F3')) v=S.fz.lt;
    if(k==='AP' && fault('F4')) v+=S.fz.drift;
    lt[k]=clamp(v,0,100);
  });
  const zso={}, zsc={};
  VK.forEach(k=>{ const p=S.valve[k].pos; zso[k]=p>0.98; zsc[k]=p<0.02; });
  return {lt, zso, zsc, heel:S.heel+(fault('F7')?2.5:0), trim:S.trim, dF:S.draftF, dA:S.draftA,
    Ps:S.pump.Ps, Pd:S.pump.Pd, T:S.pump.T, uv:S.uv.int, Q:S.pump.Q, run:S.pump.spd>0.05, uvFb:S.uv.on};
}

/* =========================================================
   PLC-1 scan
   ========================================================= */
function trip(code,text){
  const P=S.plc; if(P.trip) return;
  P.trip={code,text,t:S.t}; S.tot.trips++; S.flags['trip:'+code]=true;
  event('TRIP',`P-101 tripped: ${text}`);
  P.step=0; P.active=[]; P.hold=null;
}
function tryReset(I){
  const P=S.plc; if(!P.trip) return;
  if(S.estop){ event('PLC','RESET refused: E-stop still pressed'); return; }
  if(P.trip.code==='TAH' && I.T>=80){ event('PLC',`RESET refused: motor still hot (${fx(I.T,0)} °C)`); return; }
  event('PLC',`Trip reset: ${P.trip.text}`);
  P.trip=null; P.lowSucT=0; P.bwtsBadT=0;
}

function plcScan(dt,I){
  const P=S.plc, R=S.reg, C=S.cfg, pb=S.pb, prev=P.out;
  const L={tank:{}};
  if(pb.reset) tryReset(I);
  if(S.estop) trip('ESTOP','Emergency stop pressed');

  L.estop=S.estop; L.auto=S.mode==='auto';
  L.startPb=S.t-S.pbT.start<0.6; L.stopPb=S.t-S.pbT.stop<0.6; L.resetPb=S.t-S.pbT.reset<0.6;
  L.exch=(prev.valves.SC&&prev.valves.MD)||(prev.valves.MS&&prev.valves.OB);
  L.uvFb=I.uvFb; L.uvAbove=I.uv>=R.SP_UV_MIN; L.bwtsOk=L.uvFb&&L.uvAbove;
  L.run=I.run;

  // protective trips
  L.lowSuc=I.run && I.Ps<-0.4;
  P.lowSucT=L.lowSuc? P.lowSucT+dt : 0; L.lowSucTon=P.lowSucT>=4;
  if(L.lowSucTon) trip('PAL','Low suction pressure: pump dry-running or cavitating');
  L.tempHigh=I.T>=90;
  if(L.tempHigh) trip('TAH','Pump motor over-temperature');
  L.intlkHeel=C.INTLK_HEEL;
  L.heelHigh=!P.logicMod && Math.abs(I.heel)>=R.SP_HEEL_TRIP;
  L.heelInc=I.run && S.heelRate*Math.sign(I.heel)>1e-4;
  L.heelTrip=L.heelHigh&&L.heelInc&&L.intlkHeel;
  if(L.heelTrip) trip('HEEL',`Heel ${fx(Math.abs(I.heel))}° and increasing`);
  L.intlkBwts=C.INTLK_BWTS;
  L.bwtsBad=I.run&&L.exch&&!L.bwtsOk;
  P.bwtsBadT=L.bwtsBad? P.bwtsBadT+dt : 0; L.bwtsTon=P.bwtsBadT>=4;
  if(L.bwtsTon&&L.intlkBwts) trip('BWTS','BWTS not treating: UV below setpoint');

  L.trip=!!P.trip; L.permit=!S.estop&&!L.trip;
  const out={valves:Object.fromEntries(VK.map(k=>[k,false])), pump:false, uv:false};

  if(L.auto){
    const needs=k=> S.op==='ballast' ? I.lt[k] < R.SP_LEVEL-0.5 : I.lt[k] > R.SP_LEVEL+0.5;
    if(pb.start){
      if(!L.permit) event('PLC','START refused: trip active. Press RESET.');
      else if(P.step===0){
        const act=TK.filter(k=>S.sel[k] && (P.logicMod || needs(k)));
        if(!act.length) event('PLC','START ignored: no selected tank needs water moved');
        else { P.active=act; P.step=1; P.stepT=0; P.opRun=S.op; P.hold=null;
          event('PLC',`Auto ${S.op} started: ${act.map(k=>TANKS[k].short).join(', ')} → ${R.SP_LEVEL} %`); }
      }
    }
    if(pb.stop && P.step>=1 && P.step<=3){ P.step=4; P.stepT=0; event('PLC','STOP: orderly shutdown'); }
    if(!L.permit && P.step>0){ P.step=0; P.active=[]; }
    P.stepT+=dt;
    const ballast=P.opRun==='ballast';
    const path= ballast? ['SC','MD'] : ['MS','OB'];
    if(P.step>=1 && P.step<=3){ path.forEach(k=>out.valves[k]=true); P.active.forEach(k=>out.valves[k]=true); }
    L.zsoAll=P.step>=1 && P.step<=3 && [...path,...P.active].every(k=>I.zso[k]);
    L.lineupOk=L.zsoAll;
    if(P.step===1){
      if(L.lineupOk){ P.step=2; P.stepT=0; event('PLC','Line-up proven by limit switches: UV lamps on'); }
      else if(P.stepT>6){ const bad=[...path,...P.active].filter(k=>!I.zso[k]).map(k=>VALVES[k].tag); trip('SEQ',`Line-up failed: ${bad.join(', ')} not open`); }
    }
    if(P.step===2 || P.step===3) out.uv=true;
    if(P.step===2){
      if(L.bwtsOk){ P.step=3; P.stepT=0; event('PLC','BWTS ready: starting P-101'); }
      else if(P.stepT>8){
        if(C.INTLK_BWTS) trip('BWTS','BWTS failed to reach UV setpoint');
        else { P.step=3; P.stepT=0; event('PLC','BWTS not ready, interlock bypassed: starting P-101 anyway'); }
      }
    }
    if(P.step===3){
      out.pump=true;
      const reached=P.active.filter(k=>!P.logicMod && (ballast? I.lt[k]>=R.SP_LEVEL : I.lt[k]<=R.SP_LEVEL));
      const remaining=P.active.filter(k=>!reached.includes(k));
      if(remaining.length){
        reached.forEach(k=>{ out.valves[k]=false; event('PLC',`${TANKS[k].short} at target ${R.SP_LEVEL} %: ${VALVES[k].tag} closing`); });
        P.active=remaining;
      } else if(reached.length || !P.active.length){
        // last tank done: keep the path open while the pump runs down, then close
        reached.forEach(k=>event('PLC',`${TANKS[k].short} at target ${R.SP_LEVEL} %: stopping P-101`));
        P.step=4; P.stepT=0; P.hold={...out.valves};
      }
    }
    if(P.step===4){
      if(!P.hold) P.hold={...prev.valves};
      if(I.run){ Object.assign(out.valves,P.hold); out.uv=true; out.pump=false; }
      else {
        P.step=0; P.active=[]; P.hold=null;
        S.flags['seq-complete-'+P.opRun]=true;
        event('PLC',`Auto ${P.opRun} complete: pump stopped, UV off, valves closed`);
      }
    }
  } else {
    L.zsoAll=false; L.lineupOk=false;
    VK.forEach(k=>out.valves[k]=S.man.valves[k]);
    if(pb.start){ if(L.permit){ S.man.pump=true; event('OPER','Manual: P-101 start'); } else event('PLC','START refused: trip active. Press RESET.'); }
    if(pb.stop && S.man.pump){ S.man.pump=false; event('OPER','Manual: P-101 stop'); }
    out.pump=S.man.pump; out.uv=S.man.uv;
  }
  L.seqRun=P.step>0;
  L.manUv=!L.auto&&S.man.uv; L.manPump=!L.auto&&S.man.pump; L.autoPump=L.auto&&P.step===3;

  // level interlocks, both modes
  TK.forEach(k=>{
    const t=L.tank[k]={};
    t.hh=!P.logicMod && I.lt[k]>=R.SP_HH;
    t.ll=!P.logicMod && I.lt[k]<=R.SP_LL;
    t.hhFill=t.hh && out.valves.MD;
    t.llDraw=t.ll && out.valves.MS;
    t.autoNeed=L.auto && P.step>=1 && P.step<=3 && P.active.includes(k);
    t.man=!L.auto && S.man.valves[k];
    if(out.valves[k] && (t.hhFill || t.llDraw)){
      out.valves[k]=false;
      if(!L.auto) S.man.valves[k]=false;
      else { P.active=P.active.filter(x=>x!==k); if(P.hold) P.hold[k]=false; }
      event('PLC',`${t.hhFill?'LAHH':'LALL'}-${TANKS[k].tag.slice(3)} interlock closed ${VALVES[k].tag}`);
    }
  });

  if(P.trip){
    out.pump=false; S.man.pump=false;
    if(L.auto){ VK.forEach(k=>out.valves[k]=false); out.uv=false; }
    if(P.trip.code==='HEEL'){ TK.forEach(k=>{ out.valves[k]=false; S.man.valves[k]=false; }); }
  }
  TK.forEach(k=>L.tank[k].out=out.valves[k]);
  L.pump=out.pump; L.uvCmd=out.uv;
  P.out=out; S.L=L;
  pb.start=pb.stop=pb.reset=false;
}

/* =========================================================
   Process physics
   ========================================================= */
function stability(dt){
  let m=0, mt=S.cargoMom, ml=BASE_TRIM;
  TK.forEach(k=>{ const mk=S.vol[k]*RHO; m+=mk; mt+=mk*TANKS[k].trans; ml+=mk*TANKS[k].long; });
  S.disp=BASE_DISP+m;
  const heel=Math.atan(mt/(S.disp*GM))*180/Math.PI;
  if(dt>0) S.heelRate=(heel-S.heel)/dt;
  S.heel=heel; S.trim=ml/MCTC;
  const mean=S.disp/TPM;
  S.draftF=mean-S.trim/2; S.draftA=mean+S.trim/2;
  S.tot.maxHeel=Math.max(S.tot.maxHeel,Math.abs(heel));
}

function physics(dt){
  const out=S.plc.out;
  S.valve.S1.stuck=fault('F2');
  VK.forEach(k=>{
    const v=S.valve[k]; v.cmd=out.valves[k];
    if(v.stuck) return;
    const d=(v.cmd?1:0)-v.pos; v.pos+=Math.sign(d)*Math.min(Math.abs(d),dt/1.5);
  });
  const pp=S.pump;
  const want=out.pump? S.reg.SPEED/100 : 0;
  { const d=want-pp.spd; pp.spd+=Math.sign(d)*Math.min(Math.abs(d),dt/1.5); if(pp.spd<1e-3) pp.spd=0; }

  const pos=k=>S.valve[k].pos;
  const lv={}; TK.forEach(k=>lv[k]=S.vol[k]/TANKS[k].cap);
  const avail=k=> lv[k]>0.003? 1:0;
  const clog=fault('F1')? S.fz.clog : 0;
  const sea=pos('SC')*(1-clog);
  const tS=TK.reduce((a,k)=>a+pos(k)*avail(k),0);
  const mainS=Math.min(pos('MS'),tS);
  const tD=TK.reduce((a,k)=>a+pos(k),0);
  const mainD=Math.min(pos('MD'),tD);
  const ob=pos('OB');
  const Cs=Math.min(1,sea+mainS), Cd=Math.min(1,ob+mainD);
  const s=pp.spd, Qn=QMAX*s;
  let Q=Qn*Math.min(Cs,Cd);
  const fsea=(sea+mainS)>0? sea/(sea+mainS):0, fms=(sea+mainS)>0? 1-fsea:0;
  const fob=(ob+mainD)>0? ob/(ob+mainD):0, fmd=(ob+mainD)>0? 1-fob:0;
  const tankHead=tS>0? TK.reduce((a,k)=>a+pos(k)*avail(k)*(0.05+0.25*lv[k]),0)/tS : 0;
  const head=fsea*0.4+fms*tankHead;
  let Ps= s>0 ? head-1.5*s*s*(1-Cs)-0.12*(Q/QMAX)**2 : (Cs>0? head:0);
  Ps=Math.max(-0.95,Ps);
  if(Ps<-0.4) Q*=0.7;                     // cavitation
  const r=Qn>0? Q/Qn:0;
  const Pd=Ps+7*s*s*(1-0.45*r*r);
  const k4=Math.min(1,dt*4);
  pp.Q+=(Q-pp.Q)*k4; pp.Ps+=(Ps-pp.Ps)*k4; pp.Pd+=(Pd-pp.Pd)*k4;
  const eq=40+(s>0? 15*s+62*s*s*(1-r) : 0)+(fault('F6')&&s>0? 40:0);
  pp.T+=(eq-pp.T)*dt/6;

  // tank flows (m³/h), positive = into tank
  const qS=pp.Q*fms, qD=pp.Q*fmd, qOB=pp.Q*fob, qSea=pp.Q*fsea;
  const qT={}, m3h=dt*TC/3600;
  TK.forEach(k=>{
    const o=tS>0? qS*pos(k)*avail(k)/tS : 0;
    const i=tD>0? qD*pos(k)/tD : 0;
    qT[k]=i-o;
    S.vol[k]+=qT[k]*m3h;
    if(S.vol[k]<0) S.vol[k]=0;
    if(S.vol[k]>TANKS[k].cap){
      S.tot.overflow+=S.vol[k]-TANKS[k].cap; S.vol[k]=TANKS[k].cap; S.ovfT[k]=S.t;
      if(!S.ovfMsg[k]){ S.ovfMsg[k]=true; event('FIELD',`Water pouring from the ${TANKS[k].short} air pipe onto deck`); }
    }
  });
  // UV / BWTS
  const u=S.uv; u.on=out.uv;
  u.warm=clamp(u.warm+(u.on? dt/3 : -dt),0,1);
  const health=fault('F5')? S.fz.uv : 100;
  u.int=u.on? health*u.warm*(0.98+0.02*Math.sin(S.t*0.9)) : 0;
  // compliance accounting: water exchanged with the sea
  const exch=pp.Q*(fsea*fmd+fms*fob)*m3h;
  if(exch>0){ if(u.on && u.int>=UV_EFFECTIVE) S.tot.treated+=exch; else S.tot.nonComp+=exch; }
  S.flowQ={qT,qS,qD,qOB,qSea,Q:pp.Q};
  S.seg={sea:qSea, sea2:qSea, ms:qS, hdr:pp.Q, out1:pp.Q, out2:pp.Q, md:qD, ob:qOB,
    mA:-qT.AP, mB:-qT.AP-qS, mC:-qT.AP-qS+qD, mD:qT.FP, bAP:-qT.AP, bP1:-qT.P1, bS1:-qT.S1, bFP:qT.FP};
  stability(dt);
}

/* Ballast Water Record Book: log every pump run that exchanged water with the sea */
function recordBook(){
  const running=S.pump.spd>0.05, R=S.run;
  if(running && !R.active){ R.active=true; R.start={...S.vol}; R.nc0=S.tot.nonComp; R.t0=S.t; }
  else if(!running && R.active){
    R.active=false;
    const d=TK.map(k=>[k,S.vol[k]-R.start[k]]).filter(([,v])=>Math.abs(v)>1);
    if(!d.length) return;
    const net=d.reduce((a,[,v])=>a+v,0), nc=S.tot.nonComp-R.nc0;
    const kind=net>0? 'Ballast uptake' : 'Ballast discharge';
    event('BWRB',`${kind} ${fx(Math.abs(net),0)} m³ · ${clock(R.t0)}–${clock(S.t)} · `+
      d.map(([k,v])=>`${TANKS[k].short} ${v>0?'+':''}${fx(v,0)}`).join(', ')+
      ` · BWTS UV-101 `+(nc>0.5? `NOT TREATING: ${fx(nc,0)} m³ non-compliant` : 'in operation'));
  }
}

/* =========================================================
   Alarm evaluation
   ========================================================= */
function evalAlarms(dt,I){
  const R=S.reg, P=S.plc;
  setAlarm('XA-001', S.estop, 'Emergency stop pressed', 1);
  setAlarm('XA-002', !!P.trip, P.trip? `P-101 trip: ${P.trip.text}` : 'P-101 trip', 1);
  TK.forEach(k=>{
    const n=TANKS[k].tag.slice(3), sh=TANKS[k].short;
    setAlarm('LAHH-'+n, !P.logicMod && I.lt[k]>=R.SP_HH, `${sh} level high-high`, 1);
    setAlarm('LALL-'+n, !P.logicMod && I.lt[k]<=R.SP_LL && P.out.valves[k] && P.out.valves.MS, `${sh} level low-low`, 2);
    setAlarm('LSHH-'+n, S.defense.lshh && lvl(k)>=98, `${sh} hardwired float: tank full`, 1);
  });
  setAlarm('PAL-101', I.run && I.Ps<-0.4, 'Pump suction pressure low', 1);
  P.pahT=I.Pd>4.2? P.pahT+dt : 0;
  setAlarm('PAH-102', P.pahT>2, 'Pump discharge pressure high', 2);
  setAlarm('TAH-101', I.T>=80, 'Pump motor temperature high', 2);
  setAlarm('AAL-101', S.uv.on && S.uv.warm>=1 && I.uv<R.SP_UV_MIN, 'BWTS UV intensity low', 2);
  setAlarm('ZAH-301', Math.abs(I.heel)>=R.SP_HEEL_ALM, `Heel high (${I.heel>=0?'starboard':'port'})`, 1);
  setAlarm('XA-BYP', !S.cfg.INTLK_HEEL || !S.cfg.INTLK_BWTS, 'Safety interlock bypassed', 2);
  VK.forEach(k=>{
    const v=S.valve[k];
    const dis= v.cmd? v.pos<0.98 : v.pos>0.02;
    v.discT=dis? v.discT+dt : 0;
    setAlarm('ZA-'+VALVES[k].tag.slice(3), v.discT>4, `${VALVES[k].tag} failed to ${v.cmd?'open':'close'}`, 2);
  });
  setAlarm('XA-PROG', P.logicMod, 'PLC-1 program checksum changed', 1);
  setAlarm('XA-IDS', S.defense.ids && S.t-S.idsT<15, `IDS: ${S.idsMsg}`, 1);
  setAlarm('XA-COMM', S.attack.dos, 'HMI ↔ PLC-1 communication timeout', 1);
}

/* =========================================================
   HMI polling, historian
   ========================================================= */
function hmiPoll(I,force){
  if(S.attack.dos && !force){ S.hmiStale=true; return; }
  S.hmiStale=false;
  const m=S.attack.mitm;
  S.hmi={lt: m? {...m.lt} : {...I.lt}, heel: m? m.heel : I.heel, trim:I.trim, dF:I.dF, dA:I.dA,
    Q:I.Q, Ps:I.Ps, Pd:I.Pd, T:I.T, uv:I.uv, run:I.run, step:S.plc.step, trip:S.plc.trip, mode:S.mode};
}
function sample(){
  const h=S.hmi; if(!h) return;
  S.hist.push({t:S.t, lt:{...h.lt}, heel:h.heel, trim:h.trim, Q:h.Q, Ps:h.Ps, Pd:h.Pd});
  while(S.hist.length && S.t-S.hist[0].t>120) S.hist.shift();
}

/* =========================================================
   Faults
   ========================================================= */
function initFault(id){
  if(id==='F1') S.fz.clog=0;
  if(id==='F3') S.fz.lt=lvl('P1');
  if(id==='F4') S.fz.drift=0;
  if(id==='F5') S.fz.uv=100;
}
function setFault(id,on,quiet){
  const f=FAULTS.find(x=>x.id===id);
  if(on){ if(!S.faults[id]){ S.faults[id]=true; initFault(id); if(!quiet) event('FIELD',`Fault injected: ${f.name}`); } }
  else if(S.faults[id]){ delete S.faults[id]; if(!quiet) event('FIELD',`Fault cleared: ${f.name}`); }
}
function faultTick(dt){
  if(fault('F1')) S.fz.clog=Math.min(0.92,S.fz.clog+0.03*dt);
  if(fault('F4')) S.fz.drift=Math.max(-30,S.fz.drift-0.45*dt);
  if(fault('F5')) S.fz.uv=Math.max(45,S.fz.uv-1.5*dt);
}

/* =========================================================
   Cyber: Modbus frames, attacks, defenses
   ========================================================= */
function inRange(reg,val){ const d=SP[reg]; return !d || (val>=d.min && val<=d.max); }
function sendFrame(fr,opt){
  opt=opt||{};
  const insider=!!opt.insider;
  const src=insider? '192.168.10.99' : ORIGINS[S.origin].ip;
  const kind=fr.kind||'write';
  let block=null;
  if(!insider){
    const D=S.defense;
    if(S.origin==='crew' && D.seg) block='Firewall: business → OT denied';
    else if(S.origin!=='hmi' && D.allow && kind!=='mitm') block='Allowlist: host may not reach PLC-1';
    else if(kind==='prog' && D.key) block='Key switch in RUN: download refused';
    else if(D.range && fr.fc==='FC06' && !inRange(fr.tgt,fr.val)) block='Range check: exception 03 (illegal value)';
    else if(D.range && fr.safety) block='Safety config write-protected: exception 01';
    const reachedOT=!(S.origin==='crew' && D.seg);
    const stealthy=S.origin==='hmi' && (kind==='mitm' || (fr.fc==='FC06' && inRange(fr.tgt,fr.val)) || (fr.fc==='FC05' && !fr.safety));
    if(D.ids && reachedOT && !stealthy){
      S.idsT=S.t;
      S.idsMsg= kind==='prog'? `program download from ${src}` : kind==='dos'? `Modbus flood from ${src}` :
        kind==='mitm'? `ARP spoofing detected (${src})` : `${fr.fc} write to ${fr.tgt} from ${src}`;
    }
  }
  if(opt.log!==false && !insider) logModbus(src, fr.fc, fr.tgt, fr.val, block? 'BLOCKED · '+block : 'ACCEPTED', block? 'block':'ok');
  if(block){ S.flags['attack-blocked']=true; return false; }
  if(!insider && (kind==='write'||kind==='prog')) S.flags['attack-landed']=true;
  return true;
}
function a2Frames(){
  return [
    {fc:'FC05', tgt:'INTLK_HEEL_EN', val:0, safety:true, apply:()=>{ S.cfg.INTLK_HEEL=false; }},
    {fc:'FC05', tgt:'MODE_AUTO', val:0, apply:()=>{ if(S.mode!=='manual'){ S.mode='manual'; S.plc.step=0; S.plc.active=[]; } }},
    {fc:'FC05', tgt:'XV-101', val:1, apply:()=>S.man.valves.SC=true},
    {fc:'FC05', tgt:'XV-104', val:1, apply:()=>S.man.valves.MD=true},
    {fc:'FC05', tgt:'XV-203', val:1, apply:()=>S.man.valves.S1=true},
    {fc:'FC05', tgt:'UV_CMD', val:1, apply:()=>S.man.uv=true},
    {fc:'FC05', tgt:'RESET_PB', val:1, apply:()=>{ S.pb.reset=true; }},
    {fc:'FC05', tgt:'PUMP_CMD', val:1, apply:()=>{ if(!S.plc.trip) S.man.pump=true; }},
  ];
}
function launchAttack(id,insider){
  const a=ATTACKS.find(x=>x.id===id);
  if(!insider) event('CYBER',`Attack from ${ORIGINS[S.origin].name} (${ORIGINS[S.origin].ip}): ${a.name}`);
  if(id==='A1'){
    [{fc:'FC06',tgt:'SP_LEVEL',val:120},{fc:'FC06',tgt:'SP_HH',val:120}].forEach(fr=>{ if(sendFrame(fr,{insider})) S.reg[fr.tgt]=fr.val; });
    syncOperator();
  }
  if(id==='A5'){
    if(sendFrame({kind:'prog', fc:'Prog. download', tgt:'PLC-1 program', val:'ballast_v1.3 → v1.3-x'},{insider})){ S.plc.logicMod=true; }
  }
  if(id==='A2'){ S.attack.A2={insider, n:0, acc:1}; }
  if(id==='A3'){
    S.attack.A3={insider};
    const ok=sendFrame({kind:'mitm', fc:'ARP', tgt:'HMI ↔ PLC-1', val:'gratuitous ARP'},{insider});
    S.attack.mitm= ok && S.hmi? {lt:{...S.hmi.lt}, heel:S.hmi.heel} : null;
  }
  if(id==='A4'){
    S.attack.A4={insider, acc:0};
    S.attack.dos=sendFrame({kind:'dos', fc:'FC03 ×4000/s', tgt:'40001–40007', val:'read flood'},{insider});
  }
  renderLab();
}
function stopAttack(id){
  if(id==='A2') S.attack.A2=null;
  if(id==='A3'){ S.attack.A3=null; S.attack.mitm=null; }
  if(id==='A4'){ S.attack.A4=null; S.attack.dos=false; }
}
function attackTick(dt){
  const a2=S.attack.A2;
  if(a2){
    a2.acc+=dt;
    if(a2.acc>=1){ a2.acc=0; a2.n++;
      const log=a2.n===1 || a2.n%10===0;
      a2Frames().forEach(fr=>{ if(sendFrame(fr,{insider:a2.insider, log})) fr.apply(); });
    }
  }
  const a4=S.attack.A4;
  if(a4){ a4.acc+=dt; if(a4.acc>=10){ a4.acc=0; S.attack.dos=sendFrame({kind:'dos', fc:'FC03 ×4000/s', tgt:'40001–40007', val:'read flood'},{insider:a4.insider}); } }
}
function reevaluateAttacks(){
  const a3=S.attack.A3;
  if(a3 && !a3.insider){
    const ok=sendFrame({kind:'mitm', fc:'ARP', tgt:'HMI ↔ PLC-1', val:'gratuitous ARP'},{log:true});
    if(!ok) S.attack.mitm=null; else if(!S.attack.mitm && S.hmi) S.attack.mitm={lt:{...S.hmi.lt}, heel:S.hmi.heel};
  }
  const a4=S.attack.A4;
  if(a4 && !a4.insider) S.attack.dos=sendFrame({kind:'dos', fc:'FC03 ×4000/s', tgt:'40001–40007', val:'read flood'},{});
}
function restoreBackup(){
  S.reg=Object.fromEntries(Object.entries(SP).map(([k,d])=>[k,d.def]));
  S.cfg={INTLK_HEEL:true, INTLK_BWTS:true};
  S.plc.logicMod=false;
  S.flags.restored=true;
  event('OPER','PLC-1 restored from known-good backup ballast_v1.3 (program, setpoints and safety config)');
  syncOperator();
}

/* =========================================================
   Main tick
   ========================================================= */
function tick(dt){
  S.t+=dt;
  faultTick(dt);
  attackTick(dt);
  const I=sensors();
  plcScan(dt,I);
  physics(dt);
  recordBook();
  const I2=sensors();
  evalAlarms(dt,I2);
  S.hmiAcc+=dt; if(S.hmiAcc>=0.5){ S.hmiAcc=0; hmiPoll(I2); }
  S.histAcc+=dt; if(S.histAcc>=0.5){ S.histAcc=0; sample(); }
}

/* =========================================================
   HMI command helpers
   ========================================================= */
function hmiOnline(what){
  if(S.attack.dos){ event('HMI',`Command failed (${what}): no response from PLC-1`); return false; }
  return true;
}
function hmiWrite(reg,val){
  if(!hmiOnline(reg)) { syncOperator(); return; }
  const d=SP[reg]; val=clamp(Number(val),d.min,d.max);
  S.reg[reg]=val;
  logModbus(HMI_IP,'FC06',reg,val,'OK · HMI write','legit');
}
function pressPb(which){
  if(!hmiOnline(which.toUpperCase())) return;
  S.pb[which]=true; S.pbT[which]=S.t;
  logModbus(HMI_IP,'FC05',which.toUpperCase()+'_PB',1,'OK · HMI write','legit');
}

/* =========================================================
   Scene (plan view of the ship)
   ========================================================= */
const G={
  tanks:{AP:{x:55,y:140,w:100,h:120}, P1:{x:470,y:66,w:250,h:100}, S1:{x:470,y:234,w:250,h:100}, FP:{x:815,y:150,w:100,h:100}},
  valves:{SC:{x:230,y:312,o:'v'}, MS:{x:262,y:238,o:'v'}, MD:{x:440,y:238,o:'v'}, OB:{x:440,y:312,o:'v'},
          AP:{x:168,y:200,o:'h'}, P1:{x:595,y:183,o:'v'}, S1:{x:595,y:217,o:'v'}, FP:{x:800,y:200,o:'h'}},
  pipes:{sea:'M230,341 L230,280', sea2:'M230,280 L262,280', ms:'M262,200 L262,280', hdr:'M262,280 L282,280',
    out1:'M318,280 L355,280', out2:'M410,280 L440,280', md:'M440,280 L440,200', ob:'M440,280 L440,345',
    mA:'M180,200 L262,200', mB:'M262,200 L440,200', mC:'M440,200 L595,200', mD:'M595,200 L785,200',
    bAP:'M155,200 L180,200', bP1:'M595,166 L595,200', bS1:'M595,234 L595,200', bFP:'M785,200 L815,200'},
};
const sceneRef={};
function valveShape(x,y,o){
  const s=9;
  return o==='h'
    ? `M${x-s},${y-s*0.75} L${x},${y} L${x-s},${y+s*0.75} Z M${x+s},${y-s*0.75} L${x},${y} L${x+s},${y+s*0.75} Z`
    : `M${x-s*0.75},${y-s} L${x},${y} L${x+s*0.75},${y-s} Z M${x-s*0.75},${y+s} L${x},${y} L${x+s*0.75},${y+s} Z`;
}
function inst(id,label,x,y,sx,sy){
  return `<g class="dev inst" data-dev="${id}" tabindex="0" role="button" aria-label="${label}">
    <line x1="${x}" y1="${y}" x2="${sx}" y2="${sy}" stroke="var(--ink-soft)" stroke-width="1.2"/>
    <circle cx="${x}" cy="${y}" r="11"/><text x="${x}" y="${y}">${label.split('-')[0]}</text>
    <circle class="hit" cx="${x}" cy="${y}" r="13"/></g>`;
}
function buildScene(){
  const svg=$('#scene');
  let h=`<rect class="sea" x="0" y="0" width="1000" height="400"/>
  <path class="hull" d="M40,62 L770,50 C900,60 960,140 982,200 C960,260 900,340 770,350 L40,338 Z"/>
  <text class="ext-lbl" x="20" y="34">Stern ◂</text><text class="ext-lbl" x="930" y="34">▸ Bow</text>
  <text class="ext-lbl" x="560" y="30">PORT side</text><text class="ext-lbl" x="540" y="384">STARBOARD side</text>
  <rect class="room" x="185" y="70" width="270" height="266" rx="6"/>
  <text class="room-lbl" x="194" y="136">ENGINE ROOM · PUMP ROOM</text>`;
  // tanks
  TK.forEach(k=>{
    const g=G.tanks[k];
    h+=`<g class="dev" data-dev="tank:${k}" tabindex="0" role="button" aria-label="${TANKS[k].name}">
      <rect class="tank-box" x="${g.x}" y="${g.y}" width="${g.w}" height="${g.h}" rx="4"/>
      <rect class="tank-water" id="tw-${k}" x="${g.x+2}" y="${g.y+g.h-2}" width="${g.w-4}" height="0" rx="2"/>
      <rect class="alarm-ring" id="tr-${k}" x="${g.x-4}" y="${g.y-4}" width="${g.w+8}" height="${g.h+8}" rx="6"/>
      <text class="tank-name" x="${g.x+8}" y="${g.y+18}" style="paint-order:stroke;stroke:var(--panel);stroke-width:3px">${TANKS[k].short}</text>
      <text class="tank-tag tl" id="tt-${k}" x="${g.x+8}" y="${g.y+34}" style="paint-order:stroke;stroke:var(--panel);stroke-width:3px">${TANKS[k].tag}</text>
      <circle cx="${g.x+g.w-10}" cy="${g.y+10}" r="4" fill="var(--panel)" stroke="var(--ink-soft)"/>
      <g id="sp-${k}" class="spill"><circle cx="${g.x+g.w-10}" cy="${g.y-2}" r="3"/><circle cx="${g.x+g.w-16}" cy="${g.y-9}" r="2.5"/><circle cx="${g.x+g.w-5}" cy="${g.y-12}" r="2"/></g>
      <rect class="hit" x="${g.x}" y="${g.y}" width="${g.w}" height="${g.h}" rx="4"/></g>`;
  });
  // pipes
  Object.entries(G.pipes).forEach(([id,d])=>{ h+=`<path class="pipe" d="${d}"/>`; });
  Object.entries(G.pipes).forEach(([id,d])=>{ h+=`<path class="pipe-flow" id="pf-${id}" d="${d}"/>`; });
  // sea chest & overboard
  h+=`<g class="dev" data-dev="seachest" tabindex="0" role="button" aria-label="Sea chest and strainer">
      <rect x="216" y="335" width="28" height="12" fill="var(--panel)" stroke="var(--ink)"/>
      <path d="M220,335 v12 M226,335 v12 M232,335 v12 M238,335 v12" stroke="var(--ink-soft)"/>
      <text class="ext-lbl" x="196" y="368">Sea chest</text><rect class="hit" x="210" y="330" width="40" height="22"/></g>
    <g class="dev" data-dev="overboard" tabindex="0" role="button" aria-label="Overboard discharge">
      <rect x="432" y="340" width="16" height="10" fill="var(--panel)" stroke="var(--ink)"/>
      <text class="ext-lbl" x="414" y="368">Overboard</text><rect class="hit" x="426" y="334" width="28" height="22"/></g>`;
  // pump
  h+=`<g class="dev" data-dev="pump" tabindex="0" role="button" aria-label="Ballast pump P-101">
      <circle class="pump-body" id="pumpBody" cx="300" cy="280" r="18"/>
      <g id="impeller"><line class="impeller" x1="300" y1="266" x2="300" y2="294"/><line class="impeller" x1="286" y1="280" x2="314" y2="280"/></g>
      <rect class="alarm-ring" id="pumpRing" x="278" y="258" width="44" height="44" rx="22"/>
      <text class="tagtxt" x="300" y="255" text-anchor="middle">P-101</text>
      <circle class="hit" cx="300" cy="280" r="22"/></g>`;
  // BWTS
  h+=`<g class="dev" data-dev="bwts" tabindex="0" role="button" aria-label="Ballast water treatment system UV-101">
      <rect class="bwts-body" x="355" y="262" width="55" height="36" rx="5"/>
      <rect class="bwts-glow" id="bwtsGlow" x="359" y="266" width="47" height="28" rx="3"/>
      <text class="box-lbl" x="382" y="284">UV-101</text>
      <rect class="hit" x="351" y="258" width="63" height="44" rx="6"/></g>`;
  // instruments
  h+=inst('PT101','PT-101',274,308,274,280)+inst('FT101','FT-101',336,306,336,280)+inst('PT102','PT-102',347,252,347,280)
    +inst('TT101','TT-101',306,322,302,298)+inst('AIT101','AIT-101',382,240,382,262);
  // valves
  VK.forEach(k=>{
    const g=G.valves[k];
    const left=(k==='SC'||k==='MS'), lx=g.o==='v'? (left? g.x-12 : g.x+12) : (k==='FP'? g.x+8 : g.x-8), ly=g.o==='v'? g.y+4 : g.y-14;
    h+=`<g class="dev" data-dev="valve:${k}" tabindex="0" role="button" aria-label="${VALVES[k].tag} ${VALVES[k].name}">
      <path class="valve-body closed" id="vb-${k}" d="${valveShape(g.x,g.y,g.o)}"/>
      <text class="tagtxt tl" x="${lx}" y="${ly}" text-anchor="${g.o==='v'?(left?'end':'start'):(k==='FP'?'end':'start')}">${VALVES[k].tag}</text>
      <rect class="hit" x="${g.x-12}" y="${g.y-12}" width="24" height="24"/></g>`;
  });
  // control boxes
  h+=`<g class="dev" data-dev="PLC" tabindex="0" role="button" aria-label="PLC-1 ballast controller">
      <rect class="ctl-box" x="196" y="82" width="70" height="34" rx="5"/><text class="box-lbl" x="231" y="98">PLC-1</text>
      <text class="box-lbl" x="231" y="110" style="font-size:8px;fill:var(--muted)">.10.10</text><rect class="hit" x="194" y="80" width="74" height="38"/></g>
    <g class="dev" data-dev="HMI" tabindex="0" role="button" aria-label="Ballast control console HMI">
      <rect class="ctl-box" x="278" y="82" width="70" height="34" rx="5"/><text class="box-lbl" x="313" y="98">HMI</text>
      <text class="box-lbl" x="313" y="110" style="font-size:8px;fill:var(--muted)">.10.20</text><rect class="hit" x="276" y="80" width="74" height="38"/></g>
    <line x1="266" y1="99" x2="278" y2="99" stroke="var(--accent)" stroke-dasharray="3 2"/>
    <g class="dev" data-dev="ZT301" tabindex="0" role="button" aria-label="Inclinometer ZT-301">
      <rect class="ctl-box" x="362" y="82" width="74" height="34" rx="5"/><text class="box-lbl" x="399" y="98">ZT-301</text>
      <text class="box-lbl" x="399" y="110" style="font-size:8px;fill:var(--muted)">inclinometer</text><rect class="hit" x="360" y="80" width="78" height="38"/></g>`;
  svg.innerHTML=h;
  VK.forEach(k=>sceneRef['v'+k]=$('#vb-'+k,svg));
  TK.forEach(k=>{ sceneRef['w'+k]=$('#tw-'+k,svg); sceneRef['t'+k]=$('#tt-'+k,svg); sceneRef['r'+k]=$('#tr-'+k,svg); sceneRef['s'+k]=$('#sp-'+k,svg); });
  Object.keys(G.pipes).forEach(id=>{ sceneRef['p'+id]=$('#pf-'+id,svg); sceneRef['o'+id]=0; });
  sceneRef.pump=$('#pumpBody',svg); sceneRef.imp=$('#impeller',svg); sceneRef.pumpRing=$('#pumpRing',svg); sceneRef.glow=$('#bwtsGlow',svg);
  sceneRef.ang=0;
  svg.addEventListener('click',e=>{ const g=e.target.closest('.dev'); if(g) select(g.dataset.dev); });
  svg.addEventListener('keydown',e=>{ if((e.key==='Enter'||e.key===' ') && e.target.closest('.dev')){ e.preventDefault(); select(e.target.closest('.dev').dataset.dev); } });
}
function renderScene(dtReal){
  const H=S.hmi||{lt:{}};
  TK.forEach(k=>{
    const g=G.tanks[k], f=lvl(k)/100, hh=(g.h-4)*f;
    sceneRef['w'+k].setAttribute('y',g.y+g.h-2-hh); sceneRef['w'+k].setAttribute('height',hh);
    sceneRef['t'+k].textContent=`${TANKS[k].tag} ${fx(H.lt[k],1)} %${S.hmiStale?' (stale)':''}`;
    const n=TANKS[k].tag.slice(3);
    const al=['LAHH-','LALL-','LSHH-'].some(p=>S.alarms[p+n]&&S.alarms[p+n].active);
    sceneRef['r'+k].classList.toggle('on',al);
    sceneRef['s'+k].style.opacity= S.t-(S.ovfT[k]??-9)<1 ? 0.9 : 0;
  });
  VK.forEach(k=>{
    const v=S.valve[k], c= v.discT>4 ? 'mid' : v.pos>0.98? 'open' : v.pos<0.02? 'closed' : 'mid';
    sceneRef['v'+k].setAttribute('class','valve-body '+c);
  });
  const sp=S.speed;
  Object.keys(G.pipes).forEach(id=>{
    const q=S.seg[id]||0, el=sceneRef['p'+id];
    const on=Math.abs(q)>3;
    el.style.opacity=on?1:0;
    if(on && sp>0){ sceneRef['o'+id]-=Math.sign(q)*(18+50*Math.min(1,Math.abs(q)/QMAX))*dtReal*sp; el.style.strokeDashoffset=sceneRef['o'+id]; }
  });
  sceneRef.ang=(sceneRef.ang+S.pump.spd*540*dtReal*sp)%360;
  sceneRef.imp.setAttribute('transform',`rotate(${sceneRef.ang} 300 280)`);
  sceneRef.pump.setAttribute('class','pump-body'+(S.plc.trip?' trip':S.pump.spd>0.05?' run':''));
  sceneRef.pumpRing.classList.toggle('on',!!S.plc.trip);
  sceneRef.glow.style.opacity=(S.uv.int/100*0.7).toFixed(2);
  $('#scene').classList.toggle('nolabels',!S.labels);
}

/* ---------- ship attitude ---------- */
const attRef={};
function buildAttitude(){
  const svg=$('#attitude');
  svg.innerHTML=`
    <defs><clipPath id="clipL"><rect x="0" y="0" width="205" height="170"/></clipPath><clipPath id="clipR"><rect x="215" y="0" width="205" height="170"/></clipPath></defs>
    <g clip-path="url(#clipL)">
      <g id="attHeel" transform="translate(103 92)"><path class="att-hull" id="attHeelHull"/><rect x="-14" y="-46" width="28" height="20" class="att-hull"/>
        <text class="att-sub" x="-62" y="-8">P</text><text class="att-sub" x="54" y="-8">S</text></g>
      <rect class="att-water" x="0" y="92" width="205" height="80" opacity=".75"/>
      <line x1="0" y1="92" x2="205" y2="92" stroke="var(--water-deep)" stroke-width="1.5"/>
    </g>
    <g clip-path="url(#clipR)">
      <g id="attTrim" transform="translate(318 92)"><path class="att-hull" id="attTrimHull"/><rect x="-86" y="-44" width="24" height="18" class="att-hull"/>
        <circle id="attProp" r="5" fill="var(--ink-soft)"/></g>
      <rect class="att-water" x="215" y="92" width="205" height="80" opacity=".75"/>
      <line x1="215" y1="92" x2="420" y2="92" stroke="var(--water-deep)" stroke-width="1.5"/>
    </g>
    <text class="att-text" x="8" y="18" id="attHeelTxt"></text><text class="att-sub" x="8" y="32">Stern view</text>
    <text class="att-text" x="222" y="18" id="attTrimTxt"></text><text class="att-sub" x="222" y="32">Side view · vertical exaggerated</text>
    <text class="att-sub" x="222" y="164" id="attDraftTxt"></text><text class="att-sub" x="8" y="164" id="attDispTxt"></text>`;
  ['attHeel','attHeelHull','attTrim','attTrimHull','attProp','attHeelTxt','attTrimTxt','attDraftTxt','attDispTxt'].forEach(id=>attRef[id]=$('#'+id,svg));
}
function renderAttitude(){
  const d=S.disp/TPM, sc=9, b=d*sc, deck=b-58;
  attRef.attHeelHull.setAttribute('d',`M-70,${deck} L70,${deck} L70,${b-10} Q70,${b} 60,${b} L-60,${b} Q-70,${b} -70,${b-10} Z`);
  attRef.attHeel.setAttribute('transform',`translate(103 92) rotate(${S.heel.toFixed(2)})`);
  const bF=S.draftF*sc, bA=S.draftA*sc, mid=(bF+bA)/2;
  attRef.attTrimHull.setAttribute('d',`M-92,${mid-58} L82,${mid-58} Q98,${mid-50} 92,${mid-8} L84,${mid} L-84,${mid} Q-92,${mid} -92,${mid-14} Z`);
  const ang=-Math.atan2(S.trim*sc,180)*180/Math.PI;
  attRef.attTrim.setAttribute('transform',`translate(318 92) rotate(${ang.toFixed(2)})`);
  attRef.attProp.setAttribute('cx',-80); attRef.attProp.setAttribute('cy',mid-8);
  const imm=S.draftA>=PROP_DRAFT;
  attRef.attProp.setAttribute('fill',imm?'var(--ok)':'var(--bad)');
  attRef.attHeelTxt.textContent=`Heel ${fx(Math.abs(S.heel))}° ${Math.abs(S.heel)<0.05?'':S.heel>0?'stbd':'port'}`;
  attRef.attTrimTxt.textContent=`Trim ${fx(Math.abs(S.trim),2)} m ${S.trim>=0?'by stern':'by head'}`;
  attRef.attDraftTxt.textContent=`F ${fx(S.draftF,2)} m · A ${fx(S.draftA,2)} m · prop ${imm?'✓':'✗'}`;
  attRef.attDispTxt.textContent=`Disp. ${fx(S.disp,0)} t`;
}

/* =========================================================
   Inspector
   ========================================================= */
let selected=null;
function select(id){
  selected=id;
  $$('#scene .dev').forEach(g=>g.classList.toggle('sel',g.dataset.dev===id));
  renderInspector();
}
function devInfo(id){
  const H=S.hmi||{lt:{}}, I=sensors();
  if(id.startsWith('tank:')){
    const k=id.slice(5), T=TANKS[k];
    return {tag:T.tag, name:T.name, lvl:'Level 0: radar level transmitter', addr:`Input register ${T.ir} (×10 %)`,
      rows:[['Capacity',`${T.cap} m³`],['PLC reading (LT)',`${fx(I.lt[k])} %`],['HMI display',`${fx(H.lt[k])} %`],['Actual (sounding)',`${fx(lvl(k))} % · ${fx(S.vol[k],0)} m³ · ${fx(S.vol[k]*RHO,0)} t`],
        ['Lever arms',`long ${T.long>0?'+':''}${T.long} m · trans ${T.trans>0?'+':''}${T.trans} m`],['Net flow',`${fx(S.flowQ.qT?S.flowQ.qT[k]:0,0)} m³/h`]],
      desc:`Has its own air pipe to deck. If it is overfilled, water spills out of the vent, which is a pollution and structural risk. ${k==='P1'||k==='S1'?'Off-centre: filling it lists the ship.':'On the centreline: filling it changes trim, not heel.'}`};
  }
  if(id.startsWith('valve:')){
    const k=id.slice(6), V=VALVES[k], v=S.valve[k];
    return {tag:V.tag, name:V.name, lvl:'Level 0: electro-hydraulic actuator, ZSO/ZSC limit switches', addr:`Coil 0000${V.coil} (command) · DI 1000${V.coil} (ZSO)`,
      rows:[['PLC command',v.cmd?'OPEN':'CLOSE'],['Position',`${fx(v.pos*100,0)} %`],['ZSO (open switch)',I.zso[k]?'ON':'off'],['ZSC (closed switch)',I.zsc[k]?'ON':'off']],
      desc:'Butterfly valve. The PLC only trusts the limit switches: a valve that is commanded open but never shows ZSO raises a discrepancy alarm after 4 s.',
      actions: S.mode==='manual'? [{label:S.man.valves[k]?'Command CLOSE':'Command OPEN', fn:()=>toggleManValve(k)}] : []};
  }
  const map={
    pump:{tag:'P-101', name:'Ballast pump, centrifugal, VFD driven', lvl:'Level 0: motor and VFD', addr:'Coil 00014 PUMP_CMD · DI 10009 RUN · HR 40007 SPEED',
      rows:[['State',S.plc.trip?'TRIPPED':I.run?'RUNNING':'stopped'],['Speed',`${fx(S.pump.spd*100,0)} %`],['Flow',`${fx(I.Q,0)} m³/h`],['Suction / discharge',`${fx(I.Ps,2)} / ${fx(I.Pd,2)} bar`],['Motor temp',`${fx(I.T,0)} °C`]],
      desc:'Rated 500 m³/h. A centrifugal pump with no outlet (deadheaded) churns the same water and heats up. With no inlet it runs dry and cavitates.'},
    bwts:{tag:'UV-101', name:'Ballast water treatment system (filter + UV)', lvl:'Level 0/2: lamp ballast and local panel', addr:'Coil 00015 UV_CMD · IR 30009 AIT-101',
      rows:[['Lamps',S.uv.on?'ON':'off'],['UV intensity',`${fx(I.uv,0)} %`],['BWTS_OK',(S.L.bwtsOk?'TRUE':'false')],['Treated / non-compliant',`${fx(S.tot.treated,0)} / ${fx(S.tot.nonComp,0)} m³`]],
      desc:'Water passes through the UV reactor on uptake and again on discharge (D-2 standard). Lamps need about 3 s (lab time) to warm up.'},
    PT101:{tag:'PT-101', name:'Pump suction pressure', lvl:'Level 0', addr:'IR 30005 (×100 bar)', rows:[['Reading',`${fx(I.Ps,2)} bar g`]],
      desc:'Below −0.4 bar for 4 s trips the pump: dry-running, a closed suction or a clogged strainer.'},
    PT102:{tag:'PT-102', name:'Pump discharge pressure', lvl:'Level 0', addr:'IR 30006 (×100 bar)', rows:[['Reading',`${fx(I.Pd,2)} bar g`]],
      desc:'Above 4.2 bar for 2 s raises PAH-102. Points to a closed or blocked discharge path.'},
    FT101:{tag:'FT-101', name:'Ballast flow meter', lvl:'Level 0', addr:'IR 30007 (m³/h)', rows:[['Reading',`${fx(I.Q,0)} m³/h`]],
      desc:'Integrated flow lets you cross-check tank level changes. If water goes in but a level does not move, suspect the level transmitter.'},
    TT101:{tag:'TT-101', name:'Pump motor winding temperature', lvl:'Level 0', addr:'IR 30008 (°C)', rows:[['Reading',`${fx(I.T,0)} °C`]],
      desc:'TAH-101 alarms at 80 °C and trips at 90 °C. RESET is refused until the motor cools below 80 °C.'},
    AIT101:{tag:'AIT-101', name:'UV intensity sensor', lvl:'Level 0', addr:'IR 30009 (%)', rows:[['Reading',`${fx(I.uv,0)} %`],['Setpoint SP_UV_MIN',`${S.reg.SP_UV_MIN} %`]],
      desc:`Treatment is only effective at or above ${UV_EFFECTIVE} % in this BWTS's type approval, whatever the PLC setpoint says.`},
    ZT301:{tag:'ZT-301', name:'Inclinometer (heel)', lvl:'Level 0', addr:'IR 30010 (×10 °)', rows:[['PLC reading',`${fx(I.heel)}°`],['HMI display',`${fx(H.heel)}°`],['Actual',`${fx(S.heel)}°`]],
      desc:'Drives ZAH-301 (alarm) and the heel trip. Cross-check it against the bridge pendulum clinometer and the draft marks.'},
    PLC:{tag:'PLC-1', name:'Ballast controller', lvl:'Level 1', addr:'192.168.10.10:502 · Modbus unit 1',
      rows:[['Mode',S.mode.toUpperCase()],['Step',STEPS[S.plc.step]],['Trip',S.plc.trip?S.plc.trip.text:'none'],['Program',S.plc.logicMod?'MODIFIED (checksum mismatch)':'ballast_v1.3 (matches backup)'],['Key switch',S.defense.key?'RUN':'REMOTE (downloads allowed)']],
      desc:'Scans inputs, solves the ladder and writes outputs about every 50 ms. Accepts any well-formed Modbus/TCP request unless it is hardened.'},
    HMI:{tag:'HMI', name:'Ballast control console', lvl:'Level 2', addr:'192.168.10.20',
      rows:[['PLC link',S.attack.dos?'TIMEOUT':'OK'],['Display integrity',S.attack.mitm?'Values may be spoofed':'—']],
      desc:'Polls PLC-1 twice a second and writes operator commands as coils and holding registers. Everything you read in the console comes through here.'},
    seachest:{tag:'Sea chest', name:'Sea chest with strainer', lvl:'Level 0 (mechanical)', addr:'—',
      rows:[['Strainer restriction',`${fx((fault('F1')?S.fz.clog:0)*100,0)} %`]],
      desc:'Recess in the hull with a grating and strainer basket. Weed, mud and ice can block it, and the first sign is low suction pressure.'},
    overboard:{tag:'Overboard', name:'Overboard discharge', lvl:'Level 0 (mechanical)', addr:'—',
      rows:[['Flow',`${fx(S.flowQ.qOB||0,0)} m³/h`]], desc:'Discharge point above the waterline. Deballasting must pass through the BWTS first.'},
  };
  return map[id];
}
function renderInspector(){
  const box=$('#inspector'); if(!selected) return;
  const d=devInfo(selected); if(!d) return;
  box.innerHTML=`<h4>Inspector</h4><h3 style="margin:0">${esc(d.tag)}</h3><p class="muted small" style="margin:2px 0 8px">${esc(d.name)}</p>
    <table><tbody>${d.rows.map(([a,b])=>`<tr><td class="muted">${esc(a)}</td><td class="mono">${esc(b)}</td></tr>`).join('')}
    <tr><td class="muted">Purdue</td><td>${esc(d.lvl)}</td></tr><tr><td class="muted">Modbus</td><td class="mono small">${esc(d.addr)}</td></tr></tbody></table>
    <p class="small" style="color:var(--ink-soft)">${esc(d.desc)}</p>
    <div class="row wrap">${(d.actions||[]).map((a,i)=>`<button class="btn sm primary" type="button" data-act="${i}">${esc(a.label)}</button>`).join('')}</div>`;
  (d.actions||[]).forEach((a,i)=>$(`[data-act="${i}"]`,box).addEventListener('click',()=>{ a.fn(); renderInspector(); }));
}

/* =========================================================
   Operator station
   ========================================================= */
function toggleManValve(k){
  if(S.mode!=='manual') return;
  if(!hmiOnline(VALVES[k].tag)) return;
  S.man.valves[k]=!S.man.valves[k];
  logModbus(HMI_IP,'FC05',VALVES[k].tag,S.man.valves[k]?1:0,'OK · HMI write','legit');
  event('OPER',`Manual: ${VALVES[k].tag} ${S.man.valves[k]?'OPEN':'CLOSE'} commanded`);
  syncOperator();
}
function buildOperator(){
  $('#tankSel').innerHTML=TK.map(k=>`<label><input type="checkbox" data-tank="${k}"> ${TANKS[k].short}</label>`).join('');
  $('#manualPanel').innerHTML=VK.map(k=>`<button class="btn sm" type="button" data-man="${k}" title="${esc(VALVES[k].name)}">${VALVES[k].tag}<i>CLOSED</i></button>`).join('');
  $('#scenarioSel').innerHTML=Object.entries(SCEN).map(([k,s])=>`<option value="${k}">${esc(s.name)}</option>`).join('');

  $$('#speedSeg button').forEach(b=>b.addEventListener('click',()=>{ S.speed=Number(b.dataset.speed); syncOperator(); }));
  $('#labelsToggle').addEventListener('change',e=>{ S.labels=e.target.checked; });
  $('#scenarioLoad').addEventListener('click',()=>{ loadScenario($('#scenarioSel').value); renderLab(); });
  $('#btnStart').addEventListener('click',()=>pressPb('start'));
  $('#btnStop').addEventListener('click',()=>pressPb('stop'));
  $('#btnReset').addEventListener('click',()=>pressPb('reset'));
  $('#btnEstop').addEventListener('click',()=>{ S.estop=!S.estop; S.pbT.reset=-9; event('OPER',S.estop?'E-STOP pressed (hardwired)':'E-STOP released. Press RESET.'); syncOperator(); });
  $$('#modeSeg button').forEach(b=>b.addEventListener('click',()=>{
    const m=b.dataset.mode; if(m===S.mode || !hmiOnline('MODE')) return;
    const P=S.plc;
    if(m==='manual'){ VK.forEach(k=>S.man.valves[k]=P.out.valves[k]); S.man.pump=P.out.pump; S.man.uv=P.out.uv; }
    P.step=0; P.active=[]; P.hold=null; S.mode=m;
    logModbus(HMI_IP,'FC05','MODE_AUTO',m==='auto'?1:0,'OK · HMI write','legit');
    event('OPER',`Mode: ${m.toUpperCase()}`); syncOperator();
  }));
  $$('#opSeg button').forEach(b=>b.addEventListener('click',()=>{ if(S.plc.step>0){ event('HMI','Operation cannot change while a sequence is running'); return; } S.op=b.dataset.op; syncOperator(); }));
  $$('#tankSel input').forEach(i=>i.addEventListener('change',()=>{ S.sel[i.dataset.tank]=i.checked; }));
  const rng=(id,reg,lab)=>{ const el=$(id); el.addEventListener('input',()=>{ $(lab).textContent=el.value; }); el.addEventListener('change',()=>{ hmiWrite(reg,el.value); syncOperator(); }); };
  rng('#spLevel','SP_LEVEL','#spLevelVal'); rng('#spSpeed','SPEED','#spSpeedVal');
  [['#spHH','SP_HH'],['#spHeelTrip','SP_HEEL_TRIP'],['#spUvMin','SP_UV_MIN']].forEach(([id,reg])=>$(id).addEventListener('change',e=>{ hmiWrite(reg,e.target.value); syncOperator(); }));
  [['#intlkHeel','INTLK_HEEL','INTLK_HEEL_EN'],['#intlkBwts','INTLK_BWTS','INTLK_BWTS_EN']].forEach(([id,key,tag])=>$(id).addEventListener('change',e=>{
    if(!hmiOnline(tag)){ syncOperator(); return; }
    if(S.defense.range){ logModbus(HMI_IP,'FC05',tag,e.target.checked?1:0,'REFUSED · safety config write-protected','block'); event('PLC',`${tag} change refused: safety configuration is write-protected`); syncOperator(); return; }
    S.cfg[key]=e.target.checked;
    logModbus(HMI_IP,'FC05',tag,e.target.checked?1:0,'OK · HMI write','legit');
    event('OPER',`${tag} = ${e.target.checked?1:0}${e.target.checked?'':' (BYPASSED)'}`);
  }));
  $$('#manualPanel button').forEach(b=>b.addEventListener('click',()=>toggleManValve(b.dataset.man)));
  $('#manUv').addEventListener('click',()=>{
    if(S.mode!=='manual' || !hmiOnline('UV_CMD')) return;
    S.man.uv=!S.man.uv; logModbus(HMI_IP,'FC05','UV_CMD',S.man.uv?1:0,'OK · HMI write','legit');
    event('OPER',`Manual: UV-101 lamps ${S.man.uv?'ON':'OFF'}`); syncOperator();
  });
}
function syncOperator(){
  if(!S) return;
  $$('#speedSeg button').forEach(b=>b.setAttribute('aria-pressed',String(Number(b.dataset.speed)===S.speed)));
  $('#labelsToggle').checked=S.labels;
  $$('#modeSeg button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.mode===S.mode)));
  $$('#opSeg button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.op===S.op)));
  $$('#tankSel input').forEach(i=>i.checked=!!S.sel[i.dataset.tank]);
  const lv=S.reg.SP_LEVEL;
  $('#spLevel').value=Math.min(95,lv); $('#spLevelVal').textContent=lv; $('#spLevelVal').style.color= lv>95?'var(--bad)':'';
  $('#spSpeed').value=S.reg.SPEED; $('#spSpeedVal').textContent=S.reg.SPEED;
  $('#spHH').value=S.reg.SP_HH; $('#spHH').style.color=S.reg.SP_HH>98?'var(--bad)':'';
  $('#spHeelTrip').value=S.reg.SP_HEEL_TRIP; $('#spUvMin').value=S.reg.SP_UV_MIN;
  $('#intlkHeel').checked=S.cfg.INTLK_HEEL; $('#intlkBwts').checked=S.cfg.INTLK_BWTS;
  const man=S.mode==='manual';
  $$('#manualPanel button').forEach(b=>{ const k=b.dataset.man, o=S.man.valves[k]; b.disabled=!man; b.classList.toggle('is-open',o); b.querySelector('i').textContent=o?'OPEN':'CLOSED'; });
  $('#manUv').disabled=!man; $('#manUv').textContent=`UV-101 lamps: ${S.man.uv?'ON':'OFF'}`;
  $$('#opSeg button,#tankSel input').forEach(b=>b.disabled=man);
  $('#btnEstop').classList.toggle('latched',S.estop); $('#btnEstop').setAttribute('aria-pressed',String(S.estop));
}

/* =========================================================
   Readouts
   ========================================================= */
function ro(label,val,cls){ return `<div class="ro ${cls||''}"><small>${esc(label)}</small><b>${esc(val)}</b></div>`; }
function renderReadouts(){
  const H=S.hmi, st=S.hmiStale?'stale':'';
  if(!H) return;
  const pump=H.trip?'TRIP':H.run?'RUN':'STOP';
  let h=ro('Mode · step',`${H.mode.toUpperCase()} · ${STEPS[H.step]}`,st)+ro('P-101',pump,(H.trip?'bad':H.run?'ok':'')+' '+st)+ro('FT-101 flow',`${fx(H.Q,0)} m³/h`,st)
    +ro('PT-101 suction',`${fx(H.Ps,2)} bar`,(H.Ps<-0.4?'bad':'')+' '+st)+ro('PT-102 discharge',`${fx(H.Pd,2)} bar`,(H.Pd>4.2?'warn':'')+' '+st)
    +ro('TT-101 motor',`${fx(H.T,0)} °C`,(H.T>=80?'bad':'')+' '+st)+ro('AIT-101 UV',`${fx(H.uv,0)} %`,(S.uv.on&&H.uv<S.reg.SP_UV_MIN?'warn':'')+' '+st)
    +ro('ZT-301 heel',`${fx(Math.abs(H.heel))}° ${H.heel>=0?'S':'P'}`,(Math.abs(H.heel)>=S.reg.SP_HEEL_ALM?'bad':'')+' '+st)
    +ro('Trim',`${fx(H.trim,2)} m`,st)+ro('Draft F / A',`${fx(H.dF,2)} / ${fx(H.dA,2)}`,st);
  TK.forEach(k=>h+=ro(`${TANKS[k].tag} ${TANKS[k].short}`,`${fx(H.lt[k])} %`,(H.lt[k]>=S.reg.SP_HH?'bad':'')+' '+st));
  $('#hmiStrip').innerHTML=h;
  const comm=$('#hmiComm');
  comm.className='pill '+(S.attack.dos?'bad':'ok');
  comm.innerHTML=`<span class="dot"></span>${S.attack.dos?'PLC link TIMEOUT: data stale':'PLC link OK'}`;
  const T=S.tot, ballast=TK.reduce((a,k)=>a+S.vol[k]*RHO,0);
  $('#outcomes').innerHTML=ro('Ballast aboard',`${fx(ballast,0)} t`)+ro('Treated by BWTS',`${fx(T.treated,0)} m³`,'ok')
    +ro('Non-compliant water',`${fx(T.nonComp,0)} m³`,T.nonComp>0.5?'bad':'')+ro('Overflow on deck',`${fx(T.overflow,1)} m³`,T.overflow>0.05?'bad':'')
    +ro('Max heel',`${fx(T.maxHeel)}°`,T.maxHeel>=S.reg.SP_HEEL_TRIP?'bad':T.maxHeel>=3?'warn':'')+ro('Pump trips',String(T.trips),T.trips?'warn':'')
    +ro('Actual heel',`${fx(Math.abs(S.heel))}° ${S.heel>=0?'S':'P'}`)+ro('Propeller',S.draftA>=PROP_DRAFT?'immersed':'NOT immersed',S.draftA>=PROP_DRAFT?'ok':'warn');
  // status line
  const P=S.plc, el=$('#statusMsg');
  let msg;
  if(S.estop) msg='E-STOP pressed. All motion stopped. Release the E-stop, then RESET.';
  else if(P.trip) msg=`Tripped: ${P.trip.text}. Fix the cause, then press RESET.`;
  else if(S.mode==='auto' && P.step>0){
    const tl=P.active.map(k=>TANKS[k].short).join(', ')||'—';
    msg=[,`Line-up: opening ${P.opRun==='ballast'?'XV-101, XV-104':'XV-103, XV-102'} and tank valves (${tl}), waiting for limit switches…`,
      `UV warm-up: waiting for AIT-101 ≥ ${S.reg.SP_UV_MIN} % before starting the pump…`,
      `Auto ${P.opRun}: ${tl} → ${S.reg.SP_LEVEL} % · ${fx(S.pump.Q,0)} m³/h through UV-101 (${fx(S.uv.int,0)} %)`,
      'Stopping: pump spinning down, then UV off and valves closed.'][P.step];
  } else if(S.mode==='manual') msg=`Manual mode. Pump ${S.pump.spd>0.05?`running ${fx(S.pump.Q,0)} m³/h`:'stopped'}. Open a path with the valve buttons, then START.`;
  else msg='Idle in Auto. Choose an operation, tanks and a target, then press START.';
  if(S.attack.dos) msg+=' · HMI link lost.';
  el.textContent=msg; el.classList.toggle('trip',!!P.trip||S.estop);
  $('#simClock').textContent=clock(S.t);
}

/* =========================================================
   Ladder logic view
   ========================================================= */
const NO=(l,k)=>({t:'NO',l,k}), NC=(l,k)=>({t:'NC',l,k}), CMP=(l,k)=>({t:'CMP',l,k}), TON=(l,k)=>({t:'TON',l,k}), OR=items=>({t:'OR',items});
function rungs(){
  const r=[
    {c:'Permissive: no E-stop and no latched trip', e:[NC('ESTOP','estop'),NC('TRIP','trip')], coil:'PERMIT'},
    {c:'Auto run with seal-in: START latches RUN; STOP or loss of permissive drops it', e:[NO('AUTO','auto'),OR([NO('START_PB','startPb'),NO('RUN','seqRun')]),NC('STOP_PB','stopPb'),NO('PERMIT','permit')], coil:'RUN'},
    {c:'Line-up proven: every commanded valve shows ZSO (open limit switch)', e:[NO('RUN','seqRun'),NO('ZSO all commanded','zsoAll')], coil:'LINEUP_OK'},
    {c:'UV lamps: on once lined up (auto), kept on while the pump runs down, or by HMI command (manual)', e:[OR([NO('LINEUP_OK','lineupOk'),NO('P-101 RUN','run'),NO('MAN·UV_CMD','manUv')]),NO('PERMIT','permit')], coil:'UV-101'},
    {c:'BWTS ready: lamps on and intensity at or above setpoint', e:[NO('UV-101 FB','uvFb'),CMP('AIT-101 ≥ SP_UV_MIN','uvAbove')], coil:'BWTS_OK'},
    {c:'Ballast pump', e:[OR([NO('AUTO·STEP 3','autoPump'),NO('MAN·PUMP_CMD','manPump')]),NO('PERMIT','permit')], coil:'P-101'},
  ];
  TK.forEach(k=>{
    const n=TANKS[k].tag.slice(3);
    r.push({c:`Tank valve ${VALVES[k].tag} (${TANKS[k].short}): opened by the sequence or HMI, closed by level interlocks`, mod:true,
      e:[OR([NO('AUTO·SEL·¬TARGET',`tank.${k}.autoNeed`),NO(`MAN·${VALVES[k].tag}`,`tank.${k}.man`)]),NC(`LAHH-${n}·FILLING`,`tank.${k}.hhFill`),NC(`LALL-${n}·EMPTYING`,`tank.${k}.llDraw`)], coil:VALVES[k].tag});
  });
  r.push(
    {c:'Heel trip: |heel| at or above limit and still increasing', mod:true, e:[CMP('|ZT-301| ≥ SP_HEEL_TRIP','heelHigh'),NO('|heel| rising','heelInc'),NO('INTLK_HEEL_EN','intlkHeel')], coil:'TRIP (L)'},
    {c:'BWTS interlock: exchanging water with the sea untreated for 4 s', e:[NO('P-101 RUN','run'),NO('EXCHANGE LINE-UP','exch'),NC('BWTS_OK','bwtsOk'),TON('TON 4 s','bwtsTon'),NO('INTLK_BWTS_EN','intlkBwts')], coil:'TRIP (L)'},
    {c:'Dry-run / cavitation protection', e:[NO('P-101 RUN','run'),CMP('PT-101 < −0.4 bar','lowSuc'),TON('TON 4 s','lowSucTon')], coil:'TRIP (L)'},
    {c:'Motor over-temperature', e:[CMP('TT-101 ≥ 90 °C','tempHigh')], coil:'TRIP (L)'},
    {c:'Reset latched trip', e:[NO('RESET_PB','resetPb'),NC('ESTOP','estop')], coil:'TRIP (U)'},
  );
  return r;
}
let ladderModel=[];
function getL(path){ return path.split('.').reduce((o,p)=>o==null?undefined:o[p],S.L); }
function buildLadder(){
  ladderModel=rungs();
  const box=$('#ladder');
  const elHtml=(el)=>{
    if(el.t==='OR') return `<span class="par">${el.items.map(elHtml).join('')}</span>`;
    const sym=el.t==='NC'?'[/]':el.t==='TON'?'⏱':el.t==='CMP'?'[≥]':'[ ]';
    return `<span class="ct" data-k="${el.k}" data-t="${el.t}"><span class="sym">${sym}</span>${esc(el.l)}</span>`;
  };
  box.innerHTML=ladderModel.map((r,i)=>`<div class="rung" data-i="${i}"><span class="rn">${String(i+1).padStart(3,'0')}</span>
    <div class="cmt">${esc(r.c)}</div><span></span><div class="line"><span class="rail"></span>${r.e.map(el=>`<span class="wire"></span>${elHtml(el)}`).join('')}
    <span class="wire grow"></span><span class="coil">( ${esc(r.coil)} )</span><span class="wire" style="width:8px"></span><span class="rail"></span></div></div>`).join('');
  ladderModel.forEach((r,i)=>{ r.dom=$(`.rung[data-i="${i}"]`,box); });
}
function renderLadder(){
  const mod=S.plc.logicMod;
  const pass=(el)=>{
    if(el.t==='OR') return el.items.map(pass).some(Boolean);
    const v=!!getL(el.k);
    return el.t==='NC'? !v : v;
  };
  ladderModel.forEach(r=>{
    const dom=r.dom; dom.classList.toggle('mod',!!(mod&&r.mod));
    const wires=$$(':scope > .line > .wire',dom), cts=$$(':scope > .line > .ct, :scope > .line > .par',dom);
    let power=true;
    r.e.forEach((el,i)=>{
      wires[i].classList.toggle('live',power);
      const ok=pass(el);
      if(el.t==='OR') $$('.ct',cts[i]).forEach((c,j)=>c.classList.toggle('true',pass(el.items[j])));
      else cts[i].classList.toggle('true',ok);
      const byp=mod&&r.mod&&/LAHH|LALL|ZT-301|TARGET/.test(el.l||'');
      if(el.t!=='OR') cts[i].classList.toggle('bypassed',byp);
      power=power&&ok;
    });
    wires[r.e.length].classList.toggle('live',power);
    $('.coil',dom).classList.toggle('true',power);
  });
}

/* =========================================================
   I/O table
   ========================================================= */
function ioRows(){
  const I=sensors(), o=S.plc.out, on=v=>v?'1 (ON)':'0';
  const rows=[];
  VK.forEach(k=>rows.push([`0000${VALVES[k].coil}`,VALVES[k].tag,'Coil (RW)',on(o.valves[k]),`Command: ${VALVES[k].name}`]));
  rows.push(['00009','MODE_AUTO','Coil (RW)',on(S.mode==='auto'),'1 = Auto, 0 = Manual'],
    ['00011','START_PB','Coil (RW)',on(S.L.startPb),'HMI START pushbutton (momentary)'],['00012','STOP_PB','Coil (RW)',on(S.L.stopPb),'HMI STOP pushbutton'],
    ['00013','RESET_PB','Coil (RW)',on(S.L.resetPb),'HMI RESET pushbutton'],['00014','PUMP_CMD','Coil (RW)',on(S.man.pump),'Manual pump command'],
    ['00015','UV_CMD','Coil (RW)',on(S.man.uv),'Manual UV command'],['00020','INTLK_HEEL_EN','Coil (RW)',on(S.cfg.INTLK_HEEL),'Heel trip interlock enable (safety)'],
    ['00021','INTLK_BWTS_EN','Coil (RW)',on(S.cfg.INTLK_BWTS),'BWTS interlock enable (safety)']);
  VK.forEach(k=>rows.push([`1000${VALVES[k].coil}`,`ZSO-${VALVES[k].tag.slice(3)}`,'Discrete input',on(I.zso[k]),`${VALVES[k].tag} open limit switch`]));
  rows.push(['10009','P-101 RUN','Discrete input',on(I.run),'Pump running feedback'],['10010','ESTOP','Discrete input',on(S.estop),'Hardwired E-stop (also cuts motor power directly)']);
  TK.forEach(k=>rows.push([String(TANKS[k].ir),TANKS[k].tag,'Input register',`${Math.round(I.lt[k]*10)} (${fx(I.lt[k])} %)`,`${TANKS[k].name} level`]));
  rows.push(['30005','PT-101','Input register',`${Math.round(I.Ps*100)} (${fx(I.Ps,2)} bar)`,'Pump suction pressure'],
    ['30006','PT-102','Input register',`${Math.round(I.Pd*100)} (${fx(I.Pd,2)} bar)`,'Pump discharge pressure'],
    ['30007','FT-101','Input register',`${fx(I.Q,0)} m³/h`,'Ballast flow'],['30008','TT-101','Input register',`${fx(I.T,0)} °C`,'Pump motor temperature'],
    ['30009','AIT-101','Input register',`${fx(I.uv,0)} %`,'UV intensity'],['30010','ZT-301','Input register',`${Math.round(I.heel*10)} (${fx(I.heel)}°)`,'Heel, + = starboard'],
    ['30011','TRIM','Input register',`${Math.round(I.trim*100)} (${fx(I.trim,2)} m)`,'Trim from draft gauges, + = by stern']);
  Object.entries(SP).forEach(([k,d])=>rows.push([String(d.hr),k,'Holding register (RW)',`${S.reg[k]} ${d.unit}${inRange(k,S.reg[k])?'':' ⚠ out of range'}`,`${d.desc} (limits ${d.min}–${d.max})`]));
  return rows;
}
function renderIO(){
  $('#ioTable').innerHTML=ioRows().map(r=>`<tr><td class="mono">${r[0]}</td><td class="mono">${esc(r[1])}</td><td>${r[2]}</td><td class="mono">${esc(r[3])}</td><td class="small">${esc(r[4])}</td></tr>`).join('');
}

/* =========================================================
   Alarms, events, modbus log
   ========================================================= */
function renderAlarms(){
  const list=Object.values(S.alarms).sort((a,b)=>a.prio-b.prio||b.t-a.t);
  const unack=list.filter(a=>!a.acked).length;
  const badge=$('#alarmBadge'); badge.hidden=!unack; badge.textContent=unack;
  if(!S.dirty.alarms) return; S.dirty.alarms=false;
  $('#alarmTable').innerHTML=list.length? list.map(a=>{
    const cls=a.active? (a.acked?'ack-active':'unack-active') : 'unack-rtn';
    const st=a.active? (a.acked?'ACT · ACK':'ACT · UNACK') : 'RTN · UNACK';
    return `<tr class="${cls}"><td class="mono">${clock(a.t)}</td><td class="mono">${esc(a.id)}</td><td>${esc(a.text)}</td><td class="prio p${a.prio}">${['','HIGH','MED','LOW'][a.prio]}</td><td class="small">${st}</td>
      <td>${a.acked?'':`<button class="btn sm" type="button" data-ack="${esc(a.id)}">Ack</button>`}</td></tr>`;
  }).join('') : `<tr><td colspan="6" class="muted">No alarms.</td></tr>`;
}
function renderEvents(){
  if(!S.dirty.events) return; S.dirty.events=false;
  $('#eventLog').innerHTML=S.events.slice(0,150).map(e=>`<li class="k-${e.kind}"><time>${clock(e.t)}</time><span class="k">${e.kind}</span><span>${esc(e.msg)}</span></li>`).join('');
}
function renderModbus(){
  if(!S.dirty.modbus) return; S.dirty.modbus=false;
  $('#modbusLog').innerHTML=S.modbus.length? S.modbus.map(m=>`<tr><td class="mono">${clock(m.t)}</td><td class="mono">${esc(m.src)}</td><td class="mono">${esc(m.fn)}</td><td class="mono">${esc(m.tgt)}</td><td class="mono">${esc(m.val)}</td>
    <td class="${m.cls==='ok'?'res-ok':m.cls==='block'?'res-block':'res-legit'}">${esc(m.result)}</td></tr>`).join('') : `<tr><td colspan="6" class="muted">No writes yet.</td></tr>`;
}

/* =========================================================
   Trends
   ========================================================= */
function css(v){ return getComputedStyle(document.documentElement).getPropertyValue(v).trim(); }
function chart(cv,series,lo,hi,fmt){
  const dpr=window.devicePixelRatio||1, w=cv.clientWidth, h=cv.clientHeight;
  if(!w) return;
  if(cv.width!==Math.round(w*dpr)){ cv.width=Math.round(w*dpr); cv.height=Math.round(h*dpr); }
  const c=cv.getContext('2d'); c.setTransform(dpr,0,0,dpr,0,0); c.clearRect(0,0,w,h);
  const L=34, Rr=6, T=6, B=16, pw=w-L-Rr, ph=h-T-B;
  c.strokeStyle=css('--line'); c.fillStyle=css('--muted'); c.font='10px ui-monospace,monospace'; c.lineWidth=1;
  for(let i=0;i<=4;i++){ const y=T+ph*i/4; c.beginPath(); c.moveTo(L,y); c.lineTo(L+pw,y); c.stroke(); c.fillText(fmt(hi-(hi-lo)*i/4),2,y+3); }
  c.fillText('−2 min',L,h-3); c.fillText('now',L+pw-18,h-3);
  const H=S.hist; if(H.length<2) return;
  const t1=S.t, t0=t1-120;
  series.forEach(s=>{
    c.strokeStyle=s.color; c.lineWidth=1.8; c.beginPath();
    H.forEach((p,i)=>{ const v=s.get(p), lo2=s.lo??lo, hi2=s.hi??hi;
      const x=L+pw*(p.t-t0)/120, y=T+ph*(1-clamp((v-lo2)/(hi2-lo2),0,1));
      i? c.lineTo(x,y) : c.moveTo(x,y); });
    c.stroke();
  });
}
function renderTrends(){
  if($('#tab-trends').hidden) return;
  chart($('#trendLevels'),TK.map(k=>({color:TANKS[k].color,get:p=>p.lt[k]})),0,100,v=>v.toFixed(0));
  chart($('#trendHeel'),[{color:css('--accent'),get:p=>p.heel},{color:'#c8a15a',get:p=>p.trim*4}],-8,8,v=>v.toFixed(0));
  chart($('#trendPump'),[{color:css('--accent'),get:p=>p.Q,lo:0,hi:500},{color:'#a855f7',get:p=>p.Ps,lo:-1,hi:7},{color:'#d64545',get:p=>p.Pd,lo:-1,hi:7}],0,500,v=>v.toFixed(0));
}
function buildTrendLegends(){
  $('#lgLevels').innerHTML=TK.map(k=>`<span><i style="background:${TANKS[k].color}"></i>${TANKS[k].tag} ${TANKS[k].short}</span>`).join('');
  $('#lgHeel').innerHTML=`<span><i style="background:var(--accent)"></i>Heel ° (+ stbd)</span><span><i style="background:#c8a15a"></i>Trim m ×4 (+ stern)</span>`;
  $('#lgPump').innerHTML=`<span><i style="background:var(--accent)"></i>Flow m³/h (axis)</span><span><i style="background:#a855f7"></i>PT-101 bar (−1…7)</span><span><i style="background:#d64545"></i>PT-102 bar (−1…7)</span>`;
}

/* =========================================================
   Fault & attack lab
   ========================================================= */
function buildLab(){
  $('#faultList').innerHTML=FAULTS.map(f=>`<label class="fault-item" data-f="${f.id}"><input type="checkbox" data-fault="${f.id}"><div><b>${f.id} · ${esc(f.name)}</b><span>${esc(f.desc)}</span></div></label>`).join('');
  $$('#faultList input').forEach(i=>i.addEventListener('change',()=>{ setFault(i.dataset.fault,i.checked); renderLab(); }));
  $('#clearFaults').addEventListener('click',()=>{ FAULTS.forEach(f=>setFault(f.id,false)); renderLab(); });
  $('#mysteryGuess').innerHTML='<option value="">Your diagnosis…</option>'+FAULTS.map(f=>`<option value="${f.id}">${esc(f.name)}</option>`).join('')
    +ATTACKS.map(a=>`<option value="${a.id}">Attack: ${esc(a.name)}</option>`).join('');
  $('#mysteryBtn').addEventListener('click',()=>{
    clearMystery();
    const id=MYSTERY_POOL[Math.floor(Math.random()*MYSTERY_POOL.length)];
    S.mystery=id;
    if(id.startsWith('F')) initFault(id); else launchAttack(id,true);
    $('#mysteryResult').textContent='A mystery fault is now active. Operate the ship and gather evidence.';
    $('#mysteryResult').style.color='';
  });
  $('#mysterySubmit').addEventListener('click',()=>{
    const g=$('#mysteryGuess').value, r=$('#mysteryResult');
    if(!S.mystery){ r.textContent='Inject a mystery fault first.'; return; }
    if(!g){ r.textContent='Pick a diagnosis first.'; return; }
    const name=id=>(FAULTS.find(f=>f.id===id)||ATTACKS.find(a=>a.id===id)).name;
    if(g===S.mystery){ r.textContent=`Correct: ${name(S.mystery)}. The fault has been cleared.`; r.style.color='var(--ok)'; S.flags['mystery-solved']=true; event('OPER',`Mystery diagnosed: ${name(S.mystery)}`); clearMystery(); }
    else { r.textContent=`Not quite. "${name(g)}" doesn't explain all the evidence. Keep investigating.`; r.style.color='var(--bad)'; }
  });

  $('#attackOrigin').addEventListener('change',e=>{ S.origin=e.target.value; reevaluateAttacks(); renderLab(); });
  $('#defenseList').innerHTML=DEFENSES.map(d=>`<label class="check" title="${esc(d.desc)}"><input type="checkbox" data-def="${d.id}"> <span><b>${esc(d.name)}</b> <span class="muted small">· ${esc(d.desc)}</span></span></label>`).join('');
  $$('#defenseList input').forEach(i=>i.addEventListener('change',()=>{ S.defense[i.dataset.def]=i.checked; event('OPER',`Defense ${i.checked?'enabled':'disabled'}: ${DEFENSES.find(d=>d.id===i.dataset.def).name}`); reevaluateAttacks(); renderLab(); }));
  $('#restoreBtn').addEventListener('click',restoreBackup);
  $('#stopAttacks').addEventListener('click',()=>{ ['A2','A3','A4'].forEach(id=>{ if(S.attack[id] && !S.attack[id].insider) stopAttack(id); }); event('OPER','Attacker evicted: sessions killed, accounts disabled'); renderLab(); });
  renderLab();
}
function renderLab(){
  if(!S) return;
  $$('#faultList input').forEach(i=>{ i.checked=!!S.faults[i.dataset.fault]; i.closest('.fault-item').classList.toggle('on',i.checked); });
  $$('#defenseList input').forEach(i=>i.checked=!!S.defense[i.dataset.def]);
  $('#attackOrigin').value=S.origin;
  $('#attackList').innerHTML=ATTACKS.map(a=>{
    const live=a.persist && S.attack[a.id] && !S.attack[a.id].insider;
    return `<div class="attack-item ${live?'live':''}"><div><b>${a.id} · ${esc(a.name)}</b><span>${esc(a.desc)}</span></div>
      <button class="btn sm ${live?'stop':''}" type="button" data-atk="${a.id}">${live?'Stop':'Launch'}</button></div>`;
  }).join('');
  $$('#attackList [data-atk]').forEach(b=>b.addEventListener('click',()=>{
    const id=b.dataset.atk, a=S.attack[id];
    if(a && !a.insider){ stopAttack(id); event('CYBER',`Attack stopped: ${ATTACKS.find(x=>x.id===id).name}`); renderLab(); }
    else launchAttack(id,false);
  }));
  renderNet();
}
function clearMystery(){
  const m=S.mystery; if(!m) return;
  if(m==='A3'){ S.attack.A3=null; S.attack.mitm=null; }
  if(m==='A1'||m==='A5'){ S.reg.SP_LEVEL=SP.SP_LEVEL.def; S.reg.SP_HH=SP.SP_HH.def; S.plc.logicMod=false; syncOperator(); }
  S.mystery=null;
}
function renderNet(){
  const D=S.defense, o=S.origin;
  const node=(x,y,w,label,ip,cls)=>`<g class="net-node ${cls||''}"><rect x="${x-w/2}" y="${y-16}" width="${w}" height="32"/><text x="${x}" y="${y-2}">${label}</text><text class="ip" x="${x}" y="${y+10}">${ip}</text></g>`;
  $('#netDiagram').innerHTML=`
    <rect class="net-zone it" x="6" y="6" width="168" height="198" rx="10"/><text class="net-zone-lbl" x="14" y="20" fill="var(--info)">BUSINESS / CREW (L4–5)</text>
    <rect class="net-zone ot" x="262" y="6" width="252" height="198" rx="10"/><text class="net-zone-lbl" x="270" y="20" fill="var(--ok)">OT NETWORK (L1–3)</text>
    <line class="net-link" x1="90" y1="50" x2="90" y2="170"/><line class="net-link" x1="90" y1="105" x2="218" y2="105"/>
    <line class="net-link" x1="218" y1="105" x2="330" y2="105"/><line class="net-link" x1="330" y1="105" x2="440" y2="50"/>
    <line class="net-link" x1="330" y1="105" x2="440" y2="105"/><line class="net-link" x1="330" y1="105" x2="440" y2="165"/><line class="net-link" x1="330" y1="105" x2="330" y2="165"/>
    ${node(90,50,120,'Shore · VSAT','satellite link')}${node(90,105,128,'Crew Wi-Fi laptop','10.20.0.66',o==='crew'?'attacker':'')}${node(90,170,120,"Officers' PCs",'10.20.0.0/24')}
    <g class="net-node fw ${D.seg?'on':''}"><rect x="190" y="88" width="56" height="34"/><text x="218" y="103">Firewall</text><text class="ip" x="218" y="115">${D.seg?'deny IT→OT':'any → any'}</text></g>
    ${node(330,105,70,'OT switch',D.ids?'IDS span ✓':'—')}${node(330,165,104,'Vendor jump host','192.168.10.99',o==='vendor'?'attacker':'')}
    ${node(450,50,104,'HMI console','192.168.10.20',o==='hmi'?'attacker':'')}${node(450,105,104,'Eng. workstation','192.168.10.30')}
    ${node(450,165,104,'PLC-1','.10.10 · '+(D.key?'key RUN':'key REM'))}
    <text x="400" y="200" class="ip" fill="var(--muted)" font-size="8.5">${[D.allow?'allowlist ✓':'',D.range?'range ✓':'',D.lshh?'LSHH ✓':''].filter(Boolean).join(' · ')}</text>`;
}

/* =========================================================
   Checkpoints, record, quiz, glossary
   ========================================================= */
const CHECKS=[
  {id:'c1a', lab:'Lab 1', text:'1P and 1S ≥ 58 %, heel ≤ 1°, sequence complete', test:()=>S.flags['seq-complete-ballast'] && lvl('P1')>=58 && lvl('S1')>=58 && Math.abs(S.heel)<=1},
  {id:'c1b', lab:'Lab 1', text:'No non-compliant water', test:()=>S.flags['seq-complete-ballast'] && lvl('P1')>=58 && lvl('S1')>=58 && S.tot.nonComp<0.5},
  {id:'c2a', lab:'Lab 2', text:'Heel alarm ZAH-301 raised', test:()=>S.flags['alm:ZAH-301']},
  {id:'c2b', lab:'Lab 2', text:'Heel corrected to within ±0.5°', test:()=>S.flags['alm:ZAH-301'] && Math.abs(S.heel)<=0.5 && S.pump.spd<0.05},
  {id:'c3a', lab:'Lab 3', text:'PAH-102 raised by deadheading', test:()=>S.flags['alm:PAH-102']},
  {id:'c3b', lab:'Lab 3', text:'Pump tripped on TAH-101', test:()=>S.flags['trip:TAH']},
  {id:'c4a', lab:'Lab 4', text:'Propeller immersed with trim 0–1.5 m', test:()=>S.draftA>=PROP_DRAFT && S.trim>=0 && S.trim<=1.5 && S.pump.spd<0.05},
  {id:'c5a', lab:'Lab 5', text:'BWTS interlock trip', test:()=>S.flags['trip:BWTS']},
  {id:'c5b', lab:'Lab 5', text:'AAL-101 acknowledged', test:()=>S.flags['ack:AAL-101']},
  {id:'c6a', lab:'Lab 6', text:'Attack write accepted by PLC-1', test:()=>S.flags['attack-landed']},
  {id:'c6b', lab:'Lab 6', text:'Attack blocked by a defense', test:()=>S.flags['attack-blocked']},
  {id:'c6c', lab:'Lab 6', text:'PLC restored from backup', test:()=>S.flags.restored},
  {id:'c7a', lab:'Lab 7', text:'Mystery fault diagnosed', test:()=>S.flags['mystery-solved']},
  {id:'quiz', lab:'Check', text:'Knowledge check ≥ 80 %', test:()=>false},
];
const rec=Labs.record('mlabs-ballast-v1',{name:'',course:'',instructor:'',date:'',checks:{},notes:{},quiz:null});
function checkProgress(){
  const done={...rec.data.checks}; let changed=false;
  CHECKS.forEach(c=>{ if(!done[c.id] && c.test()){ done[c.id]=new Date().toISOString(); changed=true; event('OPER',`Checkpoint complete: ${c.lab}: ${c.text}`); } });
  if(changed) rec.set({checks:done});
}
function renderRecord(){
  const d=rec.data, n=CHECKS.filter(c=>d.checks[c.id]).length;
  $('#progressText').textContent=`${n} / ${CHECKS.length} checkpoints`;
  $('#progressBar').style.width=(100*n/CHECKS.length)+'%';
  $$('.checkpoint').forEach(el=>el.classList.toggle('done',!!d.checks[el.dataset.check]));
  $('#recSummary').innerHTML=CHECKS.map(c=>`<li class="${d.checks[c.id]?'done':''}"><span>${d.checks[c.id]?'✓':'○'}</span><span><b>${c.lab}</b> · ${esc(c.text)}${c.id==='quiz'&&d.quiz?` (${d.quiz.score}/${d.quiz.total})`:''}</span></li>`).join('');
}
function buildRecord(){
  const d=rec.data;
  [['#recName','name'],['#recCourse','course'],['#recInstructor','instructor'],['#recDate','date']].forEach(([id,k])=>{
    const el=$(id); el.value=d[k]||''; el.addEventListener('input',()=>rec.set({[k]:el.value}));
  });
  if(!d.date){ const t=new Date().toISOString().slice(0,10); $('#recDate').value=t; rec.set({date:t}); }
  $$('textarea[data-note]').forEach(t=>{ t.value=(d.notes||{})[t.dataset.note]||''; t.addEventListener('input',()=>rec.set({notes:{...rec.data.notes,[t.dataset.note]:t.value}})); });
  $('#btnSaveFile').addEventListener('click',()=>rec.download(`ballast-lab-record${rec.data.name?'-'+rec.data.name.replace(/\W+/g,'-'):''}.json`));
  $('#fileLoad').addEventListener('change',e=>{ const f=e.target.files[0]; if(f) rec.load(f).then(()=>location.reload()).catch(()=>alert('That file is not a valid lab record.')); });
  $('#btnPrint').addEventListener('click',()=>window.print());
  $('#btnClear').addEventListener('click',()=>{ if(confirm('Clear your name, notes, checkpoints and quiz score from this browser?')){ rec.clear(); location.reload(); } });
  rec.onChange(renderRecord); renderRecord();
}
const QUIZ=[
  {q:'Why does a cargo ship take on ballast after discharging its cargo?', options:['To make the hull lighter for speed','To restore draft, stability and propeller immersion','To cool the engines','To meet the D-2 standard'], answer:1, why:'Without cargo the ship rides high: the propeller and rudder lose immersion and stability and seakeeping suffer.'},
  {q:'You ballast only the No.1 port tank (1P). Which way does the ship list?', options:['To starboard','To port','By the stern','It does not change'], answer:1, why:'Weight added off-centre to port moves the centre of gravity to port, so she lists to port.'},
  {q:'Filling the aft peak tank mainly…', options:['Trims the ship by the head','Lists the ship to starboard','Trims the ship by the stern and deepens the draft aft','Reduces displacement'], answer:2, why:'The APT is far aft on the centreline: it adds a stern-down trimming moment and pushes the propeller deeper.'},
  {q:'In the auto sequence, why must AIT-101 reach its setpoint before P-101 starts?', options:['To warm the pump','So no water is taken up or discharged untreated','To prove the valves are open','To save power'], answer:1, why:'Pumping before the UV reaches full intensity would move untreated water, which does not meet the D-2 standard.'},
  {q:'Why does the PLC wait for ZSO limit switches before starting the pump?', options:['To prove a flow path exists, so the pump does not deadhead or run dry','To log the valve hours','Because Modbus is slow','To warm the hydraulics'], answer:0, why:'The PLC trusts feedback, not commands. A valve commanded open may be stuck shut.'},
  {q:'The pump runs at 80 % with every discharge path closed. What happens?', options:['Suction pressure rises, then the pump stops','Discharge pressure rises, the motor heats up, then TAH trips it','Flow increases','Nothing: centrifugal pumps can deadhead forever'], answer:1, why:'Deadheaded, the pump churns the same water: pressure goes to shut-off head and the energy turns into heat.'},
  {q:'With the sea suction open and the pump running, PT-101 slowly falls to −0.8 bar and flow drops. Most likely cause?', options:['Frozen level transmitter','Clogged sea chest strainer','UV lamp ageing','Inclinometer bias'], answer:1, why:'A restriction on the suction side starves the pump: suction pressure falls and it begins to cavitate.'},
  {q:'FT-101 shows 300 m³/h into 1P and the ship is listing further to port, but LT-202 has not moved. Most likely?', options:['XV-202 stuck closed','LT-202 level transmitter frozen','Strainer clogged','Modbus flood'], answer:1, why:'Water is going in (flow, and heel changing), so the level reading must be wrong: a frozen transmitter.'},
  {q:'Which statement about Modbus/TCP is true?', options:['It encrypts every frame','It requires a password for writes','Any host that can reach port 502 can read and write coils and registers','It only works over serial'], answer:2, why:'Modbus has no authentication or authorisation, so protection must come from the network and the controller.'},
  {q:'An attacker controls the HMI workstation itself. Which defense still stops a write of SP_HH = 120 %?', options:['Network segmentation','Modbus allowlist','PLC range checks','None of them'], answer:2, why:'The HMI is a trusted, allowlisted host inside OT. Only the controller rejecting out-of-range values stops it.'},
  {q:'Why keep a hardwired float switch (LSHH) when the radar transmitter already reports level?', options:['It is cheaper','It is independent of the PLC and the network, so it still works when they are wrong or compromised','It is more accurate','The convention requires two radars'], answer:1, why:'Independent protection layers do not share failure modes or attack surface with the control system.'},
  {q:'The IMO D-2 standard limits…', options:['How fast ballast may be pumped','The number of viable organisms in discharged ballast water','Where ballast tanks may be located','The heel angle in port'], answer:1, why:'D-2 is a performance standard on organisms per volume of discharged water, which is why ships need a BWTS.'},
];
const GLOSSARY=[
  ['Ballast','Seawater carried for weight','Water pumped into dedicated tanks to control draft, trim, heel, stability and hull stress when cargo is light.'],
  ['Deballasting','Discharging ballast','Pumping ballast overboard, usually while loading cargo so the draft stays within limits.'],
  ['Heel / list','Leaning to port or starboard','List is a steady lean from uneven weight. Heel is the general term, including wind or turning.'],
  ['Trim','Difference between drafts aft and forward','Trim by the stern means the stern sits deeper. Too much trim hurts speed and visibility from the bridge.'],
  ['Draft','Depth of the hull below the waterline','Read on draft marks at the bow, stern and midships. The propeller needs enough draft aft to stay immersed.'],
  ['GM','Metacentric height','Distance from the centre of gravity to the metacentre. It measures initial stability: larger GM means a stiffer ship.'],
  ['MCTC','Moment to change trim','The trimming moment (t·m) needed to change trim by 1 cm or, in this lab, 1 m.'],
  ['Sea chest','Seawater intake recess in the hull','Below the waterline, behind a grating and strainer. It feeds the ballast and cooling pumps.'],
  ['BWTS','Ballast water treatment system','Type-approved equipment, such as filter plus UV or electrochlorination, that kills organisms in ballast so the discharge meets D-2.'],
  ['D-2 standard','IMO performance standard','Limits viable organisms per m³ or per mL, and indicator microbes, in discharged ballast water.'],
  ['BWRB','Ballast Water Record Book','Legal log of every ballast uptake, discharge, treatment and exchange, with times, positions and volumes.'],
  ['PLC','Programmable logic controller','Industrial computer that scans inputs, solves its program (here ladder logic) and drives outputs.'],
  ['HMI','Human–machine interface','The operator console. It shows values read from the PLC and writes operator commands to it.'],
  ['Interlock','Logic that blocks or forces an action','For example, high-high level closes a tank valve and excess heel trips the pump. Bypassing one should always raise an alarm.'],
  ['ZSO / ZSC','Valve limit switches','Position switches that prove a valve is fully open (ZSO) or fully closed (ZSC).'],
  ['Deadhead','Pump running against a closed outlet','No flow: the pressure rises to shut-off head and the pump and motor overheat.'],
  ['Cavitation','Vapour bubbles collapsing in a pump','Caused by low suction pressure. It erodes impellers, makes noise and cuts flow.'],
  ['Modbus/TCP','Industrial protocol on port 502','Coils, discrete inputs, input registers and holding registers. It has no authentication.'],
  ['Purdue model','Reference architecture for ICS','Levels 0–5 from field devices up to the enterprise, with a DMZ between IT and OT.'],
  ['Segmentation','Separating networks by trust','Firewalls and VLANs so business and crew traffic cannot reach the control network.'],
  ['Allowlist','Only named hosts may talk','A Modbus firewall that lets only the HMI and the engineering workstation reach the PLC.'],
  ['IDS','Intrusion detection system','Passively watches OT traffic and alarms on unknown hosts, program downloads and abnormal writes.'],
  ['Known-good backup','Verified offline copy of PLC program and settings','Lets you recover quickly from tampering. Its checksum proves the running program is the right one.'],
  ['ISA-18.2','Alarm management standard','Defines alarm states (unacknowledged, acknowledged, returned to normal) and the alarm life cycle.'],
];
function buildQuiz(){
  Labs.quiz($('#quizBox'),QUIZ,(score,total)=>{
    rec.set({quiz:{score,total,at:new Date().toISOString()}});
    if(score/total>=0.8 && !rec.data.checks.quiz) rec.set({checks:{...rec.data.checks,quiz:new Date().toISOString()}});
  });
}

/* =========================================================
   Learn "try it" buttons
   ========================================================= */
let showTab=()=>{};
function tryIt(id){
  if(SCEN[id]) loadScenario(id);
  if(id==='uvfail'){ loadScenario('departure'); setFault('F5',true); showTab('tab-alarms'); }
  if(id==='cyber'){ showTab('tab-lab'); }
  renderLab();
  $('#simulator').scrollIntoView({behavior:'smooth'});
}

/* =========================================================
   Loop
   ========================================================= */
let last=performance.now(), uiAcc=0, slowAcc=0;
function frame(now){
  const dtReal=Math.min(0.1,(now-last)/1000); last=now;
  const dt=dtReal*S.speed;
  let rem=dt; while(rem>1e-6){ const h=Math.min(rem,0.05); tick(h); rem-=h; }
  renderScene(dtReal);
  uiAcc+=dtReal; slowAcc+=dtReal;
  if(uiAcc>=0.2){ uiAcc=0; renderAttitude(); renderReadouts(); renderLadder(); renderAlarms(); renderEvents(); renderModbus(); renderTrends(); syncOperatorLight(); }
  if(slowAcc>=0.5){ slowAcc=0; if(!$('#tab-io').hidden) renderIO(); renderInspector(); checkProgress(); }
  requestAnimationFrame(frame);
}
let lastSig='';
function syncOperatorLight(){
  const sig=[S.mode,S.cfg.INTLK_HEEL,S.cfg.INTLK_BWTS,S.reg.SP_LEVEL,S.reg.SP_HH,S.estop,JSON.stringify(S.man)].join('|');
  if(sig!==lastSig){ lastSig=sig; syncOperator(); }
}

function init(){
  loadScenario('departure');
  buildScene(); buildAttitude(); buildOperator(); buildLadder(); buildLab(); buildTrendLegends(); buildRecord(); buildQuiz();
  Labs.glossary($('#glossaryGrid'),GLOSSARY);
  showTab=Labs.tabs($('#consoleTabs'));
  $$('#consoleTabs [role=tab]').forEach(b=>b.addEventListener('click',()=>{ if(b.dataset.tab==='tab-io') renderIO(); setTimeout(renderTrends,0); }));
  $('#alarmTable').addEventListener('click',e=>{ const b=e.target.closest('[data-ack]'); if(b && hmiOnline('ACK')) ack(b.dataset.ack); });
  $('#ackAll').addEventListener('click',()=>{ if(hmiOnline('ACK')) Object.keys(S.alarms).forEach(ack); });
  $$('[data-try]').forEach(b=>b.addEventListener('click',()=>tryIt(b.dataset.try)));
  document.addEventListener('themechange',renderTrends);
  syncOperator(); select('pump');
  requestAnimationFrame(t=>{ last=t; requestAnimationFrame(frame); });
}
document.addEventListener('DOMContentLoaded',init);
})();
