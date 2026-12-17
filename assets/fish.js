/* Fish Processing Line Lab — line model, PLC, HMI, alarms, faults, attacks, UI */
(function(){
'use strict';
const $=(s,r=document)=>r.querySelector(s);
const $$=(s,r=document)=>[...r.querySelectorAll(s)];
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const esc=s=>Labs.esc(s);
const NS='http://www.w3.org/2000/svg';

/* =========================================================
   Line geometry and plant data
   ========================================================= */
const V100=70;              // belt speed px/s at 100 %
const BY=298;               // fish centre line on the belt
const X={pe201:354, wt:398, dv:452, hgIn:486, hgOut:606, md:684, rj:745, fzIn:794, fzOut:998, tt502:1012, end:1026};
const RJ_DIST=X.rj-X.md, RJ_WIN=[737,754];
const P0=[208,392], P1=[330,BY];
const L1=Math.hypot(P1[0]-P0[0],P1[1]-P0[1]);
const ELEV_A=Math.atan2(P1[1]-P0[1],P1[0]-P0[0])*180/Math.PI;
function posAt(s){
  if(s<L1){ const f=s/L1; return {x:P0[0]+(P1[0]-P0[0])*f, y:P0[1]+(P1[1]-P0[1])*f, a:ELEV_A}; }
  return {x:P1[0]+(s-L1), y:BY, a:0};
}
const GAP=30, TAU=3.3, CORE_SAFE=-18, OFFGRADE=0.6, AIR_OK=4.5;
const HMI_IP='192.168.20.20', PLC_IP='192.168.20.10', MES_IP='192.168.20.40';

const SP={
  SPEED:{hr:40001, def:80, min:40, max:100, unit:'%', desc:'Line speed'},
  SP_MIN_WT:{hr:40002, def:0.6, min:0.4, max:1.0, unit:'kg', desc:'Undersize limit: lighter fish go to fishmeal'},
  SP_CORE:{hr:40003, def:-18, min:-25, max:-15, unit:'°C', desc:'Core-temperature critical limit (freezing CCP)'},
  SP_AIR:{hr:40004, def:-35, min:-40, max:-28, unit:'°C', desc:'Freezer air setpoint'},
  SP_CASE:{hr:40005, def:10, min:5, max:20, unit:'kg', desc:'Carton fill weight'},
};
const FAULTS=[
  {id:'F1', name:'Metal detector sensitivity drift', desc:'MD-401 misses most metal. Only a test piece will show it.'},
  {id:'F2', name:'Reject air pressure low', desc:'Compressed-air supply to RJ-401 drops below what it needs.'},
  {id:'F3', name:'Check-weigher load cell drift', desc:'WT-201 reads 0.25 kg heavy.'},
  {id:'F4', name:'Guard switch ZS-301 failed closed', desc:'The switch always reports "door closed", even when it is open.'},
  {id:'F5', name:'Freezer compressor capacity loss', desc:'Low ammonia charge: the tunnel cannot get colder than about −23 °C.'},
  {id:'F6', name:'Ammonia leak at compressor C-501', desc:'A valve packing leaks NH₃ into the factory deck while C-501 runs.'},
  {id:'F7', name:'CV-401 encoder slip', desc:'The encoder wheel slips on the belt, so tracked distance falls behind real distance.'},
];
const ATTACKS=[
  {id:'A1', name:'Spoil the cold chain', desc:'FC06 writes SP_AIR = −20 °C and SP_CORE = 0 °C. The freezer warms and the core check never complains.', persist:false},
  {id:'A2', name:'Disable the metal reject', desc:'FC05 writes MD_REJECT_EN = 0. Metal is detected but never rejected.', persist:false},
  {id:'A3', name:'Spoof the HMI (man-in-the-middle)', desc:'ARP poisoning between HMI and PLC-1 freezes freezer temperatures and ammonia on the HMI.', persist:true},
  {id:'A4', name:'Flood Modbus/TCP (denial of service)', desc:'Thousands of FC03 reads per second. The HMI times out and cannot send commands.', persist:true},
  {id:'A5', name:'Malicious PLC program download', desc:'New logic ignores the guard switch and the ammonia high-high trip.', persist:false},
  {id:'A6', name:'Ransomware on the production server', desc:'Encrypts the Level 3 traceability server. The labeller gets no lot codes and packing stops.', persist:false},
];
const MYSTERY_POOL=['F1','F2','F3','F4','F5','F6','F7','A1','A2','A3','A5'];
const DEFENSES=[
  {id:'seg',    name:'Network segmentation', desc:'Firewall blocks the business and crew network from routing to OT.'},
  {id:'allow',  name:'Modbus allowlist', desc:'Only the HMI and the engineering workstation may talk to PLC-1.'},
  {id:'range',  name:'PLC range checks and write-protected CCP config', desc:'Rejects out-of-range setpoints and network writes to CCP settings.'},
  {id:'key',    name:'PLC key switch in RUN', desc:'Program downloads are refused unless the key is turned to PROG.'},
  {id:'ids',    name:'OT intrusion detection (IDS)', desc:'Alarms on unknown hosts, downloads, floods and abnormal writes it can see.'},
  {id:'nh3hw',  name:'Hardwired NH₃ detector and vent', desc:'Independent panel starts FAN-502 at 150 ppm, without the PLC.'},
  {id:'backup', name:'Offline, tested server backups', desc:'The production server can be rebuilt quickly from a clean backup.'},
];
const ORIGINS={
  crew:{ip:'10.20.0.66', name:'crew Wi-Fi laptop'},
  vendor:{ip:'192.168.20.99', name:'vendor remote session'},
  hmi:{ip:HMI_IP, name:'compromised factory HMI'},
};

/* =========================================================
   State
   ========================================================= */
let S;
function freshState(keep){
  return {
    t:0, speed:keep?keep.speed:1, labels:keep?keep.labels:true, xray:keep?keep.xray:false,
    estop:false, pb:{start:false,stop:false,reset:false}, pbT:{start:-9,stop:-9,reset:-9},
    reg:Object.fromEntries(Object.entries(SP).map(([k,d])=>[k,d.def])),
    cfg:{MD_REJECT:true, FREEZE:true},
    fish:[], nextId:1, stock:400, rswT:1.0, lineSp:0, v:0, slow:1, goodStreak:0, encoder:0,
    guardOpen:false, air:-35, ppm:0, hwFan:false, airP:6.0,
    rejects:[], kick:null, puffT:-9, wand:false, dvT:-9, wtT:-9, coreT:-9, mdT:-9, pe201T:-9, pe402T:-9,
    lastW:null, lastCore:null,
    carton:{w:0,n:0,metal:0,under:0,off:0}, cartonOut:null, lotSeq:1, stampT:-9,
    mes:{up:true, restoreT:null}, fallback:false,
    plc:{run:false, trip:null, logicMod:false, out:{conv:false,infeed:false,hg:false,comp:true,fan:false}, rejFailT:-99, mdFailT:-99, underT:-99, slowActive:false, nh3Trip:false},
    L:{},
    tot:{good:0, cartons:0, meal:0, qa:0, unsafe:0, metalShipped:0, underShipped:0, offShipped:0, exposure:0, maxPpm:0, trips:0, fallbackCartons:0},
    packedT:[], rejT:[],
    faults:{}, mystery:null,
    attack:{A3:null, A4:null, mitm:null, dos:false},
    defense:(keep&&keep.defense)||{seg:false, allow:false, range:false, key:false, ids:false, nh3hw:false, backup:false},
    origin:(keep&&keep.origin)||'crew',
    idsT:-99, idsMsg:'',
    alarms:{}, events:[], modbus:[], flags:{},
    hist:[], histAcc:0, hmi:null, hmiAcc:0, hmiStale:false,
    dirty:{events:true, modbus:true, alarms:true},
  };
}
const fault=id=>!!S.faults[id] || S.mystery===id;
function clock(t){ const m=Math.floor(6*60+t); return String(Math.floor(m/60)%24).padStart(2,'0')+':'+String(m%60).padStart(2,'0'); }
function event(kind,msg){ S.events.unshift({t:S.t,kind,msg}); if(S.events.length>300) S.events.length=300; S.dirty.events=true; }
function logModbus(src,fn,tgt,val,result,cls){ S.modbus.unshift({t:S.t,src,fn,tgt,val,result,cls}); if(S.modbus.length>200) S.modbus.length=200; S.dirty.modbus=true; }
function lotCode(){ return `LOT ${String(351).padStart(3,'0')}-${String(S.lotSeq).padStart(3,'0')}`; }

function resetLine(){
  const keep=S? {speed:S.speed, labels:S.labels, xray:S.xray, defense:{...S.defense}, origin:S.origin} : null;
  S=freshState(keep);
  if(fishEls) { fishEls.forEach(el=>el.remove()); fishEls.clear(); }
  event('OPER','Line reset: tank T-101 holds 400 fish, freezer at −35 °C');
  hmiPoll(sensors(),true);
  if(typeof syncOperator==='function') syncOperator();
}

/* =========================================================
   Alarms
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
    a.active=false; S.dirty.alarms=true; event('RTN',`${id} returned to normal`);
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
   Sensors, PLC
   ========================================================= */
function sensors(){
  return { zs301: fault('F4') ? true : !S.guardOpen, air:S.air, core:S.lastCore, ppm:S.ppm, airP:S.airP,
    w:S.lastW, stock:S.stock, lineSp:S.lineSp };
}
function trip(code,text){
  const P=S.plc; if(P.trip) return;
  P.trip={code,text,t:S.t}; P.run=false; S.tot.trips++; S.flags['trip:'+code]=true;
  event('TRIP',`Line tripped: ${text}`);
}
function tryReset(I){
  const P=S.plc; if(!P.trip) return;
  if(S.estop){ event('PLC','RESET refused: E-stop still pressed'); return; }
  if(P.trip.code==='GUARD' && !I.zs301){ event('PLC','RESET refused: guard door still open'); return; }
  if(P.trip.code==='NH3' && I.ppm>=25){ event('PLC',`RESET refused: ammonia still ${fx(I.ppm,0)} ppm`); return; }
  event('PLC',`Trip reset: ${P.trip.text}`);
  P.trip=null; P.nh3Trip=false;
}
function plcScan(dt,I){
  const P=S.plc, R=S.reg, C=S.cfg, L={};
  if(S.pb.reset) tryReset(I);
  if(S.estop) trip('ESTOP','Emergency stop pressed');
  L.estop=S.estop; L.zs301=I.zs301;
  L.nh3hh=I.ppm>=150;
  if(L.nh3hh && !P.logicMod){ P.nh3Trip=true; trip('NH3','Ammonia high-high: C-501 isolated, FAN-502 on'); }
  if(P.run && !L.zs301 && !P.logicMod) trip('GUARD','H&G guard door opened while running');
  L.trip=!!P.trip; L.nh3Trip=P.nh3Trip;
  L.fzReady=I.air<=R.SP_AIR+6;
  L.guardOk=L.zs301 || P.logicMod;
  L.permit=!L.estop && !L.trip && L.guardOk && !(L.nh3hh && !P.logicMod);
  L.startPb=S.t-S.pbT.start<0.6; L.stopPb=S.t-S.pbT.stop<0.6; L.resetPb=S.t-S.pbT.reset<0.6;
  if(S.pb.start){
    if(!L.permit) event('PLC',`START refused: ${S.estop?'E-stop pressed':P.trip?'trip active, press RESET':!L.guardOk?'guard door open':'ammonia high-high'}`);
    else if(!L.fzReady) event('PLC',`START refused: freezer not ready (TT-501 ${fx(I.air)} °C, needs ≤ ${R.SP_AIR+6} °C)`);
    else if(!P.run){ P.run=true; event('PLC','Line started'); }
  }
  if(S.pb.stop && P.run){ P.run=false; event('PLC','Line stopped by operator'); }
  if(!L.permit) P.run=false;
  L.run=P.run; L.startReady=L.startPb&&L.fzReady;
  L.lotMes=S.mes.up; L.fallback=S.fallback; L.lotOk=L.lotMes||L.fallback;
  L.packerReady=L.lotOk || S.carton.w<R.SP_CASE;
  L.conv=L.run && L.packerReady;
  L.stock=S.stock>0; L.infeed=L.conv&&L.stock;
  L.hg=L.run && L.guardOk;
  L.wtLow=S.lastW!=null && S.lastW<R.SP_MIN_WT && S.t-S.wtT<0.8;
  L.mdDet=S.t-S.mdT<0.5; L.mdEn=C.MD_REJECT; L.push=L.mdDet&&L.mdEn;
  L.kick=!!S.kick && S.t-S.kick.t<0.3;
  L.rejConf=!!S.kick && S.kick.conf;
  L.rejTon=S.t-P.rejFailT<8;
  L.coreHigh=S.lastCore!=null && S.lastCore>R.SP_CORE && S.t-S.coreT<1.5;
  L.freezeEn=C.FREEZE; L.slow=P.slowActive;
  L.comp=!L.estop && !(P.nh3Trip && !P.logicMod);
  L.fan=P.nh3Trip && !P.logicMod;
  P.out={conv:L.conv, infeed:L.infeed, hg:L.hg, comp:L.comp, fan:L.fan};
  S.L=L;
  S.pb.start=S.pb.stop=S.pb.reset=false;
}
/* the PLC's freezing CCP, evaluated each time TT-502 reads a fish */
function plcCore(core){
  const P=S.plc, R=S.reg;
  if(!S.cfg.FREEZE){ S.slow=1; P.slowActive=false; if(core>R.SP_CORE) P.underT=S.t; return; }
  if(core>R.SP_CORE){
    P.underT=S.t; S.goodStreak=0;
    if(S.slow>0.5){ S.slow=Math.max(0.5,S.slow-0.1); }
    if(!P.slowActive) event('PLC',`TT-502 ${fx(core)} °C above SP_CORE ${R.SP_CORE} °C: auto-slow engaged`);
    P.slowActive=true; S.flags.autoslow=true;
  } else if(core<R.SP_CORE-2 && P.slowActive){
    if(++S.goodStreak>=6){ S.goodStreak=0; S.slow=Math.min(1,S.slow+0.05); if(S.slow>=1){ P.slowActive=false; event('PLC','Core temperatures recovered: auto-slow released'); } }
  }
}

/* =========================================================
   Line physics: fish, conveyors, freezer, ammonia
   ========================================================= */
function rnd(m,sd){ let u=0,v=0; while(!u) u=Math.random(); while(!v) v=Math.random(); return m+sd*Math.sqrt(-2*Math.log(u))*Math.cos(2*Math.PI*v); }
function spawn(){
  S.stock--;
  S.fish.push({id:S.nextId++, s:0, st:'line', w:clamp(rnd(1.0,0.28),0.3,2.0), metal:Math.random()<1/40, test:false,
    headed:false, core:S.rswT, divert:false, x:P0[0], y:P0[1], a:ELEV_A});
}
function physics(dt){
  const P=S.plc, out=P.out, R=S.reg;
  if(!S.cfg.FREEZE){ S.slow=1; P.slowActive=false; }
  const target=out.conv? R.SPEED/100*S.slow : 0;
  S.lineSp+=(target-S.lineSp)*Math.min(1,dt*5); if(S.lineSp<0.002) S.lineSp=0;
  const v=V100*S.lineSp; S.v=v;
  S.encoder+=v*dt*(fault('F7')?0.65:1);

  if(out.infeed && S.stock>0){
    const minS=S.fish.reduce((m,f)=>f.st==='line'? Math.min(m,f.s):m, Infinity);
    if(minS>=GAP) spawn();
  }
  // move fish on the line and fire station events
  S.fish.forEach(f=>{
    if(f.st==='line'){
      const x0=f.x;
      f.s+=v*dt; const p=posAt(f.s); f.x=p.x; f.y=p.y; f.a=p.a;
      const cross=x=>x0<x && f.x>=x;
      if(cross(X.pe201)){ S.pe201T=S.t; if(S.wand){ S.wand=false; f.test=true; f.metal=true; event('HACCP','MD test piece placed on a fish at PE-201'); } }
      if(cross(X.wt)){ const m=f.w+(fault('F3')?0.25:0)+rnd(0,0.01); S.lastW=m; S.wtT=S.t; f.divert=m<R.SP_MIN_WT; }
      if(cross(X.dv) && f.divert){ S.dvT=S.t; fall(f,'meal'); }
      if(cross(X.hgOut)){ f.headed=true; }
      if(cross(X.md) && f.metal){
        const det= !fault('F1') || Math.random()<0.15;
        if(det){
          S.mdT=S.t;
          if(S.cfg.MD_REJECT) S.rejects.push({d0:S.encoder});
          else event('PLC','MD-401 detected metal, but MD_REJECT_EN = 0: no reject');
        }
      }
      if(cross(X.fzIn) && f.test){
        f.st='gone'; P.mdFailT=S.t; S.flags['md-test-fail']=true;
        event('HACCP','MD verification FAILED: test piece reached the freezer. Hold all cartons since the last passed check.');
      }
      if(cross(X.tt502)){ const c=f.core+rnd(0,0.3); S.lastCore=c; S.coreT=S.t; plcCore(c); }
      if(f.x>=X.end && f.st==='line'){ fall(f,'carton'); }
    }
    if(f.x>=X.fzIn && f.x<=X.fzOut && f.st!=='gone') f.core+=(S.air-f.core)*dt/TAU;
  });
  // reject tracking (shift register on encoder distance)
  S.rejects=S.rejects.filter(r=>{
    if(S.encoder-r.d0>=RJ_DIST){
      S.kick={t:S.t, conf:false, checked:false}; S.puffT=S.t;
      if(S.airP>=AIR_OK){
        S.fish.forEach(f=>{ if(f.st==='line' && f.x>=RJ_WIN[0] && f.x<=RJ_WIN[1]) fall(f,'qa'); });
      }
      return false;
    }
    return true;
  });
  if(S.kick && !S.kick.conf && !S.kick.checked && S.t-S.kick.t>1.2){
    S.kick.checked=true; P.rejFailT=S.t;
    event('PLC','RJ-401 fired but PE-402 saw nothing land in the QA bin: reject NOT confirmed');
  }
  // falling fish
  S.fish.forEach(f=>{
    if(f.st!=='fall') return;
    f.vy+=900*dt; f.x+=f.vx*dt; f.y+=f.vy*dt; f.a+=f.spin*dt;
    if(f.y>=f.ty){ land(f); f.st='gone'; }
  });
  S.fish=S.fish.filter(f=>f.st!=='gone');
  // guard exposure
  if(out.hg && S.guardOpen){
    S.tot.exposure+=dt;
    if(!S.flags['guard-exposure']){ S.flags['guard-exposure']=true; event('FIELD','DANGER: H&G blades running with the guard door open'); }
  }
  // freezer air, compressor
  const comp=out.comp;
  const tgt= comp? Math.max(R.SP_AIR, fault('F5')? -23 : -42) : -4;
  S.air+=(tgt-S.air)*dt/(comp?4:9);
  // reject air pressure
  S.airP+=((fault('F2')?3.2:6.0)-S.airP)*Math.min(1,dt*2);
  // ammonia
  if(fault('F6')) S.ppm+=(comp? 9 : 0.6)*dt;
  if(S.defense.nh3hw){ if(S.ppm>=150 && !S.hwFan){ S.hwFan=true; event('FIELD','Hardwired NH₃ panel: FAN-502 started independently of PLC-1'); } if(S.ppm<10) S.hwFan=false; }
  else S.hwFan=false;
  const fanOn=out.fan||S.hwFan;
  S.ppm-=S.ppm*(fanOn?0.4:0.02)*dt; if(S.ppm<0.05) S.ppm=0;
  S.tot.maxPpm=Math.max(S.tot.maxPpm,S.ppm);
  // carton out animation
  if(S.cartonOut && S.t-S.cartonOut.t>1.6) S.cartonOut=null;
  // production server restore
  if(S.mes.restoreT!=null && S.t>=S.mes.restoreT){ S.mes.up=true; S.mes.restoreT=null; event('OPER','Production server rebuilt from offline backup: lot codes available'); }
}
function fall(f,dest){
  f.st='fall'; f.dest=dest; f.vy=dest==='carton'? -40 : -60; f.spin=dest==='carton'? 60 : (Math.random()*240-120);
  if(dest==='meal'){ f.vx=-25; f.ty=402; S.tot.meal++; S.rejT.push(S.t); }
  if(dest==='qa'){ f.vx=30; f.ty=398; }
  if(dest==='carton'){ f.vx=55; f.ty=362-Math.min(28,S.carton.w/S.reg.SP_CASE*28); }
}
function land(f){
  if(f.dest==='qa'){
    S.pe402T=S.t; S.tot.qa++; S.rejT.push(S.t);
    if(S.kick && S.t-S.kick.t<1.2) S.kick.conf=true;
    if(f.test){ S.flags['md-test-pass']=true; event('HACCP','MD verification PASSED: test piece rejected and confirmed by PE-402'); }
  }
  if(f.dest==='carton'){
    const c=S.carton, pw=f.w*0.65;
    c.w+=pw; c.n++; S.packedT.push(S.t);
    if(f.metal && !f.test) c.metal++;
    if(f.core>CORE_SAFE) c.under++;
    if(f.w<OFFGRADE) c.off++;
    packCheck();
  }
}
function packCheck(){
  const c=S.carton;
  if(c.w<S.reg.SP_CASE) return;
  if(!(S.mes.up||S.fallback)) return;     // carton waits for a label
  const lot=lotCode();
  const bad=c.metal+c.under;
  S.tot.cartons++; S.tot.good+=c.n-bad; S.tot.unsafe+=bad; S.tot.metalShipped+=c.metal; S.tot.underShipped+=c.under; S.tot.offShipped+=c.off;
  if(!S.mes.up){ S.tot.fallbackCartons++; S.flags['fallback-labels']=true; }
  event('HACCP',`${lot}: ${c.n} fish, ${fx(c.w,1)} kg to the hold${S.mes.up?'':' · pre-printed fallback label, logged by hand'}`);
  S.lotSeq++; S.stampT=S.t;
  S.cartonOut={t:S.t, lot, fill:1};
  S.carton={w:0,n:0,metal:0,under:0,off:0};
}

/* =========================================================
   Alarms
   ========================================================= */
function evalAlarms(I){
  const R=S.reg, P=S.plc;
  setAlarm('XA-001', S.estop, 'Emergency stop pressed', 1);
  setAlarm('XA-002', !!P.trip, P.trip?`Line trip: ${P.trip.text}`:'Line trip', 1);
  setAlarm('ZA-301', !I.zs301, 'H&G guard door open', 1);
  setAlarm('LAL-101', S.stock<30, 'RSW tank T-101 nearly empty', 3);
  setAlarm('XA-401', S.t-S.mdT<3, 'MD-401 metal detected', 3);
  setAlarm('XA-402', S.t-P.rejFailT<8, 'Reject not confirmed by PE-402', 1);
  setAlarm('PAL-401', I.airP<AIR_OK, 'Reject air pressure low', 2);
  setAlarm('XA-403', S.t-P.mdFailT<20, 'Metal detector verification FAILED', 1);
  setAlarm('TAH-501', I.air>R.SP_AIR+5, 'Freezer air temperature high', 2);
  setAlarm('TAH-502', S.t-P.underT<5, 'Under-frozen product at freezer exit', 1);
  setAlarm('AAH-501', I.ppm>=25, 'Ammonia high', 2);
  setAlarm('AAHH-501', I.ppm>=150, 'Ammonia high-high', 1);
  setAlarm('AH-HW', S.defense.nh3hw && S.hwFan, 'Hardwired NH₃ panel: vent running', 1);
  setAlarm('XA-601', !S.mes.up && !S.fallback, 'Labeller: no lot code from production server', 2);
  setAlarm('XA-BYP', !S.cfg.MD_REJECT || !S.cfg.FREEZE, 'CCP control bypassed', 2);
  setAlarm('XA-PROG', P.logicMod, 'PLC-1 program checksum changed', 1);
  setAlarm('XA-IDS', S.defense.ids && S.t-S.idsT<15, `IDS: ${S.idsMsg}`, 1);
  setAlarm('XA-COMM', S.attack.dos, 'HMI ↔ PLC-1 communication timeout', 1);
}

/* =========================================================
   HMI, historian
   ========================================================= */
function rate(arr,win){ const t0=S.t-win; while(arr.length && arr[0]<t0) arr.shift(); return arr.length*60/win; }
function hmiPoll(I,force){
  if(S.attack.dos && !force){ S.hmiStale=true; return; }
  S.hmiStale=false;
  const m=S.attack.mitm;
  S.hmi={run:S.plc.run, trip:S.plc.trip, conv:S.plc.out.conv, rate:rate(S.packedT,15), rej:rate(S.rejT,15),
    good:S.tot.good, cartons:S.tot.cartons, meal:S.tot.meal, qa:S.tot.qa, w:I.w,
    air: m? m.air : I.air, core: m? m.core : I.core, ppm: m? m.ppm : I.ppm, airP:I.airP, stock:I.stock, sp:I.lineSp*100, slow:S.plc.slowActive};
}
function sample(){
  const h=S.hmi; if(!h) return;
  S.hist.push({t:S.t, air:h.air, core:h.core, rate:h.rate, rej:h.rej, ppm:h.ppm});
  while(S.hist.length && S.t-S.hist[0].t>120) S.hist.shift();
}

/* =========================================================
   Faults
   ========================================================= */
function setFault(id,on){
  const f=FAULTS.find(x=>x.id===id);
  if(on && !S.faults[id]){ S.faults[id]=true; event('FIELD',`Fault injected: ${f.name}`); }
  else if(!on && S.faults[id]){ delete S.faults[id]; event('FIELD',`Fault cleared: ${f.name}`); }
}

/* =========================================================
   Cyber
   ========================================================= */
function inRange(reg,val){ const d=SP[reg]; return !d || (val>=d.min && val<=d.max); }
function sendFrame(fr,opt){
  opt=opt||{}; const insider=!!opt.insider;
  const src=insider? '192.168.20.99' : ORIGINS[S.origin].ip;
  const kind=fr.kind||'write'; let block=null;
  if(!insider){
    const D=S.defense;
    if(S.origin==='crew' && D.seg) block='Firewall: business → OT denied';
    else if(S.origin!=='hmi' && D.allow && kind!=='mitm' && kind!=='ransom') block='Allowlist: host may not reach PLC-1';
    else if(kind==='prog' && D.key) block='Key switch in RUN: download refused';
    else if(D.range && fr.fc==='FC06' && !inRange(fr.tgt,fr.val)) block='Range check: exception 03 (illegal value)';
    else if(D.range && fr.safety) block='CCP config write-protected: exception 01';
    const reachedOT=!(S.origin==='crew' && D.seg);
    const stealthy=S.origin==='hmi' && (kind==='mitm' || (fr.fc==='FC06' && inRange(fr.tgt,fr.val)));
    if(D.ids && reachedOT && !stealthy){
      S.idsT=S.t;
      S.idsMsg= kind==='prog'?`program download from ${src}` : kind==='dos'?`Modbus flood from ${src}` : kind==='mitm'?`ARP spoofing detected (${src})` :
        kind==='ransom'?`SMB mass-encryption from ${src}` : `${fr.fc} write to ${fr.tgt} from ${src}`;
    }
  }
  if(!insider && opt.log!==false) logModbus(src,fr.fc,fr.tgt,fr.val, block?'BLOCKED · '+block:'ACCEPTED', block?'block':'ok');
  if(block){ S.flags['attack-blocked']=true; return false; }
  if(!insider && (kind==='write'||kind==='prog')) S.flags['attack-landed']=true;
  return true;
}
function launchAttack(id,insider){
  const a=ATTACKS.find(x=>x.id===id);
  if(!insider) event('CYBER',`Attack from ${ORIGINS[S.origin].name} (${ORIGINS[S.origin].ip}): ${a.name}`);
  if(id==='A1'){ [{fc:'FC06',tgt:'SP_AIR',val:-20},{fc:'FC06',tgt:'SP_CORE',val:0}].forEach(fr=>{ if(sendFrame(fr,{insider})) S.reg[fr.tgt]=fr.val; }); syncOperator(); }
  if(id==='A2'){ if(sendFrame({fc:'FC05',tgt:'MD_REJECT_EN',val:0,safety:true},{insider})) S.cfg.MD_REJECT=false; syncOperator(); }
  if(id==='A3'){ S.attack.A3={insider}; const ok=sendFrame({kind:'mitm',fc:'ARP',tgt:'HMI ↔ PLC-1',val:'gratuitous ARP'},{insider});
    S.attack.mitm= ok&&S.hmi? {air:S.hmi.air, core:S.hmi.core, ppm:S.hmi.ppm} : null; }
  if(id==='A4'){ S.attack.A4={insider}; S.attack.dos=sendFrame({kind:'dos',fc:'FC03 ×4000/s',tgt:'40001–40005',val:'read flood'},{insider}); }
  if(id==='A5'){ if(sendFrame({kind:'prog',fc:'Prog. download',tgt:'PLC-1 program',val:'line1_v2.4 → v2.4-x'},{insider})) S.plc.logicMod=true; }
  if(id==='A6'){
    if(sendFrame({kind:'ransom',fc:'SMB',tgt:`PROD-SRV ${MES_IP}`,val:'encrypt *.db, *.lbl'},{insider})){
      S.mes.up=false; S.mes.restoreT=null; event('CYBER','Production server PROD-SRV encrypted: ransom note on console, lot codes unavailable');
    }
  }
  renderLab();
}
function stopAttack(id){
  if(id==='A3'){ S.attack.A3=null; S.attack.mitm=null; }
  if(id==='A4'){ S.attack.A4=null; S.attack.dos=false; }
}
function reevaluateAttacks(){
  const a3=S.attack.A3;
  if(a3 && !a3.insider){ const ok=sendFrame({kind:'mitm',fc:'ARP',tgt:'HMI ↔ PLC-1',val:'gratuitous ARP'});
    if(!ok) S.attack.mitm=null; else if(!S.attack.mitm && S.hmi) S.attack.mitm={air:S.hmi.air, core:S.hmi.core, ppm:S.hmi.ppm}; }
  const a4=S.attack.A4;
  if(a4 && !a4.insider) S.attack.dos=sendFrame({kind:'dos',fc:'FC03 ×4000/s',tgt:'40001–40005',val:'read flood'});
}
function restoreBackup(){
  S.reg=Object.fromEntries(Object.entries(SP).map(([k,d])=>[k,d.def]));
  S.cfg={MD_REJECT:true, FREEZE:true}; S.plc.logicMod=false; S.flags.restored=true;
  event('OPER','PLC-1 restored from known-good backup line1_v2.4 (program, setpoints and CCP config)');
  syncOperator();
}
function restoreMes(){
  if(S.mes.up){ event('OPER','Production server is already running'); return; }
  if(!S.defense.backup){ event('OPER','No clean offline backup of PROD-SRV: rebuild from scratch will take days. Keep packing on fallback labels.'); return; }
  if(S.mes.restoreT==null){ S.mes.restoreT=S.t+8; event('OPER','Rebuilding PROD-SRV from offline backup…'); }
}

/* =========================================================
   Tick
   ========================================================= */
function tick(dt){
  S.t+=dt;
  const I=sensors();
  plcScan(dt,I);
  physics(dt);
  const I2=sensors();
  evalAlarms(I2);
  S.hmiAcc+=dt; if(S.hmiAcc>=0.5){ S.hmiAcc=0; hmiPoll(I2); }
  S.histAcc+=dt; if(S.histAcc>=0.5){ S.histAcc=0; sample(); }
}
function hmiOnline(what){ if(S.attack.dos){ event('HMI',`Command failed (${what}): no response from PLC-1`); return false; } return true; }
function hmiWrite(reg,val){
  if(!hmiOnline(reg)){ syncOperator(); return; }
  const d=SP[reg]; val=clamp(Number(val),d.min,d.max);
  S.reg[reg]=val; logModbus(HMI_IP,'FC06',reg,val,'OK · HMI write','legit');
}
function pressPb(w){ if(!hmiOnline(w.toUpperCase())) return; S.pb[w]=true; S.pbT[w]=S.t; logModbus(HMI_IP,'FC05',w.toUpperCase()+'_PB',1,'OK · HMI write','legit'); }

/* =========================================================
   Scene
   ========================================================= */
const R={};
let fishEls=null;
function tag(x,y,t){ return `<text class="fl-tag tl" x="${x}" y="${y}">${t}</text>`; }
function disp(id,x,y,w,txt){ return `<rect class="fl-disp" x="${x}" y="${y}" width="${w}" height="18" rx="3"/><text class="fl-dtxt" id="${id}" x="${x+w/2}" y="${y+9.5}">${txt}</text>`; }
function buildScene(){
  const svg=$('#scene');
  const ribs=[...Array(11)].map((_,i)=>`<rect class="fl-rib" x="${70+i*110}" y="0" width="7" height="430"/>`).join('');
  const legs=[345,470,640,770,1018].map(x=>`<rect x="${x}" y="321" width="7" height="109" fill="url(#gSteelH)"/><rect x="${x-4}" y="424" width="15" height="6" fill="#59656f"/>`).join('');
  const tankFish=[[156,318],[196,330],[228,314],[170,348],[214,356],[150,378],[236,382],[190,392],[164,404],[222,404],[200,370],[176,330]]
    .map(([x,y],i)=>`<g class="tank-fish" id="tf${i}" transform="translate(${x} ${y}) rotate(${(i*37)%50-25}) scale(.9)"><path d="M11,0 C7,-5.5 -5,-5.5 -8,-1.2 L-13,-5 L-12,0 L-13,5 L-8,1.2 C-5,5.5 7,5.5 11,0 Z"/></g>`).join('');
  const fz=`M790,196 h212 v134 h-212 Z M800,277 h192 v34 h-192 Z`;
  svg.innerHTML=`
  <defs>
    <linearGradient id="gSteel" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f1f4f6"/><stop offset=".55" stop-color="#c4cdd5"/><stop offset="1" stop-color="#8f9ba7"/></linearGradient>
    <linearGradient id="gSteelH" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#9aa6b1"/><stop offset=".45" stop-color="#e9eef2"/><stop offset="1" stop-color="#8a96a2"/></linearGradient>
    <linearGradient id="gDark" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5f6c78"/><stop offset="1" stop-color="#2c353e"/></linearGradient>
    <linearGradient id="gCab" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#b9c3cc"/><stop offset=".5" stop-color="#e2e7eb"/><stop offset="1" stop-color="#a8b3bd"/></linearGradient>
    <linearGradient id="gWater" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6cc0dc"/><stop offset="1" stop-color="#1c5a78"/></linearGradient>
    <linearGradient id="gFish" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#7d93a4"/><stop offset=".45" stop-color="#c9d6df"/><stop offset="1" stop-color="#eef3f6"/></linearGradient>
    <linearGradient id="gFrozen" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#cfe9f4"/><stop offset="1" stop-color="#ffffff"/></linearGradient>
    <linearGradient id="gFz" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f6f9fb"/><stop offset="1" stop-color="#ccd6de"/></linearGradient>
    <linearGradient id="gFrost" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff" stop-opacity=".95"/><stop offset=".5" stop-color="#d9f0fa" stop-opacity=".35"/><stop offset="1" stop-color="#ffffff" stop-opacity=".85"/></linearGradient>
    <radialGradient id="gHaze" cx=".5" cy=".7" r=".6"><stop offset="0" stop-color="#d7e85a" stop-opacity=".9"/><stop offset="1" stop-color="#d7e85a" stop-opacity="0"/></radialGradient>
    <pattern id="pDeck" width="18" height="18" patternUnits="userSpaceOnUse"><rect width="18" height="18" fill="#56626c"/><path d="M3 7l5-5M12 16l5-5" stroke="#6f7c87" stroke-width="2.2" stroke-linecap="round"/></pattern>
  </defs>
  <rect class="fl-wall" x="0" y="0" width="1200" height="430"/>${ribs}
  <rect x="0" y="22" width="1200" height="9" fill="#d9b84c"/><rect x="0" y="35" width="1200" height="7" fill="#8fa1ae"/>
  <text class="fl-name" x="150" y="18">NH₃ LIQUID ▸</text><text class="fl-name" x="650" y="18">NH₃ LIQUID ▸</text><text class="fl-name" x="400" y="52">COMPRESSED AIR · 6 bar</text>
  <rect x="0" y="56" width="1200" height="6" fill="#7a8894"/>
  <rect x="0" y="430" width="1200" height="40" fill="url(#pDeck)"/><rect x="0" y="427" width="1200" height="4" fill="#e3b341"/>

  <!-- PLC-1 cabinet, OT switch, stack light -->
  <path d="M64,170 V62" stroke="#2c6fb3" stroke-width="3"/>
  <text class="fl-name tl" x="80" y="82" text-anchor="start" style="text-anchor:start">to HMI · Level 2</text>
  <g class="dev" data-dev="SW1" tabindex="0" role="button" aria-label="OT switch SW-1">
    <rect x="18" y="170" width="92" height="22" rx="3" fill="#2a3540" stroke="#151c22"/>
    ${[...Array(8)].map((_,i)=>`<rect x="${24+i*10}" y="176" width="7" height="6" fill="#0d1318"/><circle id="swl${i}" cx="${27.5+i*10}" cy="187" r="1.6" fill="#3ddc84"/>`).join('')}
    ${tag(64,164,'SW-1')}
  </g>
  <g class="dev" data-dev="PLC" tabindex="0" role="button" aria-label="PLC-1 cabinet">
    <rect x="18" y="198" width="92" height="230" rx="4" fill="url(#gCab)" stroke="#6b7782"/>
    <rect x="26" y="208" width="76" height="96" rx="3" fill="#1b252f"/>
    ${[0,1,2,3].map(i=>`<rect x="${30+i*18}" y="214" width="14" height="84" rx="2" fill="#38444f"/><circle id="pl${i}a" cx="${37+i*18}" cy="222" r="2.4" fill="#3ddc84"/><circle id="pl${i}b" cx="${37+i*18}" cy="232" r="2.4" fill="#3ddc84"/>`).join('')}
    <line x1="64" y1="310" x2="64" y2="420" stroke="#8792a0"/><rect x="96" y="345" width="5" height="26" rx="2" fill="#56626c"/>
    ${[0,1,2,3,4].map(i=>`<rect x="30" y="${380+i*7}" width="26" height="3" fill="#8f9aa6"/>`).join('')}
    <text class="fl-onbody" x="64" y="326" style="font-size:12px">PLC-1</text>
  </g>
  <g class="dev" data-dev="STACK" tabindex="0" role="button" aria-label="Stack light">
    <rect x="117" y="152" width="3" height="46" fill="#56626c"/>
    <rect class="stack-lamp" id="slR" x="112" y="118" width="13" height="11" rx="2" fill="#5a1d1d"/>
    <rect class="stack-lamp" id="slA" x="112" y="129" width="13" height="11" rx="2" fill="#5a4a14"/>
    <rect class="stack-lamp" id="slG" x="112" y="140" width="13" height="11" rx="2" fill="#173d22"/>
  </g>

  <!-- RSW tank and elevator -->
  <g class="dev" data-dev="T101" tabindex="0" role="button" aria-label="RSW fish tank T-101">
    <path d="M130,430 L130,262 Q130,242 150,242 L242,242 Q262,242 262,262 L262,430 Z" fill="url(#gSteelH)" stroke="#6b7782"/>
    <rect x="142" y="292" width="108" height="126" rx="6" fill="url(#gWater)"/>
    ${tankFish}
    <rect x="142" y="292" width="108" height="126" rx="6" fill="none" stroke="#56636e" stroke-width="3"/>
    ${disp('dTT101',166,252,60,'+1.0 °C')}<text class="fl-onbody" id="dStock" x="196" y="285">400 fish</text>
    ${tag(196,236,'T-101 · TT-101')}
  </g>
  <g class="dev" data-dev="CV101" tabindex="0" role="button" aria-label="Infeed elevator CV-101">
    <line x1="203" y1="400" x2="333" y2="305" stroke="#2b343c" stroke-width="10" stroke-linecap="round"/>
    <line id="elevCleats" x1="203" y1="397" x2="333" y2="302" stroke="#9aa6b1" stroke-width="3" stroke-dasharray="2 12"/>
    <line x1="207" y1="408" x2="337" y2="313" stroke="url(#gSteelH)" stroke-width="5"/>
    <circle cx="333" cy="306" r="7" fill="url(#gSteel)" stroke="#56626c"/>
    <rect x="300" y="330" width="26" height="18" rx="3" fill="url(#gDark)"/><text class="fl-light" x="313" y="343" style="font-size:8px">M</text>
    ${tag(286,366,'CV-101')}
  </g>

  <!-- main belt -->
  <rect x="328" y="304" width="702" height="9" fill="#2b343c"/>
  <line id="beltTex" x1="328" y1="305.5" x2="1030" y2="305.5" stroke="#68737d" stroke-width="2" stroke-dasharray="3 10"/>
  <rect x="328" y="313" width="702" height="8" fill="url(#gSteel)"/>
  <circle cx="331" cy="309" r="5" fill="#7a8692"/><circle cx="1027" cy="309" r="5" fill="#7a8692"/>
  ${legs}
  <text class="fl-tag tl" x="374" y="350">CV-201</text>

  <!-- PE-201, WT-201, DV-201 -->
  <g class="dev" data-dev="PE201" tabindex="0" role="button" aria-label="Photo-eye PE-201">
    <rect x="352" y="270" width="4" height="34" fill="#56626c"/><rect x="345" y="259" width="18" height="11" rx="2" fill="#f2c12e" stroke="#8a6d12"/>
    <line class="beam" id="bPE201" x1="354" y1="270" x2="354" y2="304"/>${tag(354,252,'PE-201')}
  </g>
  <g class="dev" data-dev="WT201" tabindex="0" role="button" aria-label="Check-weigher WT-201">
    <rect x="368" y="313" width="62" height="12" fill="#3d4852"/><rect x="380" y="325" width="38" height="10" fill="url(#gDark)"/>
    <rect x="398" y="246" width="4" height="58" fill="#56626c"/>
    ${disp('dWT201',370,226,60,'— kg')}${tag(400,218,'WT-201')}
  </g>
  <g class="dev" data-dev="DV201" tabindex="0" role="button" aria-label="Grading gate DV-201 and fishmeal chute">
    <path d="M442,322 L476,322 L470,384 L434,384 Z" fill="url(#gSteelH)" opacity=".9"/>
    <rect x="414" y="384" width="80" height="44" rx="3" fill="#7a6040" stroke="#4e3c26"/>
    <text class="fl-light" x="454" y="404">FISHMEAL</text><text class="fl-light" x="454" y="417" style="font-size:8px;font-weight:500">to meal plant</text>
    <line id="dvFlap" x1="446" y1="314" x2="474" y2="314" stroke="#e3b341" stroke-width="4" stroke-linecap="round"/>
    ${tag(398,372,'DV-201')}
  </g>
  <g class="dev" data-dev="E401" tabindex="0" role="button" aria-label="Encoder E-401">
    <circle cx="628" cy="327" r="7" fill="url(#gSteel)" stroke="#56626c"/><line id="encSpoke" x1="628" y1="320" x2="628" y2="334" stroke="#2b343c" stroke-width="2"/>
    ${tag(640,350,'E-401')}
  </g>

  <!-- QA bin + PE-402, compressor, AT-501, vent fan, packer -->
  <g class="dev" data-dev="PE402" tabindex="0" role="button" aria-label="QA reject bin and confirm eye PE-402">
    <rect x="728" y="368" width="66" height="60" rx="3" fill="#b03a2e" stroke="#6e1f17"/>
    <text class="fl-light" x="761" y="392">QA</text><text class="fl-light" x="761" y="405" style="font-size:8px">REJECT</text>
    <rect x="720" y="358" width="10" height="9" rx="1" fill="#f2c12e" stroke="#8a6d12"/><rect x="792" y="358" width="6" height="9" fill="#56626c"/>
    <line class="beam" id="bPE402" x1="730" y1="362" x2="793" y2="362"/>${tag(724,352,'PE-402')}
  </g>
  <g class="dev" data-dev="C501" tabindex="0" role="button" aria-label="Ammonia compressor C-501">
    <path d="M872,330 V378" stroke="#d9b84c" stroke-width="5"/><path d="M900,330 V378" stroke="#8fa1ae" stroke-width="4" fill="none"/>
    <rect x="806" y="372" width="48" height="52" rx="4" fill="url(#gDark)"/>${[0,1,2,3,4].map(i=>`<rect x="812" y="${380+i*8}" width="36" height="3" fill="#7a8692"/>`).join('')}
    <rect x="854" y="378" width="62" height="40" rx="8" fill="url(#gSteel)" stroke="#6b7782"/>
    <circle id="compLed" cx="862" cy="386" r="3" fill="#3ddc84"/>${tag(830,366,'C-501')}
  </g>
  <g class="dev" data-dev="AT501" tabindex="0" role="button" aria-label="Ammonia detector AT-501">
    <rect x="946" y="388" width="4" height="40" fill="#56626c"/><rect x="934" y="366" width="28" height="24" rx="3" fill="#f3f5f7" stroke="#6b7782"/>
    <circle id="atLed" cx="948" cy="378" r="4" fill="#3ddc84"/>${disp('dAT501',922,344,52,'0 ppm')}${tag(948,338,'AT-501')}
  </g>
  <g class="dev" data-dev="FAN502" tabindex="0" role="button" aria-label="Emergency vent fan FAN-502">
    <rect x="1074" y="62" width="20" height="34" fill="#8fa1ae"/>
    <circle cx="1084" cy="118" r="24" fill="url(#gDark)" stroke="#2b343c"/>
    <g id="vfan">${[0,1,2,3].map(i=>`<path d="M1084,118 L1084,99 Q1093,104 1088,118 Z" fill="#c4cdd5" transform="rotate(${i*90} 1084 118)"/>`).join('')}</g>
    <circle cx="1084" cy="118" r="4" fill="#2b343c"/>${tag(1084,156,'FAN-502')}<text class="fl-name tl" x="1084" y="168">emergency vent</text>
  </g>
  <g class="dev" data-dev="WT601" tabindex="0" role="button" aria-label="Carton scale WT-601">
    <rect x="1036" y="386" width="82" height="8" rx="2" fill="url(#gSteel)" stroke="#6b7782"/><rect x="1072" y="394" width="8" height="34" fill="#56626c"/>
    <g id="carton"><rect x="1044" y="334" width="66" height="52" fill="#c9a26a" stroke="#8a6a3a"/>
      <rect id="cartonFill" x="1047" y="383" width="60" height="0" fill="url(#gFrozen)"/>
      <path d="M1044,334 l-8,-10 M1110,334 l8,-10" stroke="#8a6a3a" stroke-width="3"/></g>
    ${disp('dWT601',1046,402,52,'0.0 kg')}
  </g>
  <g id="cartonOut" opacity="0"><rect x="1044" y="334" width="66" height="52" fill="#c9a26a" stroke="#8a6a3a"/>
    <rect x="1058" y="346" width="38" height="22" fill="#fff" stroke="#999"/><path d="M1062,352h30M1062,357h22M1062,362h26" stroke="#333" stroke-width="1.5"/></g>
  <g class="dev" data-dev="LB601" tabindex="0" role="button" aria-label="Labeller LB-601">
    <rect x="1124" y="286" width="44" height="46" rx="4" fill="url(#gDark)"/><rect id="lbArm" x="1112" y="340" width="14" height="10" fill="#e3b341"/>
    <rect x="1132" y="294" width="28" height="12" fill="#0d1318"/><circle id="lbLed" cx="1160" cy="320" r="3" fill="#3ddc84"/>
    <rect x="1140" y="332" width="4" height="96" fill="#56626c"/>
    ${disp('dLot',1108,262,76,'LOT 351-001')}${tag(1146,256,'LB-601')}
  </g>
  <path d="M1116,396 L1134,428 L1196,428 L1196,420" fill="none" stroke="#56626c" stroke-width="3"/>
  <text class="fl-name" x="1160" y="452" style="fill:#e9eef2">▼ FREEZER HOLD −25 °C</text>

  <g id="fishLayer"></g>

  <!-- machine fronts over the fish -->
  <g class="dev" data-dev="HG" tabindex="0" role="button" aria-label="Heading and gutting machine M-301">
    <rect x="482" y="330" width="7" height="98" fill="url(#gSteelH)"/><rect x="603" y="330" width="7" height="98" fill="url(#gSteelH)"/>
    <rect x="478" y="206" width="136" height="124" rx="6" fill="url(#gSteel)" stroke="#6b7782"/>
    <rect x="476" y="287" width="10" height="22" fill="#1b252f"/><rect x="606" y="287" width="10" height="22" fill="#1b252f"/>
    <rect x="520" y="178" width="52" height="28" rx="4" fill="url(#gDark)"/>${[0,1,2,3].map(i=>`<rect x="${526+i*11}" y="183" width="6" height="18" fill="#75828e"/>`).join('')}
    <rect x="500" y="222" width="92" height="58" rx="4" fill="#0f1a22"/>
    <g id="blade"><circle cx="546" cy="251" r="17" fill="#c9d2d9" stroke="#7a8692"/>${[...Array(12)].map((_,i)=>`<path d="M546,232 l3,5 h-6 Z" fill="#c9d2d9" transform="rotate(${i*30} 546 251)"/>`).join('')}<circle cx="546" cy="251" r="4" fill="#56626c"/></g>
    <path d="M510,230 l8,14 M582,230 l-8,14" stroke="#7fd0f0" stroke-width="1.5" opacity=".8"/>
    <g id="guardDoor"><rect x="497" y="219" width="98" height="64" rx="4" fill="rgba(180,220,240,.22)" stroke="#e3b341" stroke-width="2.5"/><rect x="540" y="276" width="12" height="4" rx="1" fill="#e3b341"/></g>
    <path d="M524,330 L564,330 L556,372 L532,372 Z" fill="#6b7782"/><text class="fl-name tl" x="544" y="386">offal</text>
    <text class="fl-onbody" x="546" y="322">M-301 H&amp;G</text>
    <g class="dev" data-dev="ZS301" tabindex="0" role="button" aria-label="Guard switch ZS-301"><rect x="597" y="224" width="12" height="18" rx="2" fill="#c0392b" stroke="#6e1f17"/><circle id="zsLed" cx="603" cy="230" r="2.2" fill="#3ddc84"/>${tag(622,220,'ZS-301')}</g>
  </g>
  <g class="dev" data-dev="MD401" tabindex="0" role="button" aria-label="Metal detector MD-401">
    <path fill-rule="evenodd" d="M654,250 h62 v72 h-62 Z M660,284 h50 v26 h-50 Z" fill="url(#gSteel)" stroke="#6b7782"/>
    <rect x="664" y="256" width="42" height="22" rx="3" fill="#1b252f"/><circle id="mdLed" cx="674" cy="267" r="4" fill="#3ddc84"/>
    <text class="fl-light" x="694" y="271" style="font-size:9px">MD</text>${tag(685,244,'MD-401')}
  </g>
  <g class="dev" data-dev="RJ401" tabindex="0" role="button" aria-label="Air-blast reject RJ-401 and air pressure PT-401">
    <path d="M745,62 V258" stroke="#8fa1ae" stroke-width="4"/>
    <rect x="737" y="258" width="16" height="18" rx="3" fill="url(#gDark)"/><path d="M741,276 L749,276 L746,286 L744,286 Z" fill="#2b343c"/>
    <g id="puff" opacity="0"><circle cx="748" cy="292" r="5" fill="#fff"/><circle cx="756" cy="296" r="4" fill="#fff"/><circle cx="762" cy="290" r="3" fill="#fff"/></g>
    <circle cx="768" cy="232" r="11" fill="#f3f5f7" stroke="#56626c"/><line id="ptNeedle" x1="768" y1="232" x2="768" y2="223" stroke="#c0392b" stroke-width="2"/>
    <path d="M745,232 H757" stroke="#8fa1ae" stroke-width="3"/>${tag(722,240,'RJ-401')}${tag(768,214,'PT-401')}
  </g>
  <g class="dev" data-dev="FZ501" tabindex="0" role="button" aria-label="IQF tunnel freezer FZ-501">
    <rect x="796" y="330" width="7" height="42" fill="url(#gSteelH)"/><rect x="990" y="330" width="7" height="98" fill="url(#gSteelH)"/>
    <path fill-rule="evenodd" d="${fz}" fill="url(#gFz)" stroke="#6b7782"/>
    ${[0,1,2,3].map(i=>`<line x1="${832+i*42}" y1="196" x2="${832+i*42}" y2="277" stroke="#b8c4cd"/>`).join('')}
    <rect x="800" y="277" width="192" height="34" fill="rgba(160,205,228,.22)"/>
    <path id="frost" fill-rule="evenodd" d="${fz}" fill="url(#gFrost)" opacity="0" pointer-events="none"/>
    <rect x="812" y="170" width="170" height="26" rx="4" fill="url(#gDark)"/>
    ${[852,942].map((cx,j)=>`<circle cx="${cx}" cy="183" r="10" fill="#1b252f"/><g id="fan${j}">${[0,1,2].map(i=>`<path d="M${cx},183 L${cx},174 Q${cx+5},177 ${cx+2},183 Z" fill="#c4cdd5" transform="rotate(${i*120} ${cx} 183)"/>`).join('')}</g>`).join('')}
    ${disp('dTT501',864,210,66,'−35.0 °C')}<text class="fl-onbody" x="897" y="248">FZ-501 IQF freezer</text><text class="fl-onbody tl" x="897" y="262" style="font-weight:400;font-size:9.5px">TT-501 air temp</text>
    ${[0,1,2,3].map(i=>`<line x1="${791+i*2.5}" y1="279" x2="${791+i*2.5}" y2="309" stroke="#7f8d99" stroke-width="1"/><line x1="${993+i*2.5}" y1="279" x2="${993+i*2.5}" y2="309" stroke="#7f8d99" stroke-width="1"/>`).join('')}
    <g id="vapor" opacity=".0"><ellipse cx="786" cy="282" rx="10" ry="5" fill="#fff"/><ellipse cx="1008" cy="282" rx="10" ry="5" fill="#fff"/><ellipse cx="1014" cy="272" rx="7" ry="4" fill="#fff"/></g>
  </g>
  <g class="dev" data-dev="TT502" tabindex="0" role="button" aria-label="Infrared core temperature TT-502">
    <rect x="1010" y="236" width="4" height="16" fill="#56626c"/><rect x="1003" y="250" width="18" height="12" rx="2" fill="url(#gDark)"/>
    <line class="beam" id="bTT502" x1="1012" y1="262" x2="1012" y2="296"/>${disp('dTT502',1010,214,54,'— °C')}${tag(1037,208,'TT-502')}
  </g>
  <rect id="haze" x="700" y="70" width="500" height="360" fill="url(#gHaze)" opacity="0" pointer-events="none"/>`;
  ['elevCleats','beltTex','dvFlap','encSpoke','blade','guardDoor','zsLed','mdLed','puff','ptNeedle','frost','fan0','fan1','vapor','compLed','atLed','vfan',
   'cartonFill','cartonOut','lbArm','lbLed','haze','slR','slA','slG','bPE201','bPE402','bTT502','fishLayer','carton',
   'dTT101','dStock','dWT201','dAT501','dWT601','dLot','dTT501','dTT502'].forEach(id=>R[id]=$('#'+id,svg));
  R.tf=[...Array(12)].map((_,i)=>$('#tf'+i,svg));
  R.pl=[0,1,2,3].flatMap(i=>[$(`#pl${i}a`,svg),$(`#pl${i}b`,svg)]);
  R.ang={belt:0, blade:0, fan:0, vfan:0, enc:0};
  fishEls=new Map();
  svg.addEventListener('click',e=>{ const g=e.target.closest('.dev'); if(g) select(g.dataset.dev); });
  svg.addEventListener('keydown',e=>{ const g=e.target.closest('.dev'); if(g && (e.key==='Enter'||e.key===' ')){ e.preventDefault(); select(g.dataset.dev); } });
}
const FISH_SVG='<path class="fw" d="M11,0 C7,-5.5 -5,-5.5 -8,-1.2 L-13,-5 L-12,0 L-13,5 L-8,1.2 C-5,5.5 7,5.5 11,0 Z"/>'+
  '<path class="fh" d="M4,-4.6 L4,4.6 C-1,5.4 -5,5 -8,1.2 L-13,5 L-12,0 L-13,-5 L-8,-1.2 C-5,-5 -1,-5.4 4,-4.6 Z"/>'+
  '<circle class="feye" cx="7" cy="-1" r="1.1"/><circle class="fmetal" cx="-1" cy="0" r="2.6"/><rect class="ftest" x="-5" y="-9" width="10" height="4" rx="1"/>';
function renderScene(dtReal){
  const sp=S.speed, dt=dtReal*sp, out=S.plc.out;
  // fish
  const live=new Set();
  S.fish.forEach(f=>{
    live.add(f.id);
    let el=fishEls.get(f.id);
    if(!el){ el=document.createElementNS(NS,'g'); el.innerHTML=FISH_SVG; R.fishLayer.appendChild(el); fishEls.set(f.id,el); }
    const hidden=f.st==='line' && f.x>X.hgIn+6 && f.x<X.hgOut-4;
    el.setAttribute('class','fish'+(f.headed?' headed':'')+(f.core<-10?' frozen':'')+(f.metal&&!f.test?' metal':'')+(f.test?' test':''));
    el.setAttribute('transform',`translate(${f.x.toFixed(1)} ${f.y.toFixed(1)}) rotate(${f.a.toFixed(1)})`);
    el.style.opacity=hidden?0:1;
  });
  fishEls.forEach((el,id)=>{ if(!live.has(id)){ el.remove(); fishEls.delete(id); } });
  // motion
  R.ang.belt-=S.v*dt; R.beltTex.style.strokeDashoffset=R.ang.belt; R.elevCleats.style.strokeDashoffset=R.ang.belt;
  R.ang.enc+=S.v*dt*4; R.encSpoke.setAttribute('transform',`rotate(${R.ang.enc%360} 628 327)`);
  if(out.hg) R.ang.blade+=1100*dt;
  R.blade.setAttribute('transform',`rotate(${R.ang.blade%360} 546 251)`);
  R.guardDoor.setAttribute('transform',S.guardOpen?'translate(0 -58)':'');
  R.zsLed.setAttribute('fill',sensors().zs301?'#3ddc84':'#ff4d4d');
  R.dvFlap.setAttribute('transform',S.t-S.dvT<0.45?'rotate(55 446 314)':'');
  R.bPE201.style.opacity=S.t-S.pe201T<0.15?1:0;
  R.bPE402.style.opacity=S.t-S.pe402T<0.25?1:0;
  R.bTT502.style.opacity=S.t-S.coreT<0.2?1:0;
  R.mdLed.setAttribute('fill',S.t-S.mdT<0.5?'#ff4d4d':'#3ddc84');
  R.puff.style.opacity=S.t-S.puffT<0.3?(S.airP>=AIR_OK?0.95:0.35):0;
  R.ptNeedle.setAttribute('transform',`rotate(${(S.airP/8)*240-120} 768 232)`);
  const cold=clamp((-S.air-5)/35,0,1);
  R.frost.style.opacity=(cold*0.55).toFixed(2); R.vapor.style.opacity=(cold*0.7).toFixed(2);
  if(out.comp){ R.ang.fan+=900*dt; }
  R.fan0.setAttribute('transform',`rotate(${R.ang.fan%360} 852 183)`); R.fan1.setAttribute('transform',`rotate(${(R.ang.fan*1.1)%360} 942 183)`);
  R.compLed.setAttribute('fill',out.comp?'#3ddc84':'#ff4d4d');
  if(out.fan||S.hwFan) R.ang.vfan+=1200*dt;
  R.vfan.setAttribute('transform',`rotate(${R.ang.vfan%360} 1084 118)`);
  R.atLed.setAttribute('fill',S.ppm>=150?'#ff4d4d':S.ppm>=25?'#f2c12e':'#3ddc84');
  R.haze.style.opacity=clamp(S.ppm/320,0,0.75).toFixed(2);
  // carton
  const fh=clamp(S.carton.w/S.reg.SP_CASE,0,1)*46;
  R.cartonFill.setAttribute('y',383-fh); R.cartonFill.setAttribute('height',fh);
  if(S.cartonOut){ const k=(S.t-S.cartonOut.t)/1.6; R.cartonOut.style.opacity=k<0.85?1:Math.max(0,(1-k)/0.15);
    R.cartonOut.setAttribute('transform',`translate(${Math.min(1,k*1.6)*70} ${Math.max(0,k-0.4)*90})`); R.carton.style.opacity=k<0.35?0:1; }
  else { R.cartonOut.style.opacity=0; R.carton.style.opacity=1; }
  R.lbArm.setAttribute('transform',S.t-S.stampT<0.3?'translate(-10 0)':'');
  R.lbLed.setAttribute('fill',(S.mes.up||S.fallback)?'#3ddc84':'#ff4d4d');
  // tank stock
  const show=Math.min(12,Math.ceil(S.stock/35));
  R.tf.forEach((el,i)=>el.style.display=i<show?'':'none');
  // stack light
  const P=S.plc, red=!!P.trip||S.estop, green=P.run&&out.conv, amber=!red&&(P.run&&!out.conv || S.air>S.reg.SP_AIR+6 || P.slowActive);
  R.slR.setAttribute('fill',red?'#ff4d4d':'#5a1d1d'); R.slR.classList.toggle('blink',red);
  R.slA.setAttribute('fill',amber?'#ffc24a':'#5a4a14'); R.slG.setAttribute('fill',green?'#3ddc84':'#173d22');
  R.pl.forEach((el,i)=>el.setAttribute('fill', red&&i===1?'#ff4d4d' : (Math.floor(S.t*3+i)%3===0?'#1e6b40':'#3ddc84')));
  $('#scene').classList.toggle('nolabels',!S.labels);
  $('#scene').classList.toggle('xray',S.xray);
}
function renderDisplays(){
  const H=S.hmi||{}, st=S.hmiStale;
  R.dTT101.textContent=`+${fx(S.rswT)} °C`; R.dStock.textContent=`${S.stock} fish`;
  R.dWT201.textContent= S.lastW==null?'— kg':`${fx(S.lastW,2)} kg`;
  R.dAT501.textContent=`${fx(S.ppm,0)} ppm`;
  R.dWT601.textContent=`${fx(S.carton.w,1)} kg`;
  R.dLot.textContent= S.mes.up? lotCode() : S.fallback? 'FALLBACK LBL' : 'NO LOT CODE';
  R.dTT501.textContent=`${fx(S.air)} °C`;
  R.dTT502.textContent= S.lastCore==null?'— °C':`${fx(S.lastCore)} °C`;
}

/* =========================================================
   Inspector
   ========================================================= */
let selected=null;
function select(id){ selected=id; $$('#scene .dev').forEach(g=>g.classList.toggle('sel',g.dataset.dev===id)); renderInspector(); }
function devInfo(id){
  const I=sensors(), P=S.plc, H=S.hmi||{};
  const D={
    PLC:{tag:'PLC-1', name:'Line controller', lvl:'Level 1', addr:`${PLC_IP}:502 · Modbus unit 1`,
      rows:[['Line',P.run?'RUNNING':'stopped'],['Trip',P.trip?P.trip.text:'none'],['Program',P.logicMod?'MODIFIED (checksum mismatch)':'line1_v2.4 (matches backup)'],['Key switch',S.defense.key?'RUN':'REMOTE (downloads allowed)']],
      desc:'Scans inputs, solves the ladder and drives the outputs. It tracks every flagged fish by counting encoder pulses.'},
    SW1:{tag:'SW-1', name:'OT network switch', lvl:'Level 1–2', addr:'192.168.20.0/24', rows:[['Uplink','HMI, EWS, PROD-SRV, firewall'],['IDS span port',S.defense.ids?'monitored':'—']],
      desc:'Unmanaged switches cannot stop ARP spoofing. A managed switch with port security and an IDS span port helps.'},
    STACK:{tag:'Stack light', name:'Line status beacon', lvl:'Level 0', addr:'Coils 00030–00032', rows:[['Green','running'],['Amber','blocked, cooling or auto-slow'],['Red','trip or E-stop']], desc:'Lets the factory crew see line state from anywhere on deck.'},
    T101:{tag:'T-101', name:'RSW fish tank', lvl:'Level 0', addr:'IR 30006 TT-101 · IR 30008 stock', rows:[['Fish in tank',String(S.stock)],['RSW temperature',`+${fx(S.rswT)} °C`]],
      desc:'Refrigerated seawater keeps the catch near 0 °C until it is processed. "Haul back" adds the next haul.'},
    CV101:{tag:'CV-101', name:'Infeed elevator', lvl:'Level 0', addr:'Coil 00001', rows:[['Running',P.out.infeed?'yes':'no']], desc:'Cleated belt that lifts single fish out of the tank. It stops when the tank is empty or the line is blocked.'},
    PE201:{tag:'PE-201', name:'Infeed photo-eye', lvl:'Level 0', addr:'DI 10001', rows:[['Beam',S.t-S.pe201T<0.2?'BLOCKED':'clear']], desc:'Detects each fish arriving. Test pieces are placed here.'},
    WT201:{tag:'WT-201', name:'Check-weigher', lvl:'Level 0', addr:'IR 30001 (grams)', rows:[['Last weight',S.lastW==null?'—':`${fx(S.lastW,2)} kg`],['SP_MIN_WT',`${S.reg.SP_MIN_WT} kg`]],
      desc:'Load cells under a short belt weigh each whole fish. Calibrate daily with test weights; drift lets undersize fish through.'},
    DV201:{tag:'DV-201', name:'Grading gate and fishmeal chute', lvl:'Level 0', addr:'Coil 00004', rows:[['Diverted to fishmeal',String(S.tot.meal)]], desc:'Flips down to drop undersize fish into the chute to the fishmeal plant.'},
    HG:{tag:'M-301', name:'Heading and gutting machine', lvl:'Level 0', addr:'Coil 00003 · DI 10002 ZS-301', rows:[['Blades',P.out.hg?'RUNNING':'stopped'],['Guard door',S.guardOpen?'OPEN':'closed'],['Guard-open exposure',`${fx(S.tot.exposure,1)} s`]],
      desc:'Saw blades remove heads and guts, keeping about 65 % of the whole-fish weight. The guard door must be proven closed by ZS-301.',
      actions:[{label:S.guardOpen?'Close guard door':'Open guard door', fn:toggleGuard}]},
    ZS301:{tag:'ZS-301', name:'Guard interlock switch', lvl:'Level 0 (safety)', addr:'DI 10002', rows:[['Door (actual)',S.guardOpen?'OPEN':'closed'],['Switch reports',I.zs301?'closed':'OPEN']],
      desc:'Coded switch on the guard door. If it reports "closed" while the door is open, the protection has silently failed.', actions:[{label:S.guardOpen?'Close guard door':'Open guard door', fn:toggleGuard}]},
    E401:{tag:'E-401', name:'Belt encoder', lvl:'Level 0', addr:'IR 30007 (count)', rows:[['Count',String(Math.floor(S.encoder))]], desc:'A wheel riding on the belt. The PLC uses its pulses to know when a flagged fish reaches RJ-401.'},
    MD401:{tag:'MD-401', name:'Metal detector (physical-hazard CCP)', lvl:'Level 0', addr:'DI 10003 · Coil 00020 MD_REJECT_EN', rows:[['Last detection',S.t-S.mdT<99?`${fx(S.t-S.mdT,0)} s ago`:'—'],['Reject enabled',S.cfg.MD_REJECT?'yes':'NO']],
      desc:'Balanced-coil detector. Verify it with certified ferrous, non-ferrous and stainless test pieces on a schedule.', actions:[{label:'Insert MD test piece', fn:insertWand}]},
    RJ401:{tag:'RJ-401 · PT-401', name:'Air-blast reject and supply pressure', lvl:'Level 0', addr:'Coil 00005 · IR 30005', rows:[['Air pressure',`${fx(S.airP,1)} bar (min ${AIR_OK})`],['Pending rejects',String(S.rejects.length)]],
      desc:'A short blast knocks the tracked fish into the QA bin. Low air pressure means a weak blast that can miss.'},
    PE402:{tag:'PE-402', name:'Reject-confirm photo-eye and QA bin', lvl:'Level 0', addr:'DI 10004', rows:[['Fish in QA bin',String(S.tot.qa)]], desc:'Proves the rejected fish actually landed in the bin. A missing confirmation raises XA-402.'},
    FZ501:{tag:'FZ-501 · TT-501', name:'IQF tunnel freezer', lvl:'Level 0', addr:'IR 30002 · HR 40004 SP_AIR', rows:[['Air (actual)',`${fx(S.air)} °C`],['Air (HMI)',`${fx(H.air)} °C`],['SP_AIR',`${S.reg.SP_AIR} °C`]],
      desc:'Fans blow refrigerated air over the belt. Each fish is in the tunnel for only a few seconds of lab time, so belt speed sets how cold it gets.'},
    TT502:{tag:'TT-502', name:'Infrared core-temperature check (freezing CCP)', lvl:'Level 0', addr:'IR 30003', rows:[['Last core (actual)',S.lastCore==null?'—':`${fx(S.lastCore)} °C`],['HMI shows',H.core==null?'—':`${fx(H.core)} °C`],['SP_CORE',`${S.reg.SP_CORE} °C`]],
      desc:`Fish warmer than SP_CORE make the PLC slow the line. In this lab anything warmer than ${CORE_SAFE} °C that reaches the hold counts as unsafe.`},
    C501:{tag:'C-501', name:'Ammonia screw compressor', lvl:'Level 0', addr:'Coil 00006', rows:[['Running',P.out.comp?'yes':'ISOLATED'],['NH₃ trip latched',P.nh3Trip?'yes':'no']], desc:'Compresses NH₃ vapour for the freezer evaporators. Isolated automatically on ammonia high-high.'},
    AT501:{tag:'AT-501', name:'Ammonia gas detector', lvl:'Level 0', addr:'IR 30004 (ppm)', rows:[['Actual',`${fx(S.ppm,0)} ppm`],['HMI shows',`${fx(H.ppm,0)} ppm`],['Limits','25 alarm · 150 trip']], desc:'Electrochemical sensor near the compressor. Bump-test it with calibration gas.'},
    FAN502:{tag:'FAN-502', name:'Emergency ventilation fan', lvl:'Level 0', addr:'Coil 00007', rows:[['PLC command',P.out.fan?'ON':'off'],['Hardwired panel',S.defense.nh3hw?(S.hwFan?'ON':'armed'):'not fitted']], desc:'Pulls contaminated air out of the factory deck.'},
    WT601:{tag:'WT-601', name:'Carton scale', lvl:'Level 0', addr:'IR 30009', rows:[['Carton',`${fx(S.carton.w,2)} / ${S.reg.SP_CASE} kg · ${S.carton.n} fish`]], desc:'Fills each carton to SP_CASE before it is labelled and sent to the hold.'},
    LB601:{tag:'LB-601', name:'Carton labeller', lvl:'Level 0/3', addr:`Lot data from PROD-SRV ${MES_IP}`, rows:[['Production server',S.mes.up?'online':'DOWN'],['Fallback labels',S.fallback?'in use':'off'],['Next lot',lotCode()]],
      desc:'Prints a lot code on each carton for traceability and recalls. The code comes from the Level 3 production server.'},
  };
  return D[id];
}
function renderInspector(){
  if(!selected) return; const d=devInfo(selected); if(!d) return;
  const box=$('#inspector');
  box.innerHTML=`<h4>Inspector</h4><h3 style="margin:0">${esc(d.tag)}</h3><p class="muted small" style="margin:2px 0 8px">${esc(d.name)}</p>
    <table><tbody>${d.rows.map(([a,b])=>`<tr><td class="muted">${esc(a)}</td><td class="mono">${esc(b)}</td></tr>`).join('')}
    <tr><td class="muted">Purdue</td><td>${esc(d.lvl)}</td></tr><tr><td class="muted">Address</td><td class="mono small">${esc(d.addr)}</td></tr></tbody></table>
    <p class="small" style="color:var(--ink-soft)">${esc(d.desc)}</p>
    <div class="row wrap">${(d.actions||[]).map((a,i)=>`<button class="btn sm primary" type="button" data-act="${i}">${esc(a.label)}</button>`).join('')}</div>`;
  (d.actions||[]).forEach((a,i)=>$(`[data-act="${i}"]`,box).addEventListener('click',()=>{ a.fn(); renderInspector(); }));
}

/* =========================================================
   Operator station
   ========================================================= */
function toggleGuard(){ S.guardOpen=!S.guardOpen; event('FIELD',`H&G guard door ${S.guardOpen?'OPENED':'closed'} on the factory deck`); syncOperator(); }
function insertWand(){
  if(S.wand) return;
  S.wand=true; event('HACCP','QA: certified test piece ready at PE-201');
}
function buildOperator(){
  $$('#speedSeg button').forEach(b=>b.addEventListener('click',()=>{ S.speed=Number(b.dataset.speed); syncOperator(); }));
  $('#labelsToggle').addEventListener('change',e=>S.labels=e.target.checked);
  $('#xrayToggle').addEventListener('change',e=>S.xray=e.target.checked);
  $('#resetSim').addEventListener('click',()=>{ resetLine(); renderLab(); });
  $('#btnStart').addEventListener('click',()=>pressPb('start'));
  $('#btnStop').addEventListener('click',()=>pressPb('stop'));
  $('#btnReset').addEventListener('click',()=>pressPb('reset'));
  $('#btnEstop').addEventListener('click',()=>{ S.estop=!S.estop; event('OPER',S.estop?'E-STOP pressed (hardwired)':'E-STOP released. Press RESET.'); syncOperator(); });
  const sp=$('#spSpeed'); sp.addEventListener('input',()=>$('#spSpeedVal').textContent=sp.value); sp.addEventListener('change',()=>{ hmiWrite('SPEED',sp.value); syncOperator(); });
  [['#spMinWt','SP_MIN_WT'],['#spCore','SP_CORE'],['#spAir','SP_AIR'],['#spCase','SP_CASE']].forEach(([id,reg])=>$(id).addEventListener('change',e=>{ hmiWrite(reg,e.target.value); syncOperator(); }));
  [['#mdRejectEn','MD_REJECT','MD_REJECT_EN'],['#freezeIntlk','FREEZE','INTLK_FREEZE_EN']].forEach(([id,key,tag])=>$(id).addEventListener('change',e=>{
    if(!hmiOnline(tag)){ syncOperator(); return; }
    if(S.defense.range){ logModbus(HMI_IP,'FC05',tag,e.target.checked?1:0,'REFUSED · CCP config write-protected','block'); event('PLC',`${tag} change refused: CCP configuration is write-protected`); syncOperator(); return; }
    S.cfg[key]=e.target.checked; logModbus(HMI_IP,'FC05',tag,e.target.checked?1:0,'OK · HMI write','legit');
    event('OPER',`${tag} = ${e.target.checked?1:0}${e.target.checked?'':' (CCP BYPASSED)'}`);
  }));
  $('#btnWand').addEventListener('click',insertWand);
  $('#btnGuard').addEventListener('click',toggleGuard);
  $('#btnHaul').addEventListener('click',()=>{ S.stock+=600; event('OPER','Haul back: 600 fish pumped into T-101'); });
  $('#fallbackLabels').addEventListener('change',e=>{ S.fallback=e.target.checked; event('OPER',S.fallback?'Labeller switched to pre-printed fallback lot labels: manual traceability log started':'Fallback labels off'); packCheck(); });
}
function syncOperator(){
  if(!S) return;
  $$('#speedSeg button').forEach(b=>b.setAttribute('aria-pressed',String(Number(b.dataset.speed)===S.speed)));
  $('#labelsToggle').checked=S.labels; $('#xrayToggle').checked=S.xray;
  $('#spSpeed').value=S.reg.SPEED; $('#spSpeedVal').textContent=S.reg.SPEED;
  const setN=(id,reg)=>{ const el=$(id); el.value=S.reg[reg]; el.style.color=inRange(reg,S.reg[reg])?'':'var(--bad)'; };
  setN('#spMinWt','SP_MIN_WT'); setN('#spCore','SP_CORE'); setN('#spAir','SP_AIR'); setN('#spCase','SP_CASE');
  $('#mdRejectEn').checked=S.cfg.MD_REJECT; $('#freezeIntlk').checked=S.cfg.FREEZE;
  $('#btnGuard').textContent=S.guardOpen?'Close H&G guard door':'Open H&G guard door';
  $('#fallbackLabels').checked=S.fallback;
  $('#btnEstop').classList.toggle('latched',S.estop); $('#btnEstop').setAttribute('aria-pressed',String(S.estop));
}
let lastSig='';
function syncLight(){ const sig=[S.reg.SPEED,S.reg.SP_AIR,S.reg.SP_CORE,S.cfg.MD_REJECT,S.cfg.FREEZE,S.estop,S.guardOpen,S.fallback].join('|'); if(sig!==lastSig){ lastSig=sig; syncOperator(); } }

/* =========================================================
   Readouts
   ========================================================= */
function ro(l,v,c){ return `<div class="ro ${c||''}"><small>${esc(l)}</small><b>${esc(v)}</b></div>`; }
function renderReadouts(){
  const H=S.hmi; if(!H) return; const st=S.hmiStale?' stale':'';
  const state=H.trip?'TRIPPED':H.run?(H.conv?'RUNNING':'BLOCKED'):'STOPPED';
  $('#hmiStrip').innerHTML=ro('Line',state,(H.trip?'bad':H.run&&H.conv?'ok':H.run?'warn':'')+st)+ro('Fish/min',fx(H.rate,0),st)+ro('Line speed',`${fx(H.sp,0)} %${H.slow?' (slow)':''}`,(H.slow?'warn':'')+st)
    +ro('Good fish packed',String(H.good),st)+ro('Cartons',String(H.cartons),st)+ro('To fishmeal',String(H.meal),st)+ro('QA rejects',String(H.qa),st)
    +ro('WT-201 last',H.w==null?'—':`${fx(H.w,2)} kg`,st)+ro('TT-501 air',`${fx(H.air)} °C`,(H.air>S.reg.SP_AIR+5?'warn':'')+st)
    +ro('TT-502 core',H.core==null?'—':`${fx(H.core)} °C`,(H.core!=null&&H.core>S.reg.SP_CORE?'bad':'')+st)
    +ro('AT-501 NH₃',`${fx(H.ppm,0)} ppm`,(H.ppm>=150?'bad':H.ppm>=25?'warn':'')+st)+ro('PT-401 air',`${fx(H.airP,1)} bar`,(H.airP<AIR_OK?'warn':'')+st)+ro('T-101 stock',String(H.stock),(H.stock<30?'warn':'')+st);
  const comm=$('#hmiComm'); comm.className='pill '+(S.attack.dos?'bad':'ok');
  comm.innerHTML=`<span class="dot"></span>${S.attack.dos?'PLC link TIMEOUT: data stale':'PLC link OK'}`;
  const T=S.tot;
  $('#outcomes').innerHTML=ro('Unsafe product shipped',`${T.unsafe} fish`,T.unsafe?'bad':'ok')+ro('Metal in the hold',String(T.metalShipped),T.metalShipped?'bad':'')
    +ro('Under-frozen in hold',String(T.underShipped),T.underShipped?'bad':'')+ro('Off-grade packed',String(T.offShipped),T.offShipped?'warn':'')
    +ro('Guard-open exposure',`${fx(T.exposure,1)} s`,T.exposure>0?'bad':'')+ro('Peak NH₃',`${fx(T.maxPpm,0)} ppm`,T.maxPpm>=300?'bad':T.maxPpm>=50?'warn':'')
    +ro('Line trips',String(T.trips),T.trips?'warn':'')+ro('Fallback-label cartons',String(T.fallbackCartons),T.fallbackCartons?'warn':'');
  $('#labelBox').innerHTML=ro('Production server',S.mes.up?'online':S.mes.restoreT!=null?'restoring…':'DOWN',S.mes.up?'ok':'bad')+ro('Next lot',S.mes.up?lotCode():S.fallback?'fallback label':'— none —',S.mes.up?'':'warn')
    +ro('Carton',`${fx(S.carton.w,1)} / ${S.reg.SP_CASE} kg`);
  const P=S.plc; let msg;
  if(S.estop) msg='E-STOP pressed. Release it, then press RESET.';
  else if(P.trip) msg=`Tripped: ${P.trip.text}. Fix the cause, then press RESET.`;
  else if(P.run && !P.out.conv) msg='Running but BLOCKED: the carton is full and the labeller has no lot code.';
  else if(P.run) msg=`Running at ${fx(S.lineSp*100,0)} %${P.slowActive?' (auto-slow holding the freezing CCP)':''} · ${fx(rate(S.packedT,15),0)} fish/min packed · freezer ${fx(S.air)} °C`;
  else if(S.air>S.reg.SP_AIR+6) msg=`Stopped. Freezer pulling down (${fx(S.air)} °C). START is allowed at ${S.reg.SP_AIR+6} °C or colder.`;
  else msg='Stopped. Press START to run the line.';
  if(S.attack.dos) msg+=' · HMI link lost.';
  $('#statusMsg').textContent=msg; $('#statusMsg').classList.toggle('trip',!!P.trip||S.estop);
  $('#simClock').textContent=clock(S.t);
}

/* =========================================================
   Ladder
   ========================================================= */
const NO=(l,k)=>({t:'NO',l,k}), NC=(l,k)=>({t:'NC',l,k}), CMP=(l,k)=>({t:'CMP',l,k}), TON=(l,k)=>({t:'TON',l,k}), OR=items=>({t:'OR',items});
const RUNGS=[
  {c:'Permissive: no E-stop, no latched trip, guard proven closed, ammonia below high-high', mod:true, e:[NC('ESTOP','estop'),NC('TRIP','trip'),NO('ZS-301 GUARD CLOSED','guardOk'),NC('AT-501 ≥ 150 ppm','nh3hhLive')], coil:'PERMIT'},
  {c:'Line run with seal-in: START only when the freezer is ready', e:[OR([NO('START_PB·FZ READY','startReady'),NO('RUN','run')]),NC('STOP_PB','stopPb'),NO('PERMIT','permit')], coil:'RUN'},
  {c:'Conveyors CV-201…401 and freezer belt: stop if the packer is blocked', e:[NO('RUN','run'),NO('PACKER READY','packerReady')], coil:'CONVEYORS'},
  {c:'Infeed elevator CV-101', e:[NO('CONVEYORS','conv'),NO('T-101 STOCK > 0','stock')], coil:'CV-101'},
  {c:'Grading: undersize fish to fishmeal', e:[CMP('WT-201 < SP_MIN_WT','wtLow')], coil:'DV-201'},
  {c:'H&G blades: run only with the guard proven closed', mod:true, e:[NO('RUN','run'),NO('ZS-301','guardOk')], coil:'M-301'},
  {c:'Metal CCP: detection pushes the fish into the tracking shift register', e:[NO('MD-401 DETECT','mdDet'),NO('MD_REJECT_EN','mdEn')], coil:'SHIFT REG'},
  {c:'Reject: fire when the encoder says the fish is at the nozzle', e:[CMP('E-401 Δ ≥ 61 px','kick')], coil:'RJ-401'},
  {c:'Reject verification: PE-402 must see the fish land', e:[NO('RJ-401 FIRED','kickFired'),NC('PE-402 CONFIRM','rejConf'),TON('TON 1.2 s','rejTon')], coil:'XA-402 (L)'},
  {c:'Freezing CCP: warm core slows the line for more freezer time', e:[CMP('TT-502 > SP_CORE','coreHigh'),NO('INTLK_FREEZE_EN','freezeEn')], coil:'AUTO-SLOW'},
  {c:'Ammonia compressor', mod:true, e:[NC('ESTOP','estop'),NC('NH3 TRIP','nh3Trip')], coil:'C-501'},
  {c:'Ammonia high-high: isolate compressor, start vent', mod:true, e:[CMP('AT-501 ≥ 150 ppm','nh3hhLive')], coil:'NH3 TRIP (L) · FAN-502'},
  {c:'Labeller ready: lot code from the production server, or fallback labels', e:[OR([NO('PROD-SRV LOT','lotMes'),NO('FALLBACK LABELS','fallback')])], coil:'LB-601 READY'},
  {c:'Reset latched trips', e:[NO('RESET_PB','resetPb'),NC('ESTOP','estop')], coil:'TRIP (U)'},
];
function getL(k){ return S.L[k]; }
function buildLadder(){
  const box=$('#ladder');
  const elHtml=el=> el.t==='OR'? `<span class="par">${el.items.map(elHtml).join('')}</span>` :
    `<span class="ct" data-k="${el.k}"><span class="sym">${el.t==='NC'?'[/]':el.t==='TON'?'⏱':el.t==='CMP'?'[≥]':'[ ]'}</span>${esc(el.l)}</span>`;
  box.innerHTML=RUNGS.map((r,i)=>`<div class="rung" data-i="${i}"><span class="rn">${String(i+1).padStart(3,'0')}</span><div class="cmt">${esc(r.c)}</div><span></span>
    <div class="line"><span class="rail"></span>${r.e.map(el=>`<span class="wire"></span>${elHtml(el)}`).join('')}<span class="wire grow"></span><span class="coil">( ${esc(r.coil)} )</span><span class="wire" style="width:8px"></span><span class="rail"></span></div></div>`).join('');
  RUNGS.forEach((r,i)=>r.dom=$(`.rung[data-i="${i}"]`,box));
}
function renderLadder(){
  const L=S.L, mod=S.plc.logicMod;
  L.nh3hhLive=S.ppm>=150 && !mod; L.kickFired=!!S.kick && S.t-S.kick.t<1.5;
  const pass=el=> el.t==='OR'? el.items.some(pass) : (el.t==='NC'? !getL(el.k) : !!getL(el.k));
  RUNGS.forEach(r=>{
    const dom=r.dom; dom.classList.toggle('mod',!!(mod&&r.mod));
    const wires=$$(':scope > .line > .wire',dom), cts=$$(':scope > .line > .ct, :scope > .line > .par',dom);
    let power=true;
    r.e.forEach((el,i)=>{
      wires[i].classList.toggle('live',power);
      const ok=pass(el);
      if(el.t==='OR') $$('.ct',cts[i]).forEach((c,j)=>c.classList.toggle('true',pass(el.items[j])));
      else { cts[i].classList.toggle('true',ok); cts[i].classList.toggle('bypassed',mod&&!!r.mod&&/ZS-301|AT-501|NH3/.test(el.l)); }
      power=power&&ok;
    });
    wires[r.e.length].classList.toggle('live',power); $('.coil',dom).classList.toggle('true',power);
  });
}

/* =========================================================
   I/O table, alarms, events, modbus
   ========================================================= */
function renderIO(){
  const P=S.plc, I=sensors(), on=v=>v?'1 (ON)':'0';
  const rows=[
    ['00001','CV-101','Coil (RW)',on(P.out.infeed),'Infeed elevator'],['00002','CONVEYORS','Coil (RW)',on(P.out.conv),'CV-201…401 and freezer belt'],
    ['00003','M-301','Coil (RW)',on(P.out.hg),'H&G blades'],['00004','DV-201','Coil (RW)',on(S.t-S.dvT<0.45),'Grading gate'],
    ['00005','RJ-401','Coil (RW)',on(S.L.kick),'Air-blast reject'],['00006','C-501','Coil (RW)',on(P.out.comp),'Ammonia compressor'],
    ['00007','FAN-502','Coil (RW)',on(P.out.fan),'Emergency vent fan'],['00011','START_PB','Coil (RW)',on(S.L.startPb),'HMI START'],
    ['00012','STOP_PB','Coil (RW)',on(S.L.stopPb),'HMI STOP'],['00013','RESET_PB','Coil (RW)',on(S.L.resetPb),'HMI RESET'],
    ['00020','MD_REJECT_EN','Coil (RW)',on(S.cfg.MD_REJECT),'Metal reject enable (CCP)'],['00021','INTLK_FREEZE_EN','Coil (RW)',on(S.cfg.FREEZE),'Freeze-time auto-slow enable (CCP)'],
    ['10001','PE-201','Discrete input',on(S.t-S.pe201T<0.2),'Infeed photo-eye'],['10002','ZS-301','Discrete input',on(I.zs301),'Guard closed'],
    ['10003','MD-401','Discrete input',on(S.t-S.mdT<0.5),'Metal detected'],['10004','PE-402','Discrete input',on(S.t-S.pe402T<0.3),'Reject confirmed'],
    ['10005','ESTOP','Discrete input',on(S.estop),'Hardwired E-stop (also drops the safety relay)'],['10006','LB-601 READY','Discrete input',on(S.mes.up||S.fallback),'Labeller has a lot code'],
    ['30001','WT-201','Input register',S.lastW==null?'—':`${Math.round(S.lastW*1000)} g`,'Check-weigher'],['30002','TT-501','Input register',`${Math.round(S.air*10)} (${fx(S.air)} °C)`,'Freezer air'],
    ['30003','TT-502','Input register',S.lastCore==null?'—':`${Math.round(S.lastCore*10)} (${fx(S.lastCore)} °C)`,'Core temperature at exit'],
    ['30004','AT-501','Input register',`${Math.round(S.ppm)} ppm`,'Ammonia'],['30005','PT-401','Input register',`${Math.round(S.airP*10)} (${fx(S.airP,1)} bar)`,'Reject air pressure'],
    ['30006','TT-101','Input register',`${Math.round(S.rswT*10)}`,'RSW temperature ×10'],['30007','E-401','Input register',String(Math.floor(S.encoder)%65536),'Encoder count'],
    ['30008','T-101','Input register',String(S.stock),'Fish in tank'],['30009','WT-601','Input register',`${Math.round(S.carton.w*1000)} g`,'Carton weight'],
  ];
  Object.entries(SP).forEach(([k,d])=>rows.push([String(d.hr),k,'Holding register (RW)',`${S.reg[k]} ${d.unit}${inRange(k,S.reg[k])?'':' ⚠ out of range'}`,`${d.desc} (limits ${d.min}…${d.max})`]));
  $('#ioTable').innerHTML=rows.map(r=>`<tr><td class="mono">${r[0]}</td><td class="mono">${esc(r[1])}</td><td>${r[2]}</td><td class="mono">${esc(r[3])}</td><td class="small">${esc(r[4])}</td></tr>`).join('');
}
function renderAlarms(){
  const list=Object.values(S.alarms).sort((a,b)=>a.prio-b.prio||b.t-a.t);
  const unack=list.filter(a=>!a.acked).length, badge=$('#alarmBadge'); badge.hidden=!unack; badge.textContent=unack;
  if(!S.dirty.alarms) return; S.dirty.alarms=false;
  $('#alarmTable').innerHTML=list.length? list.map(a=>{
    const cls=a.active?(a.acked?'ack-active':'unack-active'):'unack-rtn', st=a.active?(a.acked?'ACT · ACK':'ACT · UNACK'):'RTN · UNACK';
    return `<tr class="${cls}"><td class="mono">${clock(a.t)}</td><td class="mono">${esc(a.id)}</td><td>${esc(a.text)}</td><td class="prio p${a.prio}">${['','HIGH','MED','LOW'][a.prio]}</td><td class="small">${st}</td><td>${a.acked?'':`<button class="btn sm" type="button" data-ack="${esc(a.id)}">Ack</button>`}</td></tr>`;
  }).join('') : '<tr><td colspan="6" class="muted">No alarms.</td></tr>';
}
function renderEvents(){ if(!S.dirty.events) return; S.dirty.events=false;
  $('#eventLog').innerHTML=S.events.slice(0,150).map(e=>`<li class="k-${e.kind==='HACCP'?'BWRB':e.kind}"><time>${clock(e.t)}</time><span class="k">${e.kind}</span><span>${esc(e.msg)}</span></li>`).join(''); }
function renderModbus(){ if(!S.dirty.modbus) return; S.dirty.modbus=false;
  $('#modbusLog').innerHTML=S.modbus.length? S.modbus.map(m=>`<tr><td class="mono">${clock(m.t)}</td><td class="mono">${esc(m.src)}</td><td class="mono">${esc(m.fn)}</td><td class="mono">${esc(m.tgt)}</td><td class="mono">${esc(m.val)}</td><td class="${m.cls==='ok'?'res-ok':m.cls==='block'?'res-block':'res-legit'}">${esc(m.result)}</td></tr>`).join('') : '<tr><td colspan="6" class="muted">No writes yet.</td></tr>'; }

/* =========================================================
   Trends
   ========================================================= */
function css(v){ return getComputedStyle(document.documentElement).getPropertyValue(v).trim(); }
function chart(cv,series,lo,hi,fmt){
  const dpr=window.devicePixelRatio||1, w=cv.clientWidth, h=cv.clientHeight; if(!w) return;
  if(cv.width!==Math.round(w*dpr)){ cv.width=Math.round(w*dpr); cv.height=Math.round(h*dpr); }
  const c=cv.getContext('2d'); c.setTransform(dpr,0,0,dpr,0,0); c.clearRect(0,0,w,h);
  const L=34, T=6, B=16, pw=w-L-6, ph=h-T-B;
  c.strokeStyle=css('--line'); c.fillStyle=css('--muted'); c.font='10px ui-monospace,monospace'; c.lineWidth=1;
  for(let i=0;i<=4;i++){ const y=T+ph*i/4; c.beginPath(); c.moveTo(L,y); c.lineTo(L+pw,y); c.stroke(); c.fillText(fmt(hi-(hi-lo)*i/4),2,y+3); }
  c.fillText('−2 min',L,h-3); c.fillText('now',L+pw-18,h-3);
  const H=S.hist; if(H.length<2) return; const t0=S.t-120;
  series.forEach(s=>{
    if(s.limit!=null){ const y=T+ph*(1-clamp((s.limit-lo)/(hi-lo),0,1)); c.setLineDash([4,4]); c.strokeStyle=s.color; c.globalAlpha=.6; c.beginPath(); c.moveTo(L,y); c.lineTo(L+pw,y); c.stroke(); c.setLineDash([]); c.globalAlpha=1; return; }
    c.strokeStyle=s.color; c.lineWidth=1.8; c.beginPath(); let first=true;
    H.forEach(p=>{ const v=s.get(p); if(v==null) return; const x=L+pw*(p.t-t0)/120, y=T+ph*(1-clamp((v-lo)/(hi-lo),0,1)); first? c.moveTo(x,y):c.lineTo(x,y); first=false; });
    c.stroke();
  });
}
function renderTrends(){
  if($('#tab-trends').hidden) return;
  chart($('#trendFreeze'),[{color:css('--accent'),get:p=>p.air},{color:'#d64545',get:p=>p.core},{color:'#d64545',limit:S.reg.SP_CORE}],-45,5,v=>v.toFixed(0));
  chart($('#trendRate'),[{color:'#2e9e5b',get:p=>p.rate},{color:'#c8a15a',get:p=>p.rej}],0,160,v=>v.toFixed(0));
  chart($('#trendNh3'),[{color:'#a855f7',get:p=>p.ppm},{color:'#c98a12',limit:25},{color:'#d64545',limit:150}],0,320,v=>v.toFixed(0));
}
function buildLegends(){
  $('#lgFreeze').innerHTML='<span><i style="background:var(--accent)"></i>TT-501 air</span><span><i style="background:#d64545"></i>TT-502 core</span><span><i style="background:#d64545;opacity:.6"></i>SP_CORE (dashed)</span>';
  $('#lgRate').innerHTML='<span><i style="background:#2e9e5b"></i>Fish packed /min</span><span><i style="background:#c8a15a"></i>Rejects /min</span>';
  $('#lgNh3').innerHTML='<span><i style="background:#a855f7"></i>AT-501 ppm</span><span><i style="background:#c98a12"></i>25 alarm</span><span><i style="background:#d64545"></i>150 trip</span>';
}

/* =========================================================
   Fault & attack lab
   ========================================================= */
function buildLab(){
  $('#faultList').innerHTML=FAULTS.map(f=>`<label class="fault-item"><input type="checkbox" data-fault="${f.id}"><div><b>${f.id} · ${esc(f.name)}</b><span>${esc(f.desc)}</span></div></label>`).join('');
  $$('#faultList input').forEach(i=>i.addEventListener('change',()=>{ setFault(i.dataset.fault,i.checked); renderLab(); }));
  $('#clearFaults').addEventListener('click',()=>{ FAULTS.forEach(f=>setFault(f.id,false)); renderLab(); });
  $('#mysteryGuess').innerHTML='<option value="">Your diagnosis…</option>'+FAULTS.map(f=>`<option value="${f.id}">${esc(f.name)}</option>`).join('')+ATTACKS.map(a=>`<option value="${a.id}">Attack: ${esc(a.name)}</option>`).join('');
  $('#mysteryBtn').addEventListener('click',()=>{
    clearMystery();
    const id=MYSTERY_POOL[Math.floor(Math.random()*MYSTERY_POOL.length)];
    S.mystery=id; if(id.startsWith('A')) launchAttack(id,true);
    const r=$('#mysteryResult'); r.textContent='A mystery fault is now active. Run production and gather evidence.'; r.style.color='';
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
  $('#restoreMes').addEventListener('click',restoreMes);
  $('#stopAttacks').addEventListener('click',()=>{ ['A3','A4'].forEach(id=>{ if(S.attack[id] && !S.attack[id].insider) stopAttack(id); }); event('OPER','Attacker evicted: sessions killed, accounts disabled'); renderLab(); });
  renderLab();
}
function clearMystery(){
  const m=S.mystery; if(!m) return;
  if(m==='A3'){ S.attack.A3=null; S.attack.mitm=null; }
  if(m==='A1'){ S.reg.SP_AIR=SP.SP_AIR.def; S.reg.SP_CORE=SP.SP_CORE.def; }
  if(m==='A2') S.cfg.MD_REJECT=true;
  if(m==='A5') S.plc.logicMod=false;
  S.mystery=null; syncOperator();
}
function renderLab(){
  if(!S) return;
  $$('#faultList input').forEach(i=>{ i.checked=!!S.faults[i.dataset.fault]; i.closest('.fault-item').classList.toggle('on',i.checked); });
  $$('#defenseList input').forEach(i=>i.checked=!!S.defense[i.dataset.def]);
  $('#attackOrigin').value=S.origin;
  $('#attackList').innerHTML=ATTACKS.map(a=>{ const live=a.persist && S.attack[a.id] && !S.attack[a.id].insider;
    return `<div class="attack-item ${live?'live':''}"><div><b>${a.id} · ${esc(a.name)}</b><span>${esc(a.desc)}</span></div><button class="btn sm ${live?'stop':''}" type="button" data-atk="${a.id}">${live?'Stop':'Launch'}</button></div>`; }).join('');
  $$('#attackList [data-atk]').forEach(b=>b.addEventListener('click',()=>{ const id=b.dataset.atk, a=S.attack[id];
    if(a && !a.insider){ stopAttack(id); event('CYBER',`Attack stopped: ${ATTACKS.find(x=>x.id===id).name}`); renderLab(); } else launchAttack(id,false); }));
  renderNet();
}
function renderNet(){
  const D=S.defense, o=S.origin;
  const node=(x,y,w,label,ip,cls)=>`<g class="net-node ${cls||''}"><rect x="${x-w/2}" y="${y-16}" width="${w}" height="32"/><text x="${x}" y="${y-2}">${label}</text><text class="ip" x="${x}" y="${y+10}">${ip}</text></g>`;
  $('#netDiagram').innerHTML=`
    <rect class="net-zone it" x="6" y="6" width="168" height="198" rx="10"/><text class="net-zone-lbl" x="14" y="20" fill="var(--info)">BUSINESS / CREW (L4–5)</text>
    <rect class="net-zone ot" x="262" y="6" width="252" height="198" rx="10"/><text class="net-zone-lbl" x="270" y="20" fill="var(--ok)">FACTORY OT (L1–3)</text>
    <line class="net-link" x1="90" y1="50" x2="90" y2="170"/><line class="net-link" x1="90" y1="105" x2="218" y2="105"/><line class="net-link" x1="218" y1="105" x2="330" y2="105"/>
    <line class="net-link" x1="330" y1="105" x2="450" y2="45"/><line class="net-link" x1="330" y1="105" x2="450" y2="95"/><line class="net-link" x1="330" y1="105" x2="450" y2="145"/>
    <line class="net-link" x1="330" y1="105" x2="450" y2="185"/><line class="net-link" x1="330" y1="105" x2="330" y2="165"/>
    ${node(90,50,120,'Shore · VSAT','satellite link')}${node(90,105,128,'Crew Wi-Fi laptop','10.20.0.66',o==='crew'?'attacker':'')}${node(90,170,120,"Officers' PCs",'10.20.0.0/24')}
    <g class="net-node fw ${D.seg?'on':''}"><rect x="190" y="88" width="56" height="34"/><text x="218" y="103">Firewall</text><text class="ip" x="218" y="115">${D.seg?'deny IT→OT':'any → any'}</text></g>
    ${node(330,105,70,'OT switch',D.ids?'IDS span ✓':'—')}${node(330,165,104,'Vendor jump host','192.168.20.99',o==='vendor'?'attacker':'')}
    ${node(450,45,108,'Factory HMI',HMI_IP,o==='hmi'?'attacker':'')}${node(450,95,108,S.mes.up?'PROD-SRV':'PROD-SRV ✗ encrypted',MES_IP+(D.backup?' · backup ✓':''))}
    ${node(450,145,108,'Eng. workstation','192.168.20.30')}${node(450,185,108,'PLC-1',`.20.10 · ${D.key?'key RUN':'key REM'}`)}`;
}

/* =========================================================
   Checkpoints, record, quiz, glossary
   ========================================================= */
const CHECKS=[
  {id:'c1a', lab:'Lab 1', text:'Five cartons packed', test:()=>S.tot.cartons>=5},
  {id:'c1b', lab:'Lab 1', text:'Five cartons with no unsafe product', test:()=>S.tot.cartons>=5 && S.tot.unsafe===0},
  {id:'c2a', lab:'Lab 2', text:'MD verification passed', test:()=>S.flags['md-test-pass']},
  {id:'c2b', lab:'Lab 2', text:'MD verification failure detected', test:()=>S.flags['md-test-fail']},
  {id:'c3a', lab:'Lab 3', text:'Freeze-time auto-slow engaged', test:()=>S.flags.autoslow},
  {id:'c3b', lab:'Lab 3', text:'TAH-502 acknowledged', test:()=>S.flags['ack:TAH-502']},
  {id:'c4a', lab:'Lab 4', text:'Line tripped on guard open', test:()=>S.flags['trip:GUARD']},
  {id:'c4b', lab:'Lab 4', text:'Failed guard switch found', test:()=>S.flags['guard-exposure']},
  {id:'c5a', lab:'Lab 5', text:'Ammonia high-high trip', test:()=>S.flags['trip:NH3']},
  {id:'c5b', lab:'Lab 5', text:'AAHH-501 acknowledged', test:()=>S.flags['ack:AAHH-501']},
  {id:'c6a', lab:'Lab 6', text:'Attack write accepted by PLC-1', test:()=>S.flags['attack-landed']},
  {id:'c6b', lab:'Lab 6', text:'Attack blocked by a defense', test:()=>S.flags['attack-blocked']},
  {id:'c6c', lab:'Lab 6', text:'PLC restored from backup', test:()=>S.flags.restored},
  {id:'c6d', lab:'Lab 6', text:'Packed on fallback labels', test:()=>S.flags['fallback-labels']},
  {id:'c7a', lab:'Lab 7', text:'Mystery fault diagnosed', test:()=>S.flags['mystery-solved']},
  {id:'quiz', lab:'Check', text:'Knowledge check ≥ 80 %', test:()=>false},
];
const rec=Labs.record('mlabs-fish-v1',{name:'',course:'',instructor:'',date:'',checks:{},notes:{},quiz:null});
function checkProgress(){
  const done={...rec.data.checks}; let ch=false;
  CHECKS.forEach(c=>{ if(!done[c.id] && c.test()){ done[c.id]=new Date().toISOString(); ch=true; event('OPER',`Checkpoint complete: ${c.lab}: ${c.text}`); } });
  if(ch) rec.set({checks:done});
}
function renderRecord(){
  const d=rec.data, n=CHECKS.filter(c=>d.checks[c.id]).length;
  $('#progressText').textContent=`${n} / ${CHECKS.length} checkpoints`; $('#progressBar').style.width=(100*n/CHECKS.length)+'%';
  $$('.checkpoint').forEach(el=>el.classList.toggle('done',!!d.checks[el.dataset.check]));
  $('#recSummary').innerHTML=CHECKS.map(c=>`<li class="${d.checks[c.id]?'done':''}"><span>${d.checks[c.id]?'✓':'○'}</span><span><b>${c.lab}</b> · ${esc(c.text)}${c.id==='quiz'&&d.quiz?` (${d.quiz.score}/${d.quiz.total})`:''}</span></li>`).join('');
}
function buildRecord(){
  const d=rec.data;
  [['#recName','name'],['#recCourse','course'],['#recInstructor','instructor'],['#recDate','date']].forEach(([id,k])=>{ const el=$(id); el.value=d[k]||''; el.addEventListener('input',()=>rec.set({[k]:el.value})); });
  if(!d.date){ const t=new Date().toISOString().slice(0,10); $('#recDate').value=t; rec.set({date:t}); }
  $$('textarea[data-note]').forEach(t=>{ t.value=(d.notes||{})[t.dataset.note]||''; t.addEventListener('input',()=>rec.set({notes:{...rec.data.notes,[t.dataset.note]:t.value}})); });
  $('#btnSaveFile').addEventListener('click',()=>rec.download(`fish-line-lab-record${rec.data.name?'-'+rec.data.name.replace(/\W+/g,'-'):''}.json`));
  $('#fileLoad').addEventListener('change',e=>{ const f=e.target.files[0]; if(f) rec.load(f).then(()=>location.reload()).catch(()=>alert('That file is not a valid lab record.')); });
  $('#btnPrint').addEventListener('click',()=>window.print());
  $('#btnClear').addEventListener('click',()=>{ if(confirm('Clear your name, notes, checkpoints and quiz score from this browser?')){ rec.clear(); location.reload(); } });
  rec.onChange(renderRecord); renderRecord();
}
const QUIZ=[
  {q:'Why does a catcher-processor hold the catch in RSW tanks?', options:['To keep fish alive for sale','To keep fish near 0 °C until the factory can process them','To add weight for stability','To wash off parasites'], answer:1, why:'Refrigerated seawater chills the catch quickly and keeps quality up while it waits for the line.'},
  {q:'What happens to undersize fish on this line?', options:['They go overboard','They are packed anyway','DV-201 diverts them to the fishmeal plant','The H&G machine rejects them'], answer:2, why:'The check-weigher grades each fish; the gate drops light ones to the fishmeal chute.'},
  {q:'MD-401 flags a fish. How does the PLC know when to fire RJ-401?', options:['A camera finds the fish','It counts encoder pulses until the fish has travelled to the nozzle','It fires immediately','The operator presses a button'], answer:1, why:'The PLC tracks the fish in a shift register using encoder distance from the detector to the nozzle.'},
  {q:'Why is PE-402 (reject confirm) important?', options:['It counts good fish','It proves the reject actually happened, catching slips, timing errors and low air','It measures temperature','It is required for the labeller'], answer:1, why:'Trusting the timing alone hides failures; confirmation turns a silent miss into an alarm.'},
  {q:'A metal-detector test piece is NOT rejected. What must QA do?', options:['Nothing, one miss is normal','Hold and re-check all product since the last passed verification','Only re-test tomorrow','Raise the reject air pressure'], answer:1, why:'Verification failure means every carton since the last good check may contain undetected metal.'},
  {q:'Freezer capacity drops and fish leave the tunnel too warm. What does PLC-1 do in this lab?', options:['Stops the compressor','Slows the line so each fish spends longer in the freezer','Raises SP_CORE','Nothing'], answer:1, why:'Dwell time in the tunnel is set by belt speed: slower belt, colder fish.'},
  {q:'You open the H&G guard door and the blades keep running. Most likely?', options:['Encoder slip','Guard switch ZS-301 failed closed or bypassed','Low air pressure','Ammonia leak'], answer:1, why:'If the switch reports "closed" while the door is open, the interlock has silently failed.'},
  {q:'AT-501 reaches 150 ppm. What should happen automatically?', options:['Line speeds up','Compressor isolated and emergency vent fan started','Labeller stops','Nothing until an operator acts'], answer:1, why:'High-high ammonia trips and isolates the plant and ventilates the space.'},
  {q:'An attacker writes SP_CORE = 0 °C. Why is that dangerous?', options:['It freezes the fish too hard','The PLC stops treating warm fish as a CCP failure, so under-frozen product can ship','It stops the compressor','It changes the lot code'], answer:1, why:'Moving a critical limit silently disables the food-safety control.'},
  {q:'Which defense stops a program download from a compromised HMI?', options:['Network segmentation','Modbus allowlist','PLC key switch in RUN','None'], answer:2, why:'The HMI is a trusted host inside OT. Only the physical key position refuses the download.'},
  {q:'Ransomware encrypts the Level 3 production server. Why does packing stop?', options:['The PLC is encrypted','The labeller cannot get lot codes for traceability','The freezer warms up','The metal detector fails'], answer:1, why:'Production depends on Level 3 data. Plan a manual fallback and keep offline backups.'},
  {q:'Under the FDA seafood HACCP rule, a critical control point needs…', options:['Only a sensor','A critical limit, monitoring, corrective actions, verification and records','Only a written policy','An IDS'], answer:1, why:'Those elements together are what make a CCP controlled and auditable.'},
];
const GLOSSARY=[
  ['Catcher-processor','Factory trawler','A fishing vessel that catches, processes and freezes fish on board.'],
  ['RSW','Refrigerated seawater','Chilled seawater tanks that hold the catch near 0 °C before processing.'],
  ['H&G','Headed and gutted','Product form with the head and viscera removed. Yield is about 60–65 % of whole weight.'],
  ['Fishmeal plant','Turns by-products into meal','Processes heads, guts and rejected fish into fishmeal and fish oil, so less goes overboard.'],
  ['IQF','Individually quick frozen','Each fish freezes separately in a blast of very cold air on a moving belt.'],
  ['HACCP','Hazard Analysis and Critical Control Points','A food-safety system built around controlling specific hazards at specific points.'],
  ['CCP','Critical control point','A step where control is essential to prevent or eliminate a food-safety hazard.'],
  ['Critical limit','The line a CCP must not cross','For example, a core temperature at or below −18 °C at the freezer exit.'],
  ['Verification','Proving the control works','For example, passing certified test pieces through the metal detector on a schedule.'],
  ['Check-weigher','In-line scale','Weighs every item on a moving belt so it can be graded or rejected.'],
  ['Photo-eye','Light-beam sensor','Detects an object breaking the beam. Used for counting, timing and confirmation.'],
  ['Encoder','Pulse counter on a shaft or wheel','Lets the PLC measure how far the belt has moved.'],
  ['Shift register','PLC tracking table','Remembers which item needs action as it moves down the line.'],
  ['Reject confirmation','Proof a reject happened','A sensor that checks the rejected item actually reached the reject bin.'],
  ['Guard interlock','Switch on a machine guard','Stops dangerous motion when the guard is open. Must be tested and never bypassed.'],
  ['Safety relay','Dedicated safety controller','Dual-channel, self-checking circuit for E-stops and guards, independent of the PLC.'],
  ['Ammonia (NH₃)','Industrial refrigerant','Efficient but toxic. OSHA PEL is 50 ppm and the NIOSH IDLH is 300 ppm.'],
  ['IDLH','Immediately dangerous to life or health','A concentration where escape could be impaired or death could result.'],
  ['Lot code','Traceability ID on each carton','Links product to its haul, time, line and records, which makes recalls possible.'],
  ['MES / production server','Level 3 system','Plans production and holds lot, label, yield and HACCP data.'],
  ['Modbus/TCP','Industrial protocol on port 502','No authentication: anyone who reaches it can read and write.'],
  ['Ransomware','Malware that encrypts data for extortion','Often hits Level 3–4 IT, and that can still stop production.'],
  ['Offline backup','Copy that ransomware cannot reach','Stored disconnected and tested so systems can be rebuilt fast.'],
  ['ISA-18.2','Alarm management standard','Defines alarm states and the alarm life cycle.'],
];
function buildQuiz(){ Labs.quiz($('#quizBox'),QUIZ,(score,total)=>{ rec.set({quiz:{score,total,at:new Date().toISOString()}}); if(score/total>=0.8 && !rec.data.checks.quiz) rec.set({checks:{...rec.data.checks,quiz:new Date().toISOString()}}); }); }

/* =========================================================
   Try-it buttons, loop, init
   ========================================================= */
let showTab=()=>{};
function tryIt(id){
  if(id==='startup'){ resetLine(); }
  if(id==='tracking'){ showTab('tab-ladder'); S.xray=true; syncOperator(); }
  if(id==='mdtest'){ showTab('tab-alarms'); }
  if(id==='guard'){ select('HG'); }
  if(id==='nh3'){ setFault('F6',true); showTab('tab-trends'); }
  if(id==='cyber'){ showTab('tab-lab'); }
  if(!S.plc.run && !S.plc.trip && id!=='nh3' && id!=='cyber'){ S.pb.start=true; S.pbT.start=S.t; }
  renderLab();
  $('#simulator').scrollIntoView({behavior:'smooth'});
}
let last=performance.now(), uiAcc=0, slowAcc=0;
function frame(now){
  const dtReal=Math.min(0.1,(now-last)/1000); last=now;
  let rem=dtReal*S.speed; while(rem>1e-6){ const h=Math.min(rem,0.04); tick(h); rem-=h; }
  renderScene(dtReal);
  uiAcc+=dtReal; slowAcc+=dtReal;
  if(uiAcc>=0.2){ uiAcc=0; renderDisplays(); renderReadouts(); renderLadder(); renderAlarms(); renderEvents(); renderModbus(); renderTrends(); syncLight(); }
  if(slowAcc>=0.5){ slowAcc=0; if(!$('#tab-io').hidden) renderIO(); renderInspector(); checkProgress(); if($('#tab-lab').hidden===false) renderNet(); }
  requestAnimationFrame(frame);
}
function init(){
  buildScene(); resetLine();
  buildOperator(); buildLadder(); buildLab(); buildLegends(); buildRecord(); buildQuiz();
  Labs.glossary($('#glossaryGrid'),GLOSSARY);
  showTab=Labs.tabs($('#consoleTabs'));
  $$('#consoleTabs [role=tab]').forEach(b=>b.addEventListener('click',()=>{ if(b.dataset.tab==='tab-io') renderIO(); setTimeout(renderTrends,0); }));
  $('#alarmTable').addEventListener('click',e=>{ const b=e.target.closest('[data-ack]'); if(b && hmiOnline('ACK')) ack(b.dataset.ack); });
  $('#ackAll').addEventListener('click',()=>{ if(hmiOnline('ACK')) Object.keys(S.alarms).forEach(ack); });
  $$('[data-try]').forEach(b=>b.addEventListener('click',()=>tryIt(b.dataset.try)));
  document.addEventListener('themechange',renderTrends);
  syncOperator(); select('HG');
  requestAnimationFrame(t=>{ last=t; requestAnimationFrame(frame); });
}
document.addEventListener('DOMContentLoaded',init);
})();
