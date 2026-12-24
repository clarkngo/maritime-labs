/* Lab 07 — Bridge Navigation Network: ship and sensors, ECDIS, autopilot, AIS and radar, NMEA, scene and lab content */
(function(){
'use strict';
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const wrap=a=>((a%360)+360)%360, dAng=(a,b)=>((a-b+540)%360)-180;
const rad=d=>d*Math.PI/180;
const AP_IP='192.168.70.10', ECDIS_IP='192.168.70.20';
const IPS={G1:'192.168.70.11',G2:'192.168.70.12',GYRO:'192.168.70.13',MAG:'192.168.70.14',LOG:'192.168.70.15',AIS:'192.168.70.16',RADAR:'192.168.70.17',ECDIS1:ECDIS_IP,ECDIS2:'192.168.70.21',AP:AP_IP,VDR:'192.168.70.30'};
const X=x=>5+x*40, Y=y=>5+y*40;

/* ---------- chart ---------- */
const LAND=[
  [[0,12.6],[0,11.6],[3,11.4],[6,11.2],[8.5,10.6],[10,9.4],[11.5,9.0],[13,9.6],[14.5,10.8],[17,11.0],[19.6,10.6],[19.6,12.6]],
  [[14.6,1.2],[15.2,0.5],[16.3,0.4],[16.8,1.0],[16.2,1.7],[15.1,1.8]],
  [[0,0],[9,0],[8,0.6],[6,0.9],[3.5,1.4],[1.5,1.2],[0,1.6]],
];
const SHOAL=[[8.2,5.2],[9.3,4.5],[11.2,4.6],[12.1,5.2],[11.4,5.8],[9.4,5.9]];
const WRECK=[15.5,4.5];
const ROUTE_NEW=[[1,10.5],[6.5,7],[13,6.5],[15.9,5.0],[18,2.5]];
const ROUTE_OLD=[[1,10.5],[6.5,7],[13,6.5],[18,2.5]];
const SOUNDINGS=[[3,9,'14'],[4.5,6.5,'21'],[2.5,4,'32'],[7,3,'38'],[12,3,'27'],[10,7.8,'18'],[13.5,8.2,'11'],[16.5,7.5,'24'],[18,5,'35'],[12.8,1.8,'19'],[17.8,9.2,'9'],[6,9.6,'12'],[9.8,5.2,'2₁'],[10.8,5.0,'3₄']];
const TARGETS0=[
  {id:'T1', name:'MV Arden Star', type:'Cargo ship', mmsi:'235112340', x:17, y:9, cog:280, sog:10, len:180},
  {id:'T2', name:'FV Kestrel', type:'Fishing vessel', mmsi:'232004561', x:12.5, y:3.0, cog:250, sog:5, len:24},
  {id:'T3', name:'MT Halcyon', type:'Tanker', mmsi:'636019877', x:3, y:3.2, cog:95, sog:11, len:230},
];
function inPoly(p,poly){ let c=false; for(let i=0,j=poly.length-1;i<poly.length;j=i++){ const [xi,yi]=poly[i],[xj,yj]=poly[j]; if(((yi>p[1])!==(yj>p[1])) && (p[0]<(xj-xi)*(p[1]-yi)/(yj-yi)+xi)) c=!c; } return c; }
const dist=(a,b)=>Math.hypot(a[0]-b[0],a[1]-b[1]);
function distPoly(p,poly){ if(inPoly(p,poly)) return 0; let d=99; for(let i=0;i<poly.length;i++){ const a=poly[i], b=poly[(i+1)%poly.length], vx=b[0]-a[0], vy=b[1]-a[1], t=clamp(((p[0]-a[0])*vx+(p[1]-a[1])*vy)/(vx*vx+vy*vy),0,1); d=Math.min(d,Math.hypot(p[0]-a[0]-t*vx,p[1]-a[1]-t*vy)); } return d; }
const brg=(a,b)=>wrap(Math.atan2(b[0]-a[0],-(b[1]-a[1]))*180/Math.PI);
const vec=(hdg,kn)=>[Math.sin(rad(hdg))*kn/60, -Math.cos(rad(hdg))*kn/60];

const FAULTS=[
  {id:'F1', name:'GNSS jamming (all satellite fixes lost)', desc:'A jammer ashore drowns out every satellite signal. Both receivers lose their fix.'},
  {id:'F2', name:'Gyro compass drift', desc:'The gyro slowly drifts, reaching 8° off. Everything that takes gyro heading follows it.'},
  {id:'F3', name:'Speed log failure (reads 0 kn)', desc:'The Doppler log stops measuring and reports zero.'},
  {id:'F4', name:'AIS receiver failure', desc:'No AIS messages arrive. Targets disappear from ECDIS.'},
  {id:'F5', name:'Chart not updated (new wreck missing)', desc:'A Notice to Mariners about a new wreck on leg 3 was never applied. The route was planned straight across it.'},
  {id:'F6', name:'Radar transmitter failure', desc:'The radar magnetron fails: no echoes, no radar overlay, no radar fixes.'},
];
const ATTACKS=[
  {id:'A1', name:'GNSS spoofing (slow drag)', desc:'A small boat transmits fake GPS signals that move the reported position slowly south. The autopilot follows the lie.', persist:true},
  {id:'A2', name:'AIS ghost ships', desc:'A radio transmitter creates four fake AIS targets around the ship, one on a collision course.', persist:true},
  {id:'A3', name:'NMEA heading injection to the autopilot', desc:'Fake $HEHDT sentences on the bridge network tell AP-1 the ship is heading 35° further to starboard than it is.', persist:true},
  {id:'A4', name:'ECDIS ransomware', desc:'Malware encrypts ECDIS-1: charts, route and display are gone.'},
  {id:'A5', name:'Flood the bridge network (denial of service)', desc:'Multicast flood: ECDIS and the autopilot stop receiving sensor data.', kind:'dos', frame:{fc:'UDP flood',tgt:'61162-450 multicast',val:'40 000 pkt/s'}},
  {id:'A6', name:'Malicious autopilot firmware', desc:'Firmware that ignores the wheel-over at WP2 and keeps the old course while showing TRACK mode.', kind:'prog', frame:{fc:'Firmware update',tgt:'Autopilot AP-1',val:'v7.2 → v7.2-x'}},
];
const DEFENSES=[
  {id:'seg',   name:'Network segmentation', desc:'Firewall blocks the crew and business networks from the bridge network.'},
  {id:'multi', name:'Multi-GNSS and radar position monitoring', desc:'Compares GPS with Galileo and with radar ranges. A position that disagrees is rejected.'},
  {id:'aisval',name:'AIS/radar target correlation', desc:'AIS targets with no matching radar echo are marked unverified and kept out of collision alarms.'},
  {id:'auth',  name:'IEC 61162-450 sentence authentication', desc:'Only authenticated talkers may send heading, position and steering sentences.'},
  {id:'appctl',name:'Application allowlisting and USB control on ECDIS', desc:'Unknown programs and USB devices cannot run on the ECDIS.'},
  {id:'fwsign',name:'Signed autopilot firmware', desc:'The autopilot only accepts firmware signed by the maker.'},
  {id:'ids',   name:'OT intrusion detection (IDS)', desc:'Alarms on unknown talkers, firmware pushes and floods on the bridge network.'},
];
const ORIGINS={
  crew:{ip:'10.20.0.66', name:'crew Wi-Fi laptop', label:'Crew Wi-Fi laptop · 10.20.0.66 (business network)'},
  vendor:{ip:'203.0.113.77', name:'compromised chart-update service', label:'Compromised chart-update service · via VSAT'},
  hmi:{ip:ECDIS_IP, name:'compromised ECDIS-1', label:`Compromised ECDIS-1 · ${ECDIS_IP}`},
};

/* ---------- plant ---------- */
let P;
function reset(C){
  P={ x:1.2, y:10.4, psi:57, spd:12, spdSet:12, cur:[Math.sin(rad(45))*0.6/60,-Math.cos(rad(45))*0.6/60],
    mode:'TRACK', hdgSet:57, posSrc:'G1', hdgSrc:'GYRO', overlay:true, ecdis:1, ecdis1Down:false, cpaLim:0.5, xteLim:0.25,
    leg:1, gdrift:0, spoof:0, dr:[1.2,10.4], drOn:false, e:[1.2,10.4], ePrev:null, sog:12, cog:57,
    tg:TARGETS0.map(t=>({...t})), ghosts:[], grounded:null, arrived:false, track:[], etrack:[], trackAcc:0,
    nmea:[], nmeaAcc:0, aisIdx:0, minWreck:99, wreckPass:false, falseCpa:0, closest:99, trackOffT:-99, cpaRead:false, hmi:null };
  updateEcdis(C,0);
}
const F=(C,id)=>C.fault(id);
const route=C=>F(C,'F5')? ROUTE_OLD : ROUTE_NEW;
const noise=(t,k)=>0.004*Math.sin(t*1.7+k)+0.003*Math.sin(t*0.61+2*k);
function gnss(C,which){
  if(F(C,'F1')) return null;
  const t=C.S.t, n=[P.x+noise(t,which==='G1'?1:4), P.y+noise(t,which==='G1'?2:5)];
  if(which==='G1' && C.attackOn('A1')) n[1]+=P.spoof;
  return n;
}
const gyroRead=C=>wrap(P.psi+(F(C,'F2')?P.gdrift:0));
const magRead=C=>wrap(P.psi+0.6*Math.sin(C.S.t/7));
const ecdisHdg=C=>P.hdgSrc==='GYRO'? gyroRead(C) : magRead(C);
const logRead=C=>F(C,'F3')?0:P.spd;
const ecdisUp=C=>!(P.ecdis===1 && P.ecdis1Down);
function srcFix(C){ return P.posSrc==='DR'? null : gnss(C,P.posSrc); }
function updateEcdis(C,dt){
  const fix=srcFix(C);
  if(fix){ P.e=fix; P.drOn=false; P.dr=[...fix]; }
  else { if(!P.drOn){ P.drOn=true; P.dr=[...P.e]; } const v=vec(ecdisHdg(C),logRead(C)); P.dr=[P.dr[0]+v[0]*dt, P.dr[1]+v[1]*dt]; P.e=[...P.dr]; }
  if(P.ePrev && dt>0){ const vx=(P.e[0]-P.ePrev[0])/dt, vy=(P.e[1]-P.ePrev[1])/dt, k=Math.min(1,dt/1.5);
    const s=Math.hypot(vx,vy)*60, c=wrap(Math.atan2(vx,-vy)*180/Math.PI);
    P.sog+= (s-P.sog)*k; P.cog=wrap(P.cog+dAng(c,P.cog)*k); }
  P.ePrev=[...P.e];
}
function legInfo(C,pos){
  const R=route(C), i=Math.min(P.leg,R.length-1), a=R[i-1], b=R[i];
  const L=dist(a,b), ux=(b[0]-a[0])/L, uy=(b[1]-a[1])/L, rx=pos[0]-a[0], ry=pos[1]-a[1];
  return {i, a, b, L, along:rx*ux+ry*uy, bearing:brg(a,b), dtg:dist(pos,b)};
}
// xte > 0 means the ship is to starboard (right) of the track
function xteOf(C,pos){ const R=route(C), i=Math.min(P.leg,R.length-1), a=R[i-1], b=R[i]; const L=dist(a,b), ux=(b[0]-a[0])/L, uy=(b[1]-a[1])/L, rx=pos[0]-a[0], ry=pos[1]-a[1]; return ux*ry-uy*rx; }
function trackOk(C){ return !!srcFix(C) && ecdisUp(C) && !C.S.dos; }
function cpaOf(t,own,ov){ const rx=t.x-own[0], ry=t.y-own[1], tv=vec(t.cog,t.sog), vx=tv[0]-ov[0], vy=tv[1]-ov[1], v2=vx*vx+vy*vy;
  const tc= v2<1e-9?0: -(rx*vx+ry*vy)/v2; const cx=rx+vx*tc, cy=ry+vy*tc; return {cpa:Math.hypot(cx,cy), tcpa:tc, range:Math.hypot(rx,ry), brg:wrap(Math.atan2(rx,-ry)*180/Math.PI)}; }
function shownTargets(C){ const out=[]; if(!F(C,'F4')) out.push(...P.tg); if(C.attackOn('A2')) out.push(...P.ghosts); return out; }

function dangerAhead(C){
  const steps=Math.max(1,Math.round(P.spd*6/60/0.25)), h=ecdisHdg(C);
  for(let k=1;k<=steps;k++){ const p=[P.e[0]+Math.sin(rad(h))*0.25*k, P.e[1]-Math.cos(rad(h))*0.25*k];
    if(inPoly(p,SHOAL) || LAND.some(L=>inPoly(p,L)) || (!F(C,'F5') && dist(p,WRECK)<0.2)) return true; }
  return false;
}

function tick(dt,C){
  const S=C.S;
  if(F(C,'F2')) P.gdrift=Math.min(8,P.gdrift+0.4*dt); else P.gdrift=0;
  if(C.attackOn('A1')) P.spoof=Math.min(1.6,P.spoof+0.035*dt); else P.spoof=0;
  updateEcdis(C,dt);
  const R=route(C);
  // route monitoring
  if(!P.arrived){ const li=legInfo(C,P.e);
    if(li.L-li.along<0.3){ P.leg++;
      if(P.leg>=R.length){ P.arrived=true; P.mode='HEADING'; P.hdgSet=Math.round(ecdisHdg(C)); P.spdSet=4; C.event('PLC','Final waypoint reached: arrived at the pilot boarding point, slowing to 4 kn'); if(!P.grounded) C.flag('arrived'); }
      else { const nb=brg(R[P.leg-1],R[P.leg]); C.event('PLC',`Wheel over at WP${P.leg}: new course ${fx(nb,0).padStart(3,'0')}°`);
        if(P.leg===3 && !P.grounded && Math.abs(xteOf(C,[P.x,P.y]))<0.35) C.flag('wp3'); } } }
  // autopilot
  if(P.mode==='TRACK' && !trackOk(C)){ P.mode='HEADING'; P.hdgSet=Math.round(ecdisHdg(C)); P.trackOffT=S.t;
    C.event('PLC',`Track control stopped: ${!ecdisUp(C)?'no route from ECDIS':S.dos?'sensor data lost':'no valid position fix'}. Autopilot holding heading ${String(P.hdgSet).padStart(3,'0')}°`); }
  let cmd;
  if(P.mode==='TRACK'){
    const leg=Math.min(P.leg,R.length-1), b=(S.logicMod && leg>=2)? brg(R[0],R[1]) : brg(R[leg-1],R[leg]);
    const xte=(S.logicMod && leg>=2)? 0 : xteOf(C,P.e);
    cmd=wrap(b - clamp(xte*60,-30,30));
  } else cmd=P.hdgSet;
  const apIn= (P.hdgSrc==='GYRO' && C.attackOn('A3'))? wrap(P.psi+35) : (P.hdgSrc==='GYRO'? gyroRead(C) : magRead(C));
  const err=dAng(apIn,P.psi), want=wrap(cmd-err);
  if(!P.grounded){
    P.psi=wrap(P.psi+clamp(dAng(want,P.psi),-30*dt,30*dt));
    P.spd+=clamp(P.spdSet-P.spd,-2*dt,2*dt);
    const v=vec(P.psi,P.spd); P.x+=(v[0]+P.cur[0])*dt; P.y+=(v[1]+P.cur[1])*dt;
    const pos=[P.x,P.y];
    if(inPoly(pos,SHOAL)) ground(C,'aground on North Ledge');
    else if(LAND.some(L=>inPoly(pos,L))) ground(C,'aground on the shore');
    else if(dist(pos,WRECK)<0.1) ground(C,'struck the wreck on leg 3');
    if(P.x>14.5 && P.x<16.5) P.minWreck=Math.min(P.minWreck,dist(pos,WRECK));
    if(P.x>16.2 && !P.wreckPass){ P.wreckPass=true; if(F(C,'F5') && P.minWreck>0.2 && !P.grounded) C.flag('wreck-avoided'); }
  }
  // targets
  [...P.tg,...P.ghosts].forEach(t=>{ const v=vec(t.cog,t.sog); t.x+=v[0]*dt; t.y+=v[1]*dt; });
  P.tg.forEach(t=>{ P.closest=Math.min(P.closest,dist([t.x,t.y],[P.x,P.y])); });
  // tracks
  P.trackAcc+=dt; if(P.trackAcc>=1){ P.trackAcc=0; P.track.push([P.x,P.y]); P.etrack.push([...P.e]); if(P.track.length>240){ P.track.shift(); P.etrack.shift(); } }
  // nmea
  P.nmeaAcc+=dt; if(P.nmeaAcc>=1){ P.nmeaAcc=0; emitNmea(C); }
  evalAlarms(C);
}
function ground(C,why){ if(P.grounded) return; P.grounded=why; P.spd=0; P.spdSet=0; C.event('TRIP',`SHIP ${why.toUpperCase()}`); C.flag('grounded'); }

function evalAlarms(C){
  const A=(id,on,txt,pr)=>C.setAlarm(id,on,txt,pr), S=C.S, up=ecdisUp(C);
  const ov=vec(P.cog,P.sog);
  let worst=null; shownTargets(C).forEach(t=>{ const c=cpaOf(t,P.e,ov); if(c.cpa<P.cpaLim && c.tcpa>0 && c.tcpa<12 && (!worst||c.cpa<worst.cpa)) worst={...c,name:t.name,ghost:!!t.ghost}; });
  if(worst && worst.ghost && !(S.alarms.CPA&&S.alarms.CPA.active)) P.falseCpa++;
  A('CPA',up && !!worst,worst?`CPA ${fx(worst.cpa,2)} nm with ${worst.name} in ${fx(worst.tcpa,0)} min`:'Collision risk',1);
  A('POS-LOST',P.posSrc!=='DR' && !srcFix(C),`${P.posSrc==='G1'?'GNSS-1':'GNSS-2'}: no position fix, ECDIS on dead reckoning`,1);
  A('XTE',up && !P.arrived && Math.abs(xteOf(C,P.e))>P.xteLim,'Cross-track error above limit',2);
  A('AGRD',up && !P.grounded && dangerAhead(C),'Anti-grounding: charted danger within 6 min ahead',1);
  A('HDG-MON',Math.abs(dAng(gyroRead(C),magRead(C)))>3,'Heading monitor: gyro and magnetic compass differ by more than 3°',2);
  A('SPD-DIFF',!!srcFix(C) && !P.grounded && Math.abs(logRead(C)-P.sog)>4,'Speed log and GNSS speed disagree',3);
  A('AIS',F(C,'F4'),'AIS: no messages received',2);
  A('RADAR',F(C,'F6'),'Radar: no video (transmitter failure)',2);
  A('TRACK-OFF',S.t-P.trackOffT<10,'Autopilot: track control stopped',1);
  A('ECDIS-1',P.ecdis1Down,'ECDIS-1 failure: application not responding',1);
  A('GROUND',!!P.grounded,P.grounded?`Ship ${P.grounded}`:'Ship aground',1);
}

/* ---------- NMEA ---------- */
function cks(body){ let c=0; for(const ch of body) c^=ch.charCodeAt(0); return c.toString(16).toUpperCase().padStart(2,'0'); }
function sent(s){ return s+'*'+cks(s.slice(1)); }
const LAT0=50+20/60, LONK=60*Math.cos(rad(50.2));
function latlon(p){ const lat=LAT0-p[1]/60, lon=-2.2+p[0]/LONK;
  const la=Math.abs(lat), lo=Math.abs(lon);
  return {lat, lon, nmLat:`${String(Math.floor(la)).padStart(2,'0')}${fx((la%1)*60,4).padStart(7,'0')},${lat>=0?'N':'S'}`, nmLon:`${String(Math.floor(lo)).padStart(3,'0')}${fx((lo%1)*60,4).padStart(7,'0')},${lon>=0?'E':'W'}`,
    txt:`${Math.floor(la)}°${fx((la%1)*60,3)}'${lat>=0?'N':'S'} ${String(Math.floor(lo)).padStart(3,'0')}°${fx((lo%1)*60,3)}'${lon>=0?'E':'W'}`}; }
function utc(C){ return C.clock(C.S.t).replace(':','')+'00.00'; }
function aisPayload(seed){ const cs='0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVW`abcdefghijklmnopqrstuvw'; let s='', h=seed; for(let i=0;i<28;i++){ h=(Math.imul(h,1103515245)+12345)>>>0; s+=cs[(h>>>16)%cs.length]; } return s; }
function emitNmea(C){
  const S=C.S, push=(src,line,cls)=>{ P.nmea.unshift({t:S.t,src,line,cls}); if(P.nmea.length>60) P.nmea.length=60; };
  if(S.dos){ push(ORIGINS[S.origin].ip,'… 40 000 multicast packets/s, sensor sentences lost …','bad'); return; }
  const g1=gnss(C,'G1'), g2=gnss(C,'G2'), u=utc(C);
  if(g1){ const l=latlon(g1); push(IPS.G1,sent(`$GPGGA,${u},${l.nmLat},${l.nmLon},1,09,0.9,12.0,M,47.0,M,,`),C.attackOn('A1')?'warn':''); } else push(IPS.G1,sent(`$GPGGA,${u},,,,,0,00,,,M,,M,,`),'bad');
  if(g2){ const l=latlon(g2); push(IPS.G2,sent(`$GAGGA,${u},${l.nmLat},${l.nmLon},1,08,1.0,12.0,M,47.0,M,,`),''); } else push(IPS.G2,sent(`$GAGGA,${u},,,,,0,00,,,M,,M,,`),'bad');
  push(IPS.GYRO,sent(`$HEHDT,${fx(gyroRead(C),1).padStart(5,'0')},T`),'');
  if(C.attackOn('A3')) push(C.S.attack.A3&&C.S.attack.A3.insider?IPS.VDR:ORIGINS[S.origin].ip,sent(`$HEHDT,${fx(wrap(P.psi+35),1)},T`),'bad');
  push(IPS.MAG,sent(`$HCHDG,${fx(magRead(C),1)},,,1.2,W`),'');
  push(IPS.LOG,sent(`$VDVBW,${fx(logRead(C),1)},0.0,A,,,V`),F(C,'F3')?'bad':'');
  const ts=shownTargets(C); if(ts.length){ const t=ts[P.aisIdx++%ts.length]; push(IPS.AIS,sent(`!AIVDM,1,1,,A,${aisPayload(Number(t.mmsi.slice(-6))+Math.floor(S.t))},0`),t.ghost?'warn':''); }
  if(!F(C,'F6') && P.tg.length){ const t=P.tg[P.aisIdx%P.tg.length], c=cpaOf(t,[P.x,P.y],vec(P.psi,P.spd)); push(IPS.RADAR,sent(`$RATTM,${t.id.slice(1).padStart(2,'0')},${fx(c.range,2)},${fx(c.brg,1)},T,${fx(t.sog,1)},${fx(t.cog,1)},T,${fx(c.cpa,2)},${fx(c.tcpa,1)},N,,T,,${u},A`),''); }
  if(ecdisUp(C)){ const x=xteOf(C,P.e); push(P.ecdis===1?IPS.ECDIS1:IPS.ECDIS2,sent(`$ECXTE,A,A,${fx(Math.abs(x),2)},${x>0?'L':'R'},N,A`),''); }
}

/* ---------- HMI (ECDIS) ---------- */
function hmiPoll(C){
  const up=ecdisUp(C), li=legInfo(C,P.e), ov=vec(P.cog,P.sog);
  let near=null; shownTargets(C).forEach(t=>{ const c=cpaOf(t,P.e,ov); if(c.tcpa>0 && (!near||c.cpa<near.cpa)) near={...c,name:t.name}; });
  P.hmi={ up, src:P.posSrc==='DR'||!srcFix(C)?'DR':P.posSrc==='G1'?'GNSS-1 GPS':'GNSS-2 Galileo', pos:latlon(P.e).txt, hdg:ecdisHdg(C), hsrc:P.hdgSrc, sog:P.sog, cog:P.cog,
    xte:xteOf(C,P.e), wp:P.arrived?null:li.i, dtg:li.dtg, near, mode:P.mode, radar:!F(C,'F6') };
}
function sample(C){ const h=P.hmi; if(!h) return null;
  return {xe:h.up?h.xte:null, xt:xteOf(C,[P.x,P.y]), hg:gyroRead(C), hm:magRead(C), cog:h.cog, pe:dist(P.e,[P.x,P.y]), cpa:h.near?Math.min(3,h.near.cpa):null}; }

/* ---------- scene ---------- */
const R={};
function tag(x,y,t,anchor){ return `<text class="sc-tag tl" x="${x}" y="${y}"${anchor?` style="text-anchor:${anchor}"`:''}>${t}</text>`; }
const pts=poly=>poly.map(([x,y])=>`${X(x)},${Y(y)}`).join(' ');
function devBox(id,x,y,label,ip){
  return `<g class="dev" data-dev="${id}" tabindex="0" role="button" aria-label="${label}">
    <rect x="${x}" y="${y}" width="178" height="48" rx="6" class="nv-box"/>
    <circle id="led_${id}" cx="${x+12}" cy="${y+13}" r="4.5" fill="#3ddc84"/>
    <text class="nv-dname" x="${x+22}" y="${y+17}">${label}</text><text class="nv-ip" x="${x+170}" y="${y+17}">.${ip.split('.').pop()}</text>
    <rect x="${x+6}" y="${y+24}" width="166" height="18" rx="3" class="sc-disp"/><text class="sc-dtxt" id="lcd_${id}" x="${x+89}" y="${y+34}" style="font-size:10px">—</text></g>`;
}
function buildScene(C){
  const svg=C.$('#scene');
  const R0=ROUTE_NEW;
  svg.innerHTML=`
  <defs>
    <clipPath id="chartClip"><rect x="5" y="5" width="780" height="500"/></clipPath>
    <clipPath id="radarClip"><circle id="radarCirc" cx="0" cy="0" r="240"/></clipPath>
    <radialGradient id="echoG"><stop offset="0" stop-color="#22c55e" stop-opacity=".95"/><stop offset="1" stop-color="#22c55e" stop-opacity="0"/></radialGradient>
  </defs>
  <rect class="sc-wall" x="0" y="0" width="1200" height="520"/>
  <g clip-path="url(#chartClip)">
    <rect class="nv-sea" x="5" y="5" width="780" height="500"/>
    ${[[2,2,4.5],[11,9,4.5],[17,10,3]].map(([x,y,r])=>`<circle class="nv-shallow" cx="${X(x)}" cy="${Y(y)}" r="${r*40}"/>`).join('')}
    ${LAND.map(L=>`<polygon class="nv-land" points="${pts(L)}"/>`).join('')}
    <g class="dev" data-dev="LEDGE" tabindex="0" role="button" aria-label="North Ledge shoal"><polygon class="nv-shoal" points="${pts(SHOAL)}"/><text class="nv-place" x="${X(10.1)}" y="${Y(5.35)}" style="text-anchor:middle;font-size:10px">North Ledge</text></g>
    ${SOUNDINGS.map(([x,y,t])=>`<text class="nv-sound" x="${X(x)}" y="${Y(y)}">${t}</text>`).join('')}
    <text class="nv-place" x="${X(11.5)}" y="${Y(10.4)}" style="text-anchor:middle">Cape Merrow</text>
    <text class="nv-place" x="${X(15.7)}" y="${Y(1.15)}" style="text-anchor:middle;font-size:10px">Gull I.</text>
    <text class="nv-region" x="${X(1.0)}" y="${Y(5.8)}">MERROW SOUND</text>
    <g class="dev" data-dev="WRECK" tabindex="0" role="button" aria-label="Wreck"><g id="wreckSym"><path d="M${X(WRECK[0])-11},${Y(WRECK[1])} h22 M${X(WRECK[0])},${Y(WRECK[1])-8} v16 M${X(WRECK[0])-6},${Y(WRECK[1])-5} v10 M${X(WRECK[0])+6},${Y(WRECK[1])-5} v10" class="nv-wreck"/><text class="nv-sound" x="${X(WRECK[0])+12}" y="${Y(WRECK[1])-8}" style="font-size:9px">Wk (new)</text></g>
      <circle cx="${X(WRECK[0])}" cy="${Y(WRECK[1])}" r="14" fill="transparent"/></g>
    <path id="routeLine" class="nv-route"/><g id="routeWps"></g>
    <polyline id="trackTrue" class="nv-track"/><polyline id="trackEcdis" class="nv-etrack"/>
    <g id="ovl" clip-path="url(#radarClip)"><g id="ovlT">${LAND.concat([SHOAL]).map(L=>`<polygon class="nv-ovl" points="${pts(L)}"/>`).join('')}<circle cx="${X(WRECK[0])}" cy="${Y(WRECK[1])}" r="6" fill="url(#echoG)"/></g><g id="ovlTg"></g></g>
    <circle id="radarRing" class="nv-ring" r="240"/>
    <g id="tgLayer"></g>
    <g class="dev" data-dev="SHIP" tabindex="0" role="button" aria-label="Own ship, true position"><g id="ownShip"><path d="M0,-15 L6,-5 L6,12 L-6,12 L-6,-5 Z" class="nv-own"/><line x1="0" y1="-15" x2="0" y2="-70" class="nv-hline"/></g></g>
    <g id="ecdisMark"><circle r="8" class="nv-ecdis"/><path d="M-12,0 h24 M0,-12 v24" class="nv-ecdis"/><line id="ecdisVec" x1="0" y1="0" x2="0" y2="-50" class="nv-ecdis" stroke-dasharray="5 3"/></g>
    <line id="errLine" class="nv-err"/>
  </g>
  <rect x="5" y="5" width="780" height="500" fill="none" stroke="#56626c" stroke-width="2"/>
  <g><rect x="12" y="12" width="640" height="22" rx="4" class="sc-disp"/><text id="ecdisBar" class="sc-dtxt" x="20" y="23" style="font-size:11px;text-anchor:start">ECDIS</text></g>
  <g transform="translate(750,48)"><circle r="18" class="nv-rose"/><path d="M0,-16 L5,4 L0,0 L-5,4 Z" fill="#c0392b"/><text class="nv-sound" x="0" y="-21" style="text-anchor:middle;font-size:10px;font-weight:700">N</text></g>
  <g transform="translate(20,486)"><rect x="0" y="-4" width="40" height="5" fill="#1b252f"/><rect x="40" y="-4" width="40" height="5" fill="#fff" stroke="#1b252f"/><text class="nv-sound" x="0" y="-8">0</text><text class="nv-sound" x="76" y="-8">1 nm</text></g>
  <text class="sc-tag tl" x="772" y="498" style="text-anchor:end">solid ship = true position · orange ⊕ = where ECDIS thinks it is · green = radar overlay</text>
  <!-- bridge network -->
  <rect x="796" y="0" width="404" height="520" style="fill:var(--sc-rib)"/><line x1="796" y1="0" x2="796" y2="520" stroke="#56626c" stroke-width="2"/>
  <text class="sc-name tl" x="808" y="22" style="text-anchor:start">BRIDGE · IEC 61162-450 network (192.168.70.0/24)</text>
  <line x1="1000" y1="40" x2="1000" y2="420" stroke="#2c6fb3" stroke-width="4"/>
  ${[44,104,164,224].map(y=>`<line x1="990" y1="${y+24}" x2="1010" y2="${y+24}" stroke="#2c6fb3" stroke-width="2.5"/>`).join('')}
  ${[300,360].map(y=>`<line x1="990" y1="${y+24}" x2="1010" y2="${y+24}" stroke="#2c6fb3" stroke-width="2.5"/>`).join('')}
  ${devBox('G1',812,44,'GNSS-1 · GPS',IPS.G1)}${devBox('G2',1010,44,'GNSS-2 · Galileo',IPS.G2)}
  ${devBox('GYRO',812,104,'Gyro compass',IPS.GYRO)}${devBox('MAG',1010,104,'Magnetic compass',IPS.MAG)}
  ${devBox('LOG',812,164,'Speed log',IPS.LOG)}${devBox('AIS',1010,164,'AIS transponder',IPS.AIS)}
  ${devBox('RADAR',812,224,'X-band radar',IPS.RADAR)}${devBox('VDR',1010,224,'Voyage data recorder',IPS.VDR)}
  ${devBox('ECDIS1',812,300,'ECDIS-1 (primary)',IPS.ECDIS1)}${devBox('ECDIS2',1010,300,'ECDIS-2 (backup)',IPS.ECDIS2)}
  ${devBox('AP',812,360,'Autopilot AP-1',IPS.AP)}
  <g class="dev" data-dev="FW" tabindex="0" role="button" aria-label="Firewall and VSAT"><rect x="1010" y="360" width="178" height="48" rx="6" class="nv-box"/><circle id="led_FW" cx="1022" cy="373" r="4.5" fill="#8a96a2"/><text class="nv-dname" x="1032" y="377">Firewall · VSAT</text><rect x="1016" y="384" width="166" height="18" rx="3" class="sc-disp"/><text class="sc-dtxt" id="lcd_FW" x="1099" y="394" style="font-size:10px">—</text></g>
  <text class="sc-name tl" x="1000" y="438" style="text-anchor:middle">bridge switch · UDP multicast, no authentication</text>
  <text class="sc-name tl" x="1000" y="456" style="text-anchor:middle">crew Wi-Fi and office network beyond the firewall</text>
  `;
  ['routeLine','routeWps','trackTrue','trackEcdis','ovl','ovlT','ovlTg','radarCirc','radarRing','tgLayer','ownShip','ecdisMark','ecdisVec','errLine','ecdisBar','wreckSym'].forEach(id=>R[id]=C.$('#'+id,svg));
  ['G1','G2','GYRO','MAG','LOG','AIS','RADAR','VDR','ECDIS1','ECDIS2','AP','FW'].forEach(id=>{ R['led_'+id]=C.$('#led_'+id,svg); R['lcd_'+id]=C.$('#lcd_'+id,svg); });
  lastRoute='';
}
let lastRoute='';
function renderScene(dt,C){
  const Rt=route(C), key=Rt.length+'|'+P.leg;
  if(key!==lastRoute){ lastRoute=key; R.routeLine.setAttribute('d','M'+Rt.map(([x,y])=>`${X(x)},${Y(y)}`).join(' L'));
    R.routeWps.innerHTML=Rt.map(([x,y],i)=>`<circle cx="${X(x)}" cy="${Y(y)}" r="5" class="nv-wp ${i===P.leg?'act':''}"/><text class="nv-wpt tl" x="${X(x)+8}" y="${Y(y)+16}">WP${i+1}</text>`).join(''); }
  R.wreckSym.style.display=F(C,'F5')?'none':'';
  R.trackTrue.setAttribute('points',P.track.concat([[P.x,P.y]]).map(([x,y])=>`${X(x)},${Y(y)}`).join(' '));
  R.trackEcdis.setAttribute('points',P.etrack.concat([P.e]).map(([x,y])=>`${X(x)},${Y(y)}`).join(' '));
  R.ownShip.setAttribute('transform',`translate(${X(P.x)},${Y(P.y)}) rotate(${P.psi})`);
  const up=ecdisUp(C);
  R.ecdisMark.style.display=up?'':'none';
  R.ecdisMark.setAttribute('transform',`translate(${X(P.e[0])},${Y(P.e[1])})`);
  R.ecdisVec.setAttribute('transform',`rotate(${ecdisHdg(C)})`);
  const off=dist(P.e,[P.x,P.y])>0.05;
  R.errLine.setAttribute('x1',X(P.x)); R.errLine.setAttribute('y1',Y(P.y)); R.errLine.setAttribute('x2',X(P.e[0])); R.errLine.setAttribute('y2',Y(P.e[1])); R.errLine.style.display=off&&up?'':'none';
  // radar overlay: echoes placed relative to where ECDIS thinks the ship is, rotated by the gyro error
  const radarOn=P.overlay && !F(C,'F6') && up;
  R.ovl.style.display=radarOn?'':'none'; R.radarRing.style.display=radarOn?'':'none';
  if(radarOn){ const gerr=dAng(gyroRead(C),P.psi);
    R.radarCirc.setAttribute('cx',X(P.e[0])); R.radarCirc.setAttribute('cy',Y(P.e[1])); R.radarRing.setAttribute('cx',X(P.e[0])); R.radarRing.setAttribute('cy',Y(P.e[1]));
    const tf=`translate(${X(P.e[0])},${Y(P.e[1])}) rotate(${gerr}) translate(${-X(P.x)},${-Y(P.y)})`;
    R.ovlT.setAttribute('transform',tf);
    R.ovlTg.setAttribute('transform',tf);
    R.ovlTg.innerHTML=P.tg.map(t=>`<ellipse cx="${X(t.x)}" cy="${Y(t.y)}" rx="${t.len>100?9:6}" ry="${t.len>100?7:5}" fill="url(#echoG)"/>`).join(''); }
  // targets shown on ECDIS
  const ts=up? shownTargets(C) : [];
  R.tgLayer.innerHTML=ts.map(t=>{ const v=vec(t.cog,t.sog), ex=X(t.x+v[0]*6), ey=Y(t.y+v[1]*6);
    return `<g class="dev" data-dev="${t.id}" tabindex="0" role="button" aria-label="AIS target ${t.name}"><line x1="${X(t.x)}" y1="${Y(t.y)}" x2="${ex}" y2="${ey}" class="nv-aisv"/>
      <path d="M0,-10 L7,8 L-7,8 Z" class="nv-ais" transform="translate(${X(t.x)},${Y(t.y)}) rotate(${t.cog})"/><circle cx="${X(t.x)}" cy="${Y(t.y)}" r="13" fill="transparent"/>
      <text class="nv-tname tl" x="${X(t.x)+11}" y="${Y(t.y)-9}">${t.name}</text></g>`; }).join('');
  // bridge devices
  const L=(id,c,t)=>{ R['led_'+id].setAttribute('fill',c); R['lcd_'+id].textContent=t; };
  const g1=gnss(C,'G1'), g2=gnss(C,'G2'), gr='#3ddc84', bad='#ff4d4d', warn='#ffb020', off2='#5a6470';
  const st=C.S.dos;
  L('G1',g1?(C.attackOn('A1')&&P.spoof>0.05?warn:gr):bad, g1? `FIX 9 sats ${latlon(g1).txt.split(' ')[0]}`:'NO FIX');
  L('G2',g2?gr:bad, g2? `FIX 8 sats ${latlon(g2).txt.split(' ')[0]}`:'NO FIX');
  L('GYRO',F(C,'F2')&&P.gdrift>1?warn:gr,`HDT ${fx(gyroRead(C),1)}°`);
  L('MAG',gr,`HDG ${fx(magRead(C),1)}° (corr.)`);
  L('LOG',F(C,'F3')?bad:gr,`STW ${fx(logRead(C),1)} kn`);
  L('AIS',F(C,'F4')?bad:C.attackOn('A2')?warn:gr,F(C,'F4')?'RX FAIL':`${shownTargets(C).length} targets`);
  L('RADAR',F(C,'F6')?bad:gr,F(C,'F6')?'NO VIDEO':'6 nm · overlay '+(P.overlay?'on':'off'));
  L('VDR',gr,'recording all data');
  L('ECDIS1',P.ecdis1Down?bad:P.ecdis===1?gr:off2,P.ecdis1Down?'FILES ENCRYPTED':P.ecdis===1?'in use':'standby');
  L('ECDIS2',P.ecdis===2?gr:off2,P.ecdis===2?'in use':'standby');
  L('AP',C.S.logicMod?warn:gr,`${P.mode} ${P.mode==='TRACK'?'WP'+Math.min(P.leg+1,route(C).length):String(P.hdgSet).padStart(3,'0')+'°'}${C.attackOn('A3')&&P.hdgSrc==='GYRO'?' HDG?':''}`);
  L('FW',C.S.defense.seg?gr:off2,C.S.defense.seg?'IT → OT denied':'any → any');
  if(st){ ['G1','G2','GYRO','MAG','LOG','AIS','RADAR'].forEach(id=>R['led_'+id].setAttribute('fill',Math.floor(C.S.t*4)%2?warn:off2)); }
  // ECDIS bar
  const H=P.hmi;
  R.ecdisBar.textContent= !up? 'ECDIS-1 · YOUR FILES HAVE BEEN ENCRYPTED · pay 40 BTC' : !H? '' :
    `ECDIS-${P.ecdis} · ${H.src} · ${H.pos} · HDG ${fx(H.hdg,0).padStart(3,'0')}° · SOG ${fx(H.sog,1)} · XTE ${fx(Math.abs(H.xte),2)} ${H.xte>0?'S':'P'}${C.S.hmiStale?' · STALE':''}`;
}

/* ---------- inspector ---------- */
function devInfo(id,C){
  const t=[...P.tg,...P.ghosts].find(z=>z.id===id);
  if(t){ const c=cpaOf(t,P.e,vec(P.cog,P.sog)); C.flag('cpa-read'); const echo=!t.ghost && !F(C,'F6');
    return {tag:t.name,name:`${t.type} · MMSI ${t.mmsi}`,lvl:'AIS (VHF radio)',addr:'AIVDM via AIS transponder',rows:[['COG / SOG',`${fx(t.cog,0).padStart(3,'0')}° / ${fx(t.sog,1)} kn`],['Range / bearing',`${fx(c.range,2)} nm / ${fx(c.brg,0).padStart(3,'0')}°`],['CPA',`${fx(c.cpa,2)} nm`],['TCPA',c.tcpa>0?`${fx(c.tcpa,0)} min`:'opening'],['Radar echo',echo?'yes, matches AIS':'NONE']],
      desc:t.ghost?'This target exists only as AIS messages. There is no radar echo where it claims to be.':'AIS position comes from the other ship’s own GNSS, broadcast by VHF. Radar sees the hull itself. Compare the two.'}; }
  const g1=gnss(C,'G1'), g2=gnss(C,'G2');
  const D={
    SHIP:{tag:'Own ship (true)',name:'Container feeder, 140 m, draught 8.2 m',lvl:'—',addr:'—',rows:[['True position',latlon([P.x,P.y]).txt],['True heading',`${fx(P.psi,1)}°`],['Speed',`${fx(P.spd,1)} kn`],['True XTE',`${fx(xteOf(C,[P.x,P.y]),2)} nm`],['ECDIS error',`${fx(dist(P.e,[P.x,P.y]),2)} nm`],['State',P.grounded?P.grounded.toUpperCase():'underway']],desc:'Where the ship really is. The bridge never sees this directly: it only has its sensors.'},
    LEDGE:{tag:'North Ledge',name:'Charted shoal, least depth 2.1 m',lvl:'Chart',addr:'—',rows:[['Least depth','2.1 m'],['Own draught','8.2 m']],desc:'Rock ledge north of leg 2. The planned route passes about 0.9 nm south of it.'},
    WRECK:{tag:'Wreck',name:'New dangerous wreck on leg 3',lvl:'Chart',addr:'Notice to Mariners',rows:[['On ECDIS chart',F(C,'F5')?'NO (update missing)':'yes'],['Marked by','emergency wreck buoy (radar reflector)'],['Closest pass',P.minWreck<99?`${fx(P.minWreck,2)} nm`:'—']],desc:'A ship sank here last month. The chart correction moves the route around it. If the correction was never applied, the old route crosses it.'},
    G1:{tag:'GNSS-1',name:'GPS receiver',lvl:'Level 0/1',addr:IPS.G1,rows:[['Fix',g1?'yes':'NO'],['Position',g1?latlon(g1).txt:'—'],['Error vs true',g1?`${fx(dist(g1,[P.x,P.y]),2)} nm`:'—']],desc:'Primary position source. GPS civil signals are weak and unauthenticated, so they can be jammed or spoofed from a small boat.'},
    G2:{tag:'GNSS-2',name:'Galileo receiver',lvl:'Level 0/1',addr:IPS.G2,rows:[['Fix',g2?'yes':'NO'],['Position',g2?latlon(g2).txt:'—']],desc:'Second, independent constellation. A spoofer that fakes GPS does not fool it here.'},
    GYRO:{tag:'Gyro',name:'Gyro compass',lvl:'Level 0',addr:IPS.GYRO,rows:[['HDT',`${fx(gyroRead(C),1)}°`],['Error',`${fx(dAng(gyroRead(C),P.psi),1)}°`]],desc:'Main heading reference for ECDIS, radar stabilisation and the autopilot.'},
    MAG:{tag:'Magnetic compass',name:'Transmitting magnetic compass',lvl:'Level 0',addr:IPS.MAG,rows:[['HDG (corrected)',`${fx(magRead(C),1)}°`]],desc:'Independent backup heading. The heading monitor compares it with the gyro.',actions:[{label:'Use magnetic heading',fn:C=>setHdgSrc(C,'MAG')}]},
    LOG:{tag:'Speed log',name:'Doppler speed log',lvl:'Level 0',addr:IPS.LOG,rows:[['Speed through water',`${fx(logRead(C),1)} kn`],['SOG (GNSS)',`${fx(P.sog,1)} kn`]],desc:'Measures speed through the water. Dead reckoning uses it.'},
    AIS:{tag:'AIS',name:'AIS transponder',lvl:'Level 0/1',addr:IPS.AIS,rows:[['State',F(C,'F4')?'RX FAILED':'ok'],['Targets',String(shownTargets(C).length)]],desc:'Receives other ships’ AIS broadcasts on VHF. Anyone with a cheap transmitter can broadcast fake ones.'},
    RADAR:{tag:'Radar',name:'X-band ARPA radar',lvl:'Level 0/1',addr:IPS.RADAR,rows:[['Video',F(C,'F6')?'NONE':'ok'],['Overlay on ECDIS',P.overlay?'on':'off']],desc:'Sees land and hulls directly, with no satellites. The best independent check on position and on AIS.',actions:[{label:'Take radar fix',fn:radarFix}]},
    VDR:{tag:'VDR',name:'Voyage data recorder',lvl:'Level 2',addr:IPS.VDR,rows:[['Recording','all sentences, audio, radar']],desc:'The ship’s black box. After an incident it shows what every sensor said, including spoofed sentences.'},
    ECDIS1:{tag:'ECDIS-1',name:'Primary electronic chart system',lvl:'Level 2',addr:IPS.ECDIS1,rows:[['State',P.ecdis1Down?'ENCRYPTED':'running'],['In use',P.ecdis===1?'yes':'no']],desc:'Shows the chart, route, own ship, AIS and radar overlay, and sends the route to the autopilot.',actions:[{label:'Switch to ECDIS-2',fn:C=>setEcdis(C,2)}]},
    ECDIS2:{tag:'ECDIS-2',name:'Backup ECDIS',lvl:'Level 2',addr:IPS.ECDIS2,rows:[['In use',P.ecdis===2?'yes':'no']],desc:'Independent backup. SOLAS requires a backup when ECDIS replaces paper charts.',actions:[{label:'Switch to ECDIS-2',fn:C=>setEcdis(C,2)}]},
    AP:{tag:'AP-1',name:'Autopilot / track control',lvl:'Level 1',addr:IPS.AP,rows:[['Mode',P.mode],['Heading input',P.hdgSrc==='GYRO'?(C.attackOn('A3')?'gyro (UNEXPECTED SENTENCES)':'gyro'):'magnetic'],['Firmware',C.S.logicMod?'MODIFIED':'v7.2 (signed)'],['Active leg',`WP${P.leg} → WP${Math.min(P.leg+1,route(C).length)}`]],desc:'In TRACK mode it steers to keep the ECDIS position on the route. It trusts whatever position and heading it is given.'},
    FW:{tag:'Firewall',name:'Firewall and VSAT router',lvl:'Level 3.5',addr:'—',rows:[['Segmentation',C.S.defense.seg?'on':'off']],desc:'Connects the bridge to the office, crew Wi-Fi and shore (chart updates, email).'},
  };
  return D[id];
}

/* ---------- operator ---------- */
const $$s=s=>[...document.querySelectorAll(s)];
function setMode(C,m){
  if(m==='TRACK'){ if(!trackOk(C)){ C.event('OPER','Track mode refused: no valid position fix or route'); return; } if(P.arrived) return; P.mode='TRACK'; C.event('OPER','Autopilot: TRACK mode'); }
  else { P.mode='HEADING'; P.hdgSet=Math.round(ecdisHdg(C)); C.event('OPER',`Autopilot: HEADING mode ${String(P.hdgSet).padStart(3,'0')}°`); }
  C.syncOperator();
}
function setHdg(C,h){ P.hdgSet=Math.round(wrap(h)); if(P.mode!=='HEADING'){ P.mode='HEADING'; C.event('OPER','Autopilot: HEADING mode'); } C.event('OPER',`Set heading ${String(P.hdgSet).padStart(3,'0')}°`); C.syncOperator(); }
function setHdgSrc(C,s){ P.hdgSrc=s; C.event('OPER',`Heading source: ${s==='GYRO'?'gyro':'magnetic compass'}`); if(s==='MAG' && (F(C,'F2')||C.attackOn('A3'))) C.flag('switched-mag'); C.syncOperator(); }
function setPos(C,s){ P.posSrc=s; C.event('OPER',`ECDIS position source: ${s==='G1'?'GNSS-1 GPS':s==='G2'?'GNSS-2 Galileo':'dead reckoning'}`); if(s!=='G1' && C.attackOn('A1') && P.spoof>0.1) C.flag('spoof-caught'); C.syncOperator(); }
function setEcdis(C,n){ P.ecdis=n; C.event('OPER',`Navigating on ECDIS-${n}`); if(n===2 && P.ecdis1Down) C.flag('ecdis-recovered'); C.syncOperator(); }
function radarFix(C){
  if(F(C,'F6')){ C.event('OPER','Radar fix failed: no radar video'); return; }
  const jam=!gnss(C,P.posSrc==='DR'?'G1':P.posSrc);
  P.posSrc='DR'; P.drOn=true; P.dr=[P.x+0.01,P.y-0.01]; P.e=[...P.dr];
  C.event('OPER',`Radar fix: ranges and bearings to Cape Merrow and Gull Island. ECDIS reset to ${latlon(P.e).txt}, now on dead reckoning`);
  C.flag('radar-fix'); if(jam) C.flag('radar-fix-dr'); if(C.attackOn('A1') && P.spoof>0.1) C.flag('spoof-caught');
  C.syncOperator();
}
function buildOperator(C){
  const $=C.$;
  $$s('#apMode button').forEach(b=>b.addEventListener('click',()=>setMode(C,b.dataset.v)));
  $('#hdgSet').addEventListener('change',e=>setHdg(C,Number(e.target.value)||0));
  $('#port10').addEventListener('click',()=>setHdg(C,(P.mode==='HEADING'?P.hdgSet:ecdisHdg(C))-10));
  $('#stbd10').addEventListener('click',()=>setHdg(C,(P.mode==='HEADING'?P.hdgSet:ecdisHdg(C))+10));
  const s=$('#spd'); s.addEventListener('input',()=>{ P.spdSet=Number(s.value); $('#spdVal').textContent=s.value; });
  $$s('#posSrc button').forEach(b=>b.addEventListener('click',()=>setPos(C,b.dataset.v)));
  $$s('#hdgSrc button').forEach(b=>b.addEventListener('click',()=>setHdgSrc(C,b.dataset.v)));
  $('#radarFix').addEventListener('click',()=>radarFix(C));
  $('#overlay').addEventListener('change',e=>{ P.overlay=e.target.checked; });
  $$s('#ecdisSel button').forEach(b=>b.addEventListener('click',()=>setEcdis(C,Number(b.dataset.v))));
  $('#cpaLim').addEventListener('change',e=>{ P.cpaLim=clamp(Number(e.target.value)||0.5,0.1,3); C.syncOperator(); });
  $('#xteLim').addEventListener('change',e=>{ P.xteLim=clamp(Number(e.target.value)||0.25,0.05,2); C.syncOperator(); });
}
function syncOperator(C){
  const $=C.$, pr=(sel,v)=>$$s(sel+' button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.v===String(v))));
  pr('#apMode',P.mode); pr('#posSrc',P.posSrc); pr('#hdgSrc',P.hdgSrc); pr('#ecdisSel',P.ecdis);
  if(document.activeElement!==$('#hdgSet')) $('#hdgSet').value=P.hdgSet;
  $('#spd').value=P.spdSet; $('#spdVal').textContent=P.spdSet;
  $('#overlay').checked=P.overlay; $('#cpaLim').value=P.cpaLim; $('#xteLim').value=P.xteLim;
}
let lastSig='';
function renderUI(C){
  const sig=[P.mode,P.hdgSet,P.posSrc,P.hdgSrc,P.ecdis,P.spdSet].join('|'); if(sig!==lastSig){ lastSig=sig; C.syncOperator(); }
  const H=P.hmi; if(!H) return; const st=C.stale(), ro=C.ro;
  if(!H.up) C.$('#hmiStrip').innerHTML=ro('ECDIS-1','FILES ENCRYPTED','bad')+ro('Chart','—','bad')+ro('Route','—','bad')+ro('Autopilot',P.mode,'warn');
  else C.$('#hmiStrip').innerHTML=ro('Position source',H.src,(H.src==='DR'?'warn':'')+st)+ro('Position',H.pos,st)+ro('Heading',`${fx(H.hdg,1)}° ${H.hsrc==='GYRO'?'gyro':'mag'}`,st)
    +ro('SOG / COG',`${fx(H.sog,1)} kn / ${fx(H.cog,0).padStart(3,'0')}°`,st)+ro('Cross-track',`${fx(Math.abs(H.xte),2)} nm ${H.xte>0?'stbd':'port'}`,(Math.abs(H.xte)>P.xteLim?'warn':'')+st)
    +ro('Next waypoint',H.wp==null?'arrived':`WP${H.wp+1} · ${fx(H.dtg,1)} nm`,st)+ro('Nearest CPA',H.near?`${fx(H.near.cpa,2)} nm · ${fx(H.near.tcpa,0)} min`:'—',(H.near&&H.near.cpa<P.cpaLim&&H.near.tcpa<12?'bad':'')+st)
    +ro('Autopilot',H.mode,(H.mode==='TRACK'?'ok':'warn')+st);
  const tx=xteOf(C,[P.x,P.y]), perr=dist(P.e,[P.x,P.y]);
  const dShoal=distPoly([P.x,P.y],SHOAL);
  C.$('#outcomes').innerHTML=ro('True cross-track',`${fx(Math.abs(tx),2)} nm ${tx>0?'stbd':'port'}`,Math.abs(tx)>0.5?'bad':Math.abs(tx)>0.25?'warn':'ok')
    +ro('ECDIS position error',`${fx(perr,2)} nm`,perr>0.3?'bad':perr>0.1?'warn':'ok')+ro('Ship',P.grounded?P.grounded.toUpperCase():P.arrived?'arrived':'underway',P.grounded?'bad':'ok')
    +ro('True heading',`${fx(P.psi,1)}°`)+ro('Distance to North Ledge',`${fx(dShoal,2)} nm`,dShoal<0.5?'bad':dShoal<1?'warn':'')
    +ro('Closest real ship',P.closest<99?`${fx(P.closest,2)} nm`:'—',P.closest<0.3?'bad':'')+ro('False CPA alarms',String(P.falseCpa),P.falseCpa?'warn':'')
    +ro('Voyage',P.arrived?'complete':`leg ${P.leg} of ${route(C).length-1}`);
  let msg;
  if(P.grounded) msg=`The ship is ${P.grounded}. Reset the voyage to try again.`;
  else msg=`Ship time ${C.clock(C.S.t)} · ${P.mode==='TRACK'?'track control':`heading ${String(P.hdgSet).padStart(3,'0')}°`} · ${fx(P.spd,1)} kn · ECDIS-${P.ecdis}${ecdisUp(C)?'':' DOWN'} · position ${H.src}${perr>0.2?` · ECDIS is ${fx(perr,2)} nm from the true position`:''}`;
  if(C.S.dos) msg+=' · bridge network flooded.';
  C.$('#statusMsg').textContent=msg; C.$('#statusMsg').classList.toggle('trip',!!P.grounded);
  const nl=document.getElementById('nmeaLog');
  if(nl && !document.getElementById('tab-nmea').hidden) nl.innerHTML=P.nmea.slice(0,40).map(n=>`<div class="${n.cls}"><span class="t">${C.clock(n.t)}</span> <span class="s">${n.src.padEnd(15)}</span> ${n.line.replace(/&/g,'&amp;').replace(/</g,'&lt;')}</div>`).join('');
}

/* ---------- I/O ---------- */
function ioRows(C){
  const g1=gnss(C,'G1'), g2=gnss(C,'G2'), u=P.hmi&&P.hmi.near;
  return [
    ['$GPGGA','GNSS-1 position','GNSS-1 · '+IPS.G1,g1?latlon(g1).txt:'no fix','GPS fix, time, satellites'],
    ['$GAGGA','GNSS-2 position','GNSS-2 · '+IPS.G2,g2?latlon(g2).txt:'no fix','Galileo fix'],
    ['$HEHDT','Gyro heading','Gyro · '+IPS.GYRO,`${fx(gyroRead(C),1)}° T`,'True heading'],
    ['$HCHDG','Magnetic heading','Mag. compass · '+IPS.MAG,`${fx(magRead(C),1)}°`,'Magnetic heading, deviation corrected'],
    ['$VDVBW','Speed through water','Speed log · '+IPS.LOG,`${fx(logRead(C),1)} kn`,'Water-referenced speed'],
    ['!AIVDM','AIS reports','AIS · '+IPS.AIS,`${shownTargets(C).length} targets`,'Encoded AIS messages from other ships'],
    ['$RATTM','Radar target','Radar · '+IPS.RADAR,F(C,'F6')?'no video':`${P.tg.length} tracked`,'Tracked target range, bearing, CPA'],
    ['$ECXTE','Cross-track error','ECDIS · '+(P.ecdis===1?IPS.ECDIS1:IPS.ECDIS2),ecdisUp(C)?`${fx(Math.abs(xteOf(C,P.e)),2)} nm`:'—','Route steering data to the autopilot'],
    ['$ECAPB','Autopilot steering','ECDIS → AP-1',P.mode==='TRACK'?`steer ${fx(brg(route(C)[Math.min(P.leg,route(C).length-1)-1],route(C)[Math.min(P.leg,route(C).length-1)]),0)}°`:'—','Heading to steer in track mode'],
    ['$APHTD','Autopilot status','AP-1 · '+IPS.AP,`${P.mode} ${P.mode==='HEADING'?P.hdgSet+'°':''}`,'Mode and set heading'],
  ];
}

/* ---------- attacks ---------- */
const FR={
  A1:{rf:true,fc:'GPS L1 C/A',tgt:'GNSS-1 antenna',val:'spoofed constellation',src:'RF spoofer (small boat)'},
  A2:{rf:true,fc:'AIS VDL msg 1',tgt:'AIS receiver',val:'4 fake targets',src:'RF transmitter (shore)'},
  A3:{fc:'$HEHDT (UDP 61162-450)',tgt:'AP-1 heading input',val:'true + 35°',hdt:true,dest:'AP-1',idsMsg:'unknown talker sending $HEHDT from {src}'},
  A4:{fc:'SMB / USB',tgt:'ECDIS-1',val:'ransomware payload',ransom:true,dest:'ECDIS-1',idsMsg:'SMB exploit against ECDIS-1 from {src}'},
};
function makeGhosts(){
  const o=P.e, h=P.cog, at=(b,r)=>[o[0]+Math.sin(rad(b))*r, o[1]-Math.cos(rad(b))*r];
  const g=(id,name,b,r,cog,sog)=>{ const p=at(b,r); return {id,name,type:'Unknown (AIS only)',mmsi:String(244000000+Math.floor(Math.random()*99999)),x:p[0],y:p[1],cog,sog,len:120,ghost:true}; };
  P.ghosts=[g('G1','PHANTOM 1',h,4,wrap(h+180),14), g('G2','NORDIC WAVE',h+40,3.2,wrap(h-80),12), g('G3','SEA TIGER',h-120,2.2,wrap(h+20),9), g('G4','NUC VESSEL',h+8,1.6,0,0)];
}
function onAttack(id,insider,C){
  if(FR[id]){ const ok=C.sendFrame({...FR[id]},{insider});
    if(ok && id==='A2') makeGhosts();
    if(ok && id==='A4'){ P.ecdis1Down=true; C.event('TRIP','ECDIS-1 encrypted by ransomware: chart display lost'); }
    return ok; }
  return true;
}
function rfBlock(fr){
  const D=Cn.S.defense;
  if(fr.tgt==='GNSS-1 antenna' && D.multi){ Cn.flag('spoof-caught'); return 'Position monitor: GPS disagrees with Galileo and radar, spoofed fix rejected'; }
  if(fr.tgt==='AIS receiver' && D.aisval) return 'AIS/radar correlation: targets with no radar echo marked unverified';
  return null;
}
function extraBlock(fr){
  const D=Cn.S.defense;
  if(fr.ransom && D.appctl) return 'Application allowlisting: unknown executable blocked on ECDIS-1';
  if(fr.hdt && D.auth) return 'IEC 61162-450 authentication: unsigned sentence discarded';
  if(fr.kind==='prog' && D.fwsign) return 'Autopilot firmware signature invalid: update refused';
  return null;
}
function reevaluate(id,C){ return FR[id]? C.sendFrame({...FR[id]}) : true; }
function stopIt(id){ if(id==='A2') P.ghosts=[]; if(id==='A1') P.spoof=0; }

/* ---------- content ---------- */
const CHECKS=[
  {id:'c1a', lab:'Lab 1', text:'Followed the route in track control past WP3', test:f=>f.wp3},
  {id:'c1b', lab:'Lab 1', text:'Read a target’s CPA and TCPA', test:f=>f['cpa-read']},
  {id:'c2a', lab:'Lab 2', text:'ECDIS fell back to dead reckoning when GNSS was lost', test:f=>f['alm:POS-LOST']},
  {id:'c2b', lab:'Lab 2', text:'Corrected the position with a radar fix', test:f=>f['radar-fix-dr']},
  {id:'c3a', lab:'Lab 3', text:'Heading monitor alarm raised', test:f=>f['alm:HDG-MON']},
  {id:'c3b', lab:'Lab 3', text:'Switched to the magnetic compass', test:f=>f['switched-mag']},
  {id:'c4a', lab:'Lab 4', text:'Avoided the uncharted wreck', test:f=>f['wreck-avoided']},
  {id:'c4b', lab:'Lab 4', text:'Reached the last waypoint without grounding', test:f=>f.arrived},
  {id:'c5a', lab:'Lab 5', text:'An attack was accepted', test:f=>f['attack-landed']},
  {id:'c5b', lab:'Lab 5', text:'An attack was blocked by a defense', test:f=>f['attack-blocked']},
  {id:'c5c', lab:'Lab 5', text:'Recovered navigation (ECDIS-2, reimage or AP-1 restore)', test:f=>f['ecdis-recovered']||f.restored},
  {id:'c5d', lab:'Lab 5', text:'Caught a GNSS spoofing attack', test:f=>f['spoof-caught']},
  {id:'c6a', lab:'Lab 6', text:'Mystery fault diagnosed', test:f=>f['mystery-solved']},
];
const QUIZ=[
  {q:'What does ECDIS use as its own-ship position?', options:['The radar','Whatever its selected position source reports, usually GPS','The AIS of nearby ships','The autopilot'], answer:1, why:'ECDIS draws the ship where the position sensor says. If that sensor is wrong, the chart is wrong.'},
  {q:'In track control, what does the autopilot steer to?', options:['A fixed heading','Keep the ECDIS position on the planned route','The nearest AIS target','Magnetic north'], answer:1, why:'It corrects cross-track error computed from the position it is given, so a false position steers the real ship off track.'},
  {q:'During slow GPS spoofing, why might the ECDIS cross-track error stay near zero while the ship runs aground?', options:['ECDIS is broken','The autopilot keeps the spoofed position on track, so the real ship moves away by the spoofing offset','XTE is not computed','The radar fails'], answer:1, why:'Everything that trusts GPS agrees with the lie. Only an independent source such as radar or Galileo shows the difference.'},
  {q:'What is the best independent check of GNSS position near the coast?', options:['AIS','Radar ranges and bearings, or radar overlay on the chart','The speed log','The VDR'], answer:1, why:'Radar measures the real coastline directly, with no satellites involved.'},
  {q:'How does radar overlay reveal a gyro error?', options:['It does not','Echoes are rotated relative to the charted coastline around own ship','Echoes turn red','The overlay disappears'], answer:1, why:'Radar is heading-stabilised by the gyro, so a heading error rotates the whole picture.'},
  {q:'All GNSS fixes are lost. What does ECDIS do and what should the OOW do?', options:['Stops; wait','Switches to dead reckoning; fix the position by radar or visual bearings and steer by heading','Uses AIS positions','Nothing changes'], answer:1, why:'Dead reckoning drifts with current and leeway. Regular fixes from radar keep it honest.'},
  {q:'An AIS target shows a collision course but there is no radar echo. What is most likely?', options:['A stealth ship','A fake (spoofed) or wrongly positioned AIS target','Radar range too long','A whale'], answer:1, why:'AIS is unauthenticated VHF data. Always correlate AIS with radar and the view out of the window.'},
  {q:'Why is a heading monitor (gyro vs magnetic) required?', options:['For decoration','To detect a failing or manipulated heading source before it steers the ship off course','To save fuel','It is not required'], answer:1, why:'Two independent sources catch drift in either one.'},
  {q:'What does IEC 61162-450 carry?', options:['Video','NMEA sentences as UDP multicast over Ethernet on the bridge','Satellite TV','Email'], answer:1, why:'It moved NMEA onto Ethernet. Without authentication, any connected host can send heading or position sentences.'},
  {q:'ECDIS-1 is hit by ransomware. First action?', options:['Pay','Navigate on the backup ECDIS-2 (or paper charts), keep a lookout, then isolate and reimage ECDIS-1','Reboot everything','Switch off the radar'], answer:1, why:'Keep the ship safe first. Backup arrangements are exactly for this.'},
  {q:'Why was the wreck dangerous only when F5 was injected?', options:['Radar could not see it','The chart correction was missing, so the route was planned across it and ECDIS anti-grounding did not know it existed','The wreck moved','AIS failed'], answer:1, why:'ECDIS can only warn about dangers in its chart data. Keeping charts updated is a safety task.'},
  {q:'Which defense stops slow GPS spoofing from steering the ship?', options:['Segmentation','Multi-GNSS and radar position monitoring','USB control','Signed firmware'], answer:1, why:'Spoofing comes over the air, not through the network. Only cross-checks with independent sources catch it.'},
];
const GLOSSARY=[
  ['ECDIS','Electronic Chart Display and Information System','Electronic charts, route planning and monitoring, alarms.'],
  ['GNSS','Global Navigation Satellite System','GPS, Galileo, GLONASS, BeiDou.'],
  ['Spoofing','Fake satellite signals','Makes a receiver report a false position or time.'],
  ['Jamming','Radio noise','Drowns out satellite signals so there is no fix.'],
  ['Dead reckoning (DR)','Position from course and speed','Drifts with current and leeway.'],
  ['Gyro compass','True heading reference','Drives ECDIS, radar and autopilot.'],
  ['Heading monitor','Gyro vs magnetic comparison','Alarms when two heading sources disagree.'],
  ['Speed log','Speed through water','Doppler or electromagnetic sensor.'],
  ['SOG / COG','Speed and course over ground','From GNSS: includes current.'],
  ['XTE','Cross-track error','Distance off the planned track.'],
  ['Track control','Autopilot mode','Steers to keep the ship on the route.'],
  ['Wheel over','Start of a course change','Where the ship starts turning for the next leg.'],
  ['AIS','Automatic Identification System','Ships broadcast identity, position and course by VHF.'],
  ['CPA / TCPA','Closest point of approach','How close and when another ship will pass.'],
  ['ARPA','Automatic radar plotting aid','Radar target tracking.'],
  ['Radar overlay','Radar picture on the chart','Shows if chart and reality line up.'],
  ['NMEA 0183','Marine sentence format','Text sentences like $HEHDT and $GPGGA.'],
  ['IEC 61162-450','NMEA over Ethernet','UDP multicast on the bridge network.'],
  ['VDR','Voyage data recorder','The ship’s black box.'],
  ['Notice to Mariners','Chart corrections','Updates such as new wrecks and changed buoys.'],
];

const Cn=Console.create({
  key:'mlabs-nav-v1', fileStem:'bridge-navigation', startMin:5*60+30, plcName:'AP-1', plcIp:AP_IP, hmiIp:ECDIS_IP, hmiName:'ECDIS-1', origins:ORIGINS,
  vendorLabel:'VSAT · chart updates', trendNote:'ECDIS and VDR history, last 2 hours. Dashed lines show the truth for comparison.',
  faults:FAULTS, attacks:ATTACKS, defenses:DEFENSES, mysteryPool:['F1','F2','F3','F4','F6','A1','A3'],
  otZone:'BRIDGE NETWORK (L0–2)', otNodes:[{label:'ECDIS-1',ip:ECDIS_IP,origin:'hmi'},{label:'Sensors · GNSS, gyro, AIS',ip:'192.168.70.11–17'},{label:'Autopilot AP-1',ip:AP_IP}],
  itNodes:[{label:'Shore · VSAT',ip:'satellite link'},{label:'Crew Wi-Fi laptop',ip:'10.20.0.66',origin:'crew'},{label:"Officers' PCs",ip:'10.20.0.0/24'}],
  checks:CHECKS, quiz:QUIZ, glossary:GLOSSARY, firstSelect:'SHIP',
  ioRows, ioTitle:'NMEA sentence map', ioAddrTitle:'Sentence', ioNote:'Live sentences on the bridge network (IEC 61162-450 UDP multicast). Any host on this network can send a sentence; listeners cannot tell who sent it unless authentication is fitted.',
  extraTabs:[{id:'tab-nmea', title:'Live NMEA', html:'<p class="muted small">The raw sentences on the bridge network, newest first. Amber lines come from a source under attack; red lines are failures or injected sentences.</p><div id="nmeaLog" class="nmea"></div>'}],
  logTitle:'Event log and deck log', attackTitle:'Cyber attacks on the bridge', trafficTitle:'Traffic and radio attacks on the bridge',
  labButtons:[{label:'Reimage ECDIS-1 from clean backup', fn:C=>{ if(P.ecdis1Down){ P.ecdis1Down=false; C.flag('ecdis-recovered'); C.event('OPER','ECDIS-1 wiped and reimaged, charts and route reloaded'); } else C.event('OPER','ECDIS-1 reimaged (it was not infected)'); }}],
  trends:[
    {title:'Cross-track error (nm, + = starboard)', lo:-1.6, hi:1.6, fmt:v=>v.toFixed(1), series:[{label:'ECDIS XTE',color:'#ff7a00',get:p=>p.xe},{label:'True XTE',color:'#64748b',get:p=>p.xt},{label:'Limit',color:'#d64545',limit:()=>P.xteLim}]},
    {title:'Heading (°)', lo:()=>Math.floor((P.psi-40)/10)*10, hi:()=>Math.floor((P.psi-40)/10)*10+80, series:[{label:'Gyro',color:'#2e7dd7',get:p=>p.hg},{label:'Magnetic',color:'#2e9e5b',get:p=>p.hm},{label:'COG',color:'#c98a12',get:p=>p.cog}]},
    {title:'ECDIS position error and nearest CPA (nm)', lo:0, hi:3, fmt:v=>v.toFixed(1), series:[{label:'ECDIS error',color:'#d64545',get:p=>p.pe},{label:'Nearest CPA',color:'#a855f7',get:p=>p.cpa},{label:'CPA limit',color:'#8a96a2',limit:()=>P.cpaLim}]},
  ],
  reset, tick, hmiPoll, hmiSnapshot:()=>({}), sample,
  buildScene, renderScene, renderUI, devInfo, buildOperator, syncOperator,
  onAttack, onStopAttack:id=>stopIt(id), reevaluate, rfBlock, extraBlock, clearAttack:id=>stopIt(id), onRestore:()=>{},
  onFault:(id,on,C)=>{ if(id==='F5'){ lastRoute=''; } },
  resetMsg:'Voyage reset: inbound through Merrow Sound at 12 kn in track control, ECDIS-1 on GNSS-1',
  tryIt:{
    ecdis:C=>{ C.select('ECDIS1'); },
    pos:C=>{ C.select('G1'); C.showTab('tab-trends'); },
    radar:C=>{ P.overlay=true; C.syncOperator(); C.select('RADAR'); },
    ais:C=>{ C.select('T1'); },
    nmea:C=>{ C.showTab('tab-nmea'); },
    cyber:C=>{ C.showTab('tab-lab'); },
  },
});
document.addEventListener('DOMContentLoaded',()=>Cn.start());
})();
