/* Maritime Labs — shared control-console engine.
   A lab page supplies the plant model, drawing and operator station; this engine supplies
   the clock and loop, alarms (ISA-18.2), event log, Modbus traffic, ladder view, I/O table,
   trends, inspector, fault/mystery/attack/defense lab, network diagram, checkpoints, quiz,
   glossary and the saved record. Used by labs 03 onward. */
(function(){
'use strict';
const $=(s,r=document)=>r.querySelector(s);
const $$=(s,r=document)=>[...r.querySelectorAll(s)];
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const fx=(v,d=1)=>(Number.isFinite(v)?v:0).toFixed(d);
const esc=s=>Labs.esc(s);

const DEFAULT_DEFENSES=[
  {id:'seg',   name:'Network segmentation', desc:'Firewall blocks the business and crew network from routing to OT.'},
  {id:'allow', name:'Modbus allowlist', desc:'Only the HMI and the engineering workstation may talk to the PLC.'},
  {id:'range', name:'PLC range checks and write-protected safety config', desc:'Rejects out-of-range setpoints and network writes to safety settings.'},
  {id:'key',   name:'PLC key switch in RUN', desc:'Program downloads are refused unless the key is turned to PROG.'},
  {id:'ids',   name:'OT intrusion detection (IDS)', desc:'Alarms on unknown hosts, downloads, floods and abnormal writes it can see.'},
];

function create(cfg){
  const C={cfg, $, $$, clamp, fx, esc};
  const startMin=cfg.startMin==null?360:cfg.startMin;
  const ORIGINS=cfg.origins||{
    crew:{ip:'10.20.0.66', name:'crew Wi-Fi laptop', label:'Crew Wi-Fi laptop · 10.20.0.66 (business network)'},
    vendor:{ip:cfg.vendorIp||'192.168.30.99', name:'vendor remote session', label:`Vendor remote session · ${cfg.vendorIp||'192.168.30.99'} (inside OT)`},
    hmi:{ip:cfg.hmiIp, name:`compromised ${cfg.hmiName||'HMI'}`, label:`Compromised ${cfg.hmiName||'HMI'} · ${cfg.hmiIp}`},
  };
  const DEFENSES=cfg.defenses||DEFAULT_DEFENSES.concat(cfg.extraDefenses||[]);
  C.ORIGINS=ORIGINS; C.DEFENSES=DEFENSES;

  /* ---------- state ---------- */
  function fresh(keep){
    return { t:0, speed:keep?keep.speed:1, labels:keep?keep.labels:true,
      alarms:{}, events:[], modbus:[], flags:{}, faults:{}, mystery:null,
      attack:{}, mitm:null, dos:false, logicMod:false,
      defense:(keep&&keep.defense)||Object.fromEntries(DEFENSES.map(d=>[d.id,false])),
      origin:(keep&&keep.origin)||Object.keys(ORIGINS)[0],
      idsT:-99, idsMsg:'', hist:[], histAcc:0, hmiAcc:0, hmiStale:false,
      dirty:{events:true, modbus:true, alarms:true} };
  }
  C.S=fresh();
  const p2=n=>String(n).padStart(2,'0');
  C.clock= cfg.secClock
    ? t=>{ const s=Math.floor(startMin*60+t); return p2(Math.floor(s/3600)%24)+':'+p2(Math.floor(s/60)%60)+':'+p2(s%60); }
    : t=>{ const m=Math.floor(startMin+t); return p2(Math.floor(m/60)%24)+':'+p2(m%60); };
  C.event=(kind,msg)=>{ const S=C.S; S.events.unshift({t:S.t,kind,msg}); if(S.events.length>300) S.events.length=300; S.dirty.events=true; };
  C.logModbus=(src,fn,tgt,val,result,cls)=>{ const S=C.S; S.modbus.unshift({t:S.t,src,fn,tgt,val,result,cls}); if(S.modbus.length>200) S.modbus.length=200; S.dirty.modbus=true; };
  C.flag=k=>{ C.S.flags[k]=true; };
  C.fault=id=>!!C.S.faults[id] || C.S.mystery===id;
  C.attackOn=id=>!!C.S.attack[id] || C.S.mystery===id;

  C.setAlarm=(id,on,text,prio)=>{
    const S=C.S; let a=S.alarms[id];
    if(on){
      if(!a || !a.active){
        if(!a) a=S.alarms[id]={id,text,prio,active:true,acked:false,t:S.t};
        else { a.active=true; a.acked=false; a.t=S.t; a.text=text; }
        C.event('ALARM',`${id} ${text}`); S.flags['alm:'+id]=true; S.dirty.alarms=true;
      } else if(a.text!==text){ a.text=text; S.dirty.alarms=true; }
    } else if(a && a.active){
      a.active=false; S.dirty.alarms=true; C.event('RTN',`${id} returned to normal`);
      if(a.acked) delete S.alarms[id];
    }
  };
  C.ack=id=>{ const S=C.S, a=S.alarms[id]; if(!a) return;
    if(!a.acked){ a.acked=true; S.flags['ack:'+id]=true; C.event('OPER',`Alarm ${id} acknowledged`); }
    if(!a.active) delete S.alarms[id]; S.dirty.alarms=true; };

  /* ---------- HMI writes ---------- */
  C.hmiOnline=what=>{ if(C.S.dos){ C.event('HMI',`Command failed (${what}): no response from ${cfg.plcName||'PLC-1'}`); return false; } return true; };
  C.hmiWrite=(tag,val,note)=>{ if(!C.hmiOnline(tag)) return false; C.logModbus(cfg.hmiIp,'FC06',tag,val,'OK · HMI write'+(note?' · '+note:''),'legit'); return true; };
  C.hmiCoil=(tag,val)=>{ if(!C.hmiOnline(tag)) return false; C.logModbus(cfg.hmiIp,'FC05',tag,val,'OK · HMI write','legit'); return true; };
  C.inRange=(reg,val)=>{ const d=cfg.sp&&cfg.sp[reg]; return !d || (val>=d.min && val<=d.max); };

  /* ---------- cyber ---------- */
  C.sendFrame=(fr,opt)=>{
    opt=opt||{}; const S=C.S, insider=!!opt.insider, D=S.defense;
    const src=insider? (ORIGINS.vendor?ORIGINS.vendor.ip:'insider') : (fr.src||ORIGINS[S.origin].ip);
    const kind=fr.kind||'write'; let block=null;
    if(!insider){
      if(fr.rf){ block=cfg.rfBlock? cfg.rfBlock(fr) : null; }
      else {
        if(S.origin==='crew' && D.seg) block='Firewall: business → OT denied';
        else if(S.origin!=='hmi' && D.allow && kind!=='mitm' && !fr.noAllow) block=`Allowlist: host may not reach ${fr.dest||cfg.plcName||'PLC-1'}`;
        else if(kind==='prog' && D.key) block='Key switch in RUN: download refused';
        else if(D.range && fr.fc==='FC06' && fr.reg && !C.inRange(fr.reg,fr.val)) block='Range check: exception 03 (illegal value)';
        else if(D.range && fr.safety) block='Safety config write-protected: exception 01';
        if(!block && cfg.extraBlock) block=cfg.extraBlock(fr,S.origin)||null;
      }
      const reachedOT=!fr.rf && !(S.origin==='crew' && D.seg);
      const stealthy=S.origin==='hmi' && (kind==='mitm' || (fr.fc==='FC06' && (!fr.reg || C.inRange(fr.reg,fr.val)) && !fr.safety));
      if(D.ids && reachedOT && !stealthy){
        S.idsT=S.t;
        S.idsMsg= kind==='prog'?`program download from ${src}` : kind==='dos'?`flood from ${src}` : kind==='mitm'?`ARP spoofing detected (${src})` :
          fr.idsMsg? fr.idsMsg.replace('{src}',src) : `${fr.fc} write to ${fr.tgt} from ${src}`;
      }
    }
    if(!insider && opt.log!==false) C.logModbus(src,fr.fc,fr.tgt,fr.val, block?'BLOCKED · '+block:'ACCEPTED', block?'block':'ok');
    if(block){ S.flags['attack-blocked']=true; return false; }
    if(!insider && kind!=='mitm' && kind!=='dos') S.flags['attack-landed']=true;
    return true;
  };
  const MITM_FR={kind:'mitm',fc:'ARP',tgt:'HMI ↔ PLC',val:'gratuitous ARP'};
  const DOS_FR={kind:'dos',fc:'FC03 ×4000/s',tgt:'all registers',val:'read flood'};
  function launchAttack(id,insider){
    const S=C.S, a=cfg.attacks.find(x=>x.id===id);
    if(!insider) C.event('CYBER',`Attack from ${ORIGINS[S.origin].name} (${ORIGINS[S.origin].ip}): ${a.name}`);
    if(a.kind==='mitm'){ S.attack[id]={insider}; const ok=C.sendFrame(Object.assign({},MITM_FR,a.frame||{}),{insider}); S.mitm= ok? (cfg.hmiSnapshot?cfg.hmiSnapshot():{}) : null; }
    else if(a.kind==='dos'){ S.attack[id]={insider}; S.dos=C.sendFrame(Object.assign({},DOS_FR,a.frame||{}),{insider}); }
    else if(a.kind==='prog'){ if(C.sendFrame(Object.assign({kind:'prog',fc:'Prog. download',tgt:`${cfg.plcName||'PLC-1'} program`,val:'v2.4 → v2.4-x'},a.frame||{}),{insider})){ S.logicMod=true; } }
    else if(a.persist){ S.attack[id]={insider}; const ok=cfg.onAttack(id,insider,C); if(!ok && !insider) delete S.attack[id]; }
    else cfg.onAttack(id,insider,C);
    renderLab();
  }
  function stopAttack(id){
    const S=C.S, a=cfg.attacks.find(x=>x.id===id);
    delete S.attack[id];
    if(a.kind==='mitm') S.mitm=null;
    else if(a.kind==='dos') S.dos=false;
    else if(cfg.onStopAttack) cfg.onStopAttack(id,C);
  }
  function reevaluate(){
    const S=C.S;
    cfg.attacks.forEach(a=>{
      const st=S.attack[a.id]; if(!st || st.insider) return;
      if(a.kind==='mitm'){ const ok=C.sendFrame(Object.assign({},MITM_FR,a.frame||{})); if(!ok) S.mitm=null; else if(!S.mitm) S.mitm=cfg.hmiSnapshot?cfg.hmiSnapshot():{}; }
      else if(a.kind==='dos'){ S.dos=C.sendFrame(Object.assign({},DOS_FR,a.frame||{})); }
      else if(a.persist && cfg.reevaluate){ if(!cfg.reevaluate(a.id,C)) delete S.attack[a.id]; }
    });
  }
  function restoreBackup(){
    C.S.logicMod=false; C.S.flags.restored=true;
    if(cfg.onRestore) cfg.onRestore(C);
    C.event('OPER',`${cfg.plcName||'PLC-1'} restored from known-good backup (program, setpoints and safety config)`);
    C.syncOperator();
  }

  /* ---------- reset ---------- */
  C.reset=()=>{
    const S=C.S, keep={speed:S.speed, labels:S.labels, defense:{...S.defense}, origin:S.origin};
    C.S=fresh(keep);
    cfg.reset(C);
    C.event('OPER',cfg.resetMsg||'Plant reset to its starting condition');
    if(cfg.hmiPoll) cfg.hmiPoll(C,true);
    C.syncOperator(); renderLab();
  };

  /* ---------- tick ---------- */
  function tick(dt){
    const S=C.S; S.t+=dt;
    cfg.tick(dt,C);
    C.setAlarm('XA-PROG', S.logicMod, `${cfg.plcName||'PLC-1'} program checksum changed`, 1);
    C.setAlarm('XA-IDS', S.defense.ids && S.t-S.idsT<15, `IDS: ${S.idsMsg}`, 1);
    C.setAlarm('XA-COMM', S.dos, `${cfg.hmiName||'HMI'} ↔ ${cfg.plcName||'PLC-1'} communication timeout`, 1);
    S.hmiAcc+=dt; if(S.hmiAcc>=0.5){ S.hmiAcc=0; if(S.dos) S.hmiStale=true; else { S.hmiStale=false; cfg.hmiPoll && cfg.hmiPoll(C,false); } }
    S.histAcc+=dt; if(S.histAcc>=0.5){ S.histAcc=0; const p=cfg.sample&&cfg.sample(C); if(p){ p.t=S.t; S.hist.push(p); while(S.hist.length && S.t-S.hist[0].t>120) S.hist.shift(); } }
  }

  /* ---------- inspector ---------- */
  let selected=null;
  C.select=id=>{ selected=id; $$('#scene .dev').forEach(g=>g.classList.toggle('sel',g.dataset.dev===id)); renderInspector(); };
  function renderInspector(){
    if(!selected || !cfg.devInfo) return; const d=cfg.devInfo(selected,C); if(!d) return;
    const box=$('#inspector');
    box.innerHTML=`<h4>Inspector</h4><h3 style="margin:0">${esc(d.tag)}</h3><p class="muted small" style="margin:2px 0 8px">${esc(d.name)}</p>
      <table><tbody>${d.rows.map(([a,b])=>`<tr><td class="muted">${esc(a)}</td><td class="mono">${esc(b)}</td></tr>`).join('')}
      ${d.lvl?`<tr><td class="muted">Purdue</td><td>${esc(d.lvl)}</td></tr>`:''}${d.addr?`<tr><td class="muted">Address</td><td class="mono small">${esc(d.addr)}</td></tr>`:''}</tbody></table>
      <p class="small" style="color:var(--ink-soft)">${esc(d.desc)}</p>
      <div class="row wrap">${(d.actions||[]).map((a,i)=>`<button class="btn sm primary" type="button" data-act="${i}">${esc(a.label)}</button>`).join('')}</div>`;
    (d.actions||[]).forEach((a,i)=>$(`[data-act="${i}"]`,box).addEventListener('click',()=>{ a.fn(C); renderInspector(); }));
  }
  C.renderInspector=renderInspector;

  /* ---------- readouts helpers ---------- */
  C.ro=(l,v,c)=>`<div class="ro ${c||''}"><small>${esc(l)}</small><b>${esc(v)}</b></div>`;
  C.stale=()=>C.S.hmiStale?' stale':'';

  /* ---------- console tab markup ---------- */
  function buildConsole(){
    const root=$('#consoleTabs'); const tabs=[];
    if(cfg.ladder) tabs.push(['tab-ladder','Ladder logic']);
    (cfg.extraTabs||[]).forEach(t=>tabs.push([t.id,t.title]));
    tabs.push(['tab-io', cfg.ioTitle||'I/O &amp; Modbus map'],['tab-alarms','Alarms &amp; events <span class="badge" id="alarmBadge" hidden>0</span>'],['tab-trends','Trends'],['tab-lab','Fault &amp; attack lab']);
    const plc=cfg.plcName||'PLC-1';
    root.innerHTML=`<div class="tabs" role="tablist">${tabs.map(([id,t])=>`<button role="tab" type="button" data-tab="${id}">${t}</button>`).join('')}</div>
    ${cfg.ladder?`<div role="tabpanel" id="tab-ladder"><p class="muted small">${esc(plc)} program, online view. A contact turns green when it passes power, and a rung's coil lights when the whole rung is true. <span class="mono">[ ]</span> normally open · <span class="mono">[/]</span> normally closed · <span class="mono">( )</span> coil · <span class="mono">(L)/(U)</span> latch/unlatch.</p><div id="ladder" class="ladder"></div></div>`:''}
    ${(cfg.extraTabs||[]).map(t=>`<div role="tabpanel" id="${t.id}" hidden>${t.html}</div>`).join('')}
    <div role="tabpanel" id="tab-io" hidden><p class="muted small">${cfg.ioNote||`Live values read from ${esc(plc)} (${esc(cfg.plcIp||'')}, Modbus unit 1). Coils and holding registers can be written by anyone who can reach port 502.`}</p>
      <div class="table-wrap"><table><thead><tr><th>${cfg.ioAddrTitle||'Modbus'}</th><th>Tag</th><th>Type</th><th>Live value</th><th>Description</th></tr></thead><tbody id="ioTable"></tbody></table></div></div>
    <div role="tabpanel" id="tab-alarms" hidden><div class="grid g2"><div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><h4 style="margin:0">Alarm summary (ISA-18.2)</h4><button class="btn sm" type="button" id="ackAll">Acknowledge all</button></div>
      <div class="table-wrap"><table class="alarms"><thead><tr><th>Time</th><th>Tag</th><th>Message</th><th>Prio</th><th>State</th><th></th></tr></thead><tbody id="alarmTable"></tbody></table></div>
      <p class="muted small">Flashing = active and unacknowledged · solid = active and acknowledged · faded = cleared but still unacknowledged.</p></div>
      <div><h4>${esc(cfg.logTitle||'Event log')}</h4><ol id="eventLog" class="eventlog"></ol></div></div></div>
    <div role="tabpanel" id="tab-trends" hidden><p class="muted small">${cfg.trendNote||`HMI historian, last 2 ${cfg.secClock?'minutes':'hours'}. These values come through the HMI.`}</p>
      <div class="grid g3">${cfg.trends.map((tr,i)=>`<figure class="trend"><figcaption>${esc(tr.title)}</figcaption><canvas id="trend${i}" height="180"></canvas><div class="tlegend">${tr.series.map(s=>`<span><i style="background:${s.color};${s.limit!=null?'opacity:.6':''}"></i>${esc(s.label)}</span>`).join('')}</div></figure>`).join('')}</div></div>
    <div role="tabpanel" id="tab-lab" hidden><div class="grid g2"><div>
        <h3>Equipment faults</h3><p class="muted small">Inject a field failure, then diagnose it using the drawing, ${cfg.ladder?'the ladder, ':''}the I/O table, the alarms and the trends.</p>
        <div id="faultList" class="fault-list"></div><button class="btn sm" type="button" id="clearFaults">Clear all faults</button>
        <h3 style="margin-top:22px">Mystery fault challenge</h3><p class="muted small">Injects one random fault or insider attack without telling you which. Run the plant, gather evidence, then submit your diagnosis.</p>
        <div class="row wrap"><button class="btn primary sm" type="button" id="mysteryBtn">Inject mystery fault</button><select id="mysteryGuess" aria-label="Your diagnosis"></select><button class="btn sm" type="button" id="mysterySubmit">Submit diagnosis</button></div>
        <p id="mysteryResult" class="small" aria-live="polite"></p></div>
      <div><h3>${esc(cfg.attackTitle||'Cyber attacks')}</h3>
        <div class="net-scroll"><svg id="netDiagram" viewBox="0 0 520 ${netH()}" role="img" aria-label="Network diagram"></svg></div>
        <label class="field">Attacker foothold<select id="attackOrigin">${Object.entries(ORIGINS).map(([k,o])=>`<option value="${k}">${esc(o.label)}</option>`).join('')}</select></label>
        <div id="attackList" class="attack-list"></div>
        <h4 style="margin-top:14px">Defenses</h4><div id="defenseList" class="defense-list"></div>
        <div class="row wrap" style="margin-top:10px"><button class="btn sm" type="button" id="restoreBtn">Restore ${esc(plc)} from known-good backup</button>${(cfg.labButtons||[]).map((b,i)=>`<button class="btn sm" type="button" data-labbtn="${i}">${esc(b.label)}</button>`).join('')}<button class="btn sm" type="button" id="stopAttacks">Evict attacker (stop all attacks)</button></div></div></div>
      <h4 style="margin-top:18px">${esc(cfg.trafficTitle||`Traffic to ${plc} (writes and attacks)`)}</h4>
      <div class="table-wrap" style="max-height:240px;overflow:auto"><table><thead><tr><th>Time</th><th>Source</th><th>Function</th><th>Target</th><th>Value</th><th>Result</th></tr></thead><tbody id="modbusLog"></tbody></table></div></div>`;
  }

  /* ---------- ladder ---------- */
  C.NO=(l,k,o)=>Object.assign({t:'NO',l,k},o); C.NC=(l,k,o)=>Object.assign({t:'NC',l,k},o);
  C.CMP=(l,k,o)=>Object.assign({t:'CMP',l,k},o); C.TON=(l,k,o)=>Object.assign({t:'TON',l,k},o); C.OR=items=>({t:'OR',items});
  let RUNGS=[];
  function buildLadder(){
    if(!cfg.ladder) return; RUNGS=cfg.ladder.rungs;
    const elHtml=el=> el.t==='OR'? `<span class="par">${el.items.map(elHtml).join('')}</span>` :
      `<span class="ct"><span class="sym">${el.t==='NC'?'[/]':el.t==='TON'?'⏱':el.t==='CMP'?'[≥]':'[ ]'}</span>${esc(el.l)}</span>`;
    $('#ladder').innerHTML=RUNGS.map((r,i)=>`<div class="rung" data-i="${i}"><span class="rn">${String(i+1).padStart(3,'0')}</span><div class="cmt">${esc(r.c)}</div><span></span>
      <div class="line"><span class="rail"></span>${r.e.map(el=>`<span class="wire"></span>${elHtml(el)}`).join('')}<span class="wire grow"></span><span class="coil">( ${esc(r.coil)} )</span><span class="wire" style="width:8px"></span><span class="rail"></span></div></div>`).join('');
    RUNGS.forEach((r,i)=>r.dom=$(`#ladder .rung[data-i="${i}"]`));
  }
  function renderLadder(){
    if(!cfg.ladder || $('#tab-ladder').hidden) return;
    const get=cfg.ladder.get, mod=C.S.logicMod;
    const pass=el=> el.t==='OR'? el.items.some(pass) : (el.t==='NC'? !get(el.k,C) : !!get(el.k,C));
    RUNGS.forEach(r=>{
      const dom=r.dom; dom.classList.toggle('mod',!!(mod&&r.mod));
      const wires=$$(':scope > .line > .wire',dom), cts=$$(':scope > .line > .ct, :scope > .line > .par',dom);
      let power=true;
      r.e.forEach((el,i)=>{
        wires[i].classList.toggle('live',power);
        const ok=pass(el);
        if(el.t==='OR') $$('.ct',cts[i]).forEach((c,j)=>c.classList.toggle('true',pass(el.items[j])));
        else { cts[i].classList.toggle('true',ok); cts[i].classList.toggle('bypassed',mod&&!!el.byp); }
        power=power&&ok;
      });
      wires[r.e.length].classList.toggle('live',power); $('.coil',dom).classList.toggle('true',power);
    });
  }

  /* ---------- tables ---------- */
  function renderIO(){
    if($('#tab-io').hidden) return;
    const rows=cfg.ioRows(C);
    if(cfg.sp) Object.entries(cfg.sp).forEach(([k,d])=>{ const v=cfg.spValue(k,C); rows.push([String(d.hr),k,'Holding register (RW)',`${v} ${d.unit}${C.inRange(k,v)?'':' ⚠ out of range'}`,`${d.desc} (limits ${d.min}…${d.max})`]); });
    $('#ioTable').innerHTML=rows.map(r=>`<tr><td class="mono">${esc(r[0])}</td><td class="mono">${esc(r[1])}</td><td>${esc(r[2])}</td><td class="mono">${esc(r[3])}</td><td class="small">${esc(r[4])}</td></tr>`).join('');
  }
  function renderAlarms(){
    const S=C.S, list=Object.values(S.alarms).sort((a,b)=>a.prio-b.prio||b.t-a.t);
    const unack=list.filter(a=>!a.acked).length, badge=$('#alarmBadge'); badge.hidden=!unack; badge.textContent=unack;
    if(!S.dirty.alarms) return; S.dirty.alarms=false;
    $('#alarmTable').innerHTML=list.length? list.map(a=>{
      const cls=a.active?(a.acked?'ack-active':'unack-active'):'unack-rtn', st=a.active?(a.acked?'ACT · ACK':'ACT · UNACK'):'RTN · UNACK';
      return `<tr class="${cls}"><td class="mono">${C.clock(a.t)}</td><td class="mono">${esc(a.id)}</td><td>${esc(a.text)}</td><td class="prio p${a.prio}">${['','HIGH','MED','LOW'][a.prio]}</td><td class="small">${st}</td><td>${a.acked?'':`<button class="btn sm" type="button" data-ack="${esc(a.id)}">Ack</button>`}</td></tr>`;
    }).join('') : '<tr><td colspan="6" class="muted">No alarms.</td></tr>';
  }
  const KMAP={HACCP:'BWRB', LOG:'BWRB', SOLAS:'BWRB'};
  function renderEvents(){ const S=C.S; if(!S.dirty.events) return; S.dirty.events=false;
    $('#eventLog').innerHTML=S.events.slice(0,150).map(e=>`<li class="k-${KMAP[e.kind]||e.kind}"><time>${C.clock(e.t)}</time><span class="k">${e.kind}</span><span>${esc(e.msg)}</span></li>`).join(''); }
  function renderModbus(){ const S=C.S; if(!S.dirty.modbus) return; S.dirty.modbus=false;
    $('#modbusLog').innerHTML=S.modbus.length? S.modbus.map(m=>`<tr><td class="mono">${C.clock(m.t)}</td><td class="mono">${esc(m.src)}</td><td class="mono">${esc(m.fn)}</td><td class="mono">${esc(m.tgt)}</td><td class="mono">${esc(m.val)}</td><td class="${m.cls==='ok'?'res-ok':m.cls==='block'?'res-block':'res-legit'}">${esc(m.result)}</td></tr>`).join('') : '<tr><td colspan="6" class="muted">No writes yet.</td></tr>'; }

  /* ---------- trends ---------- */
  const css=v=>getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  function chart(cv,tr){
    const dpr=window.devicePixelRatio||1, w=cv.clientWidth, h=cv.clientHeight; if(!w) return;
    if(cv.width!==Math.round(w*dpr)){ cv.width=Math.round(w*dpr); cv.height=Math.round(h*dpr); }
    const c=cv.getContext('2d'); c.setTransform(dpr,0,0,dpr,0,0); c.clearRect(0,0,w,h);
    const lo=typeof tr.lo==='function'?tr.lo(C):tr.lo, hi=typeof tr.hi==='function'?tr.hi(C):tr.hi, fmt=tr.fmt||(v=>v.toFixed(0));
    const L=38, T=6, B=16, pw=w-L-6, ph=h-T-B;
    c.strokeStyle=css('--line'); c.fillStyle=css('--muted'); c.font='10px ui-monospace,monospace'; c.lineWidth=1;
    for(let i=0;i<=4;i++){ const y=T+ph*i/4; c.beginPath(); c.moveTo(L,y); c.lineTo(L+pw,y); c.stroke(); c.fillText(fmt(hi-(hi-lo)*i/4),2,y+3); }
    c.fillText(cfg.secClock?'−2 min':'−2 h',L,h-3); c.fillText('now',L+pw-18,h-3);
    const H=C.S.hist; if(H.length<2) return; const t0=C.S.t-120;
    tr.series.forEach(s=>{
      const col=s.color.startsWith('--')?css(s.color):s.color;
      if(s.limit!=null){ const lv=typeof s.limit==='function'?s.limit(C):s.limit; const y=T+ph*(1-clamp((lv-lo)/(hi-lo),0,1)); c.setLineDash([4,4]); c.strokeStyle=col; c.globalAlpha=.6; c.beginPath(); c.moveTo(L,y); c.lineTo(L+pw,y); c.stroke(); c.setLineDash([]); c.globalAlpha=1; return; }
      c.strokeStyle=col; c.lineWidth=1.8; c.beginPath(); let first=true;
      H.forEach(p=>{ const v=s.get(p); if(v==null||!Number.isFinite(v)) return; const x=L+pw*(p.t-t0)/120, y=T+ph*(1-clamp((v-lo)/(hi-lo),0,1)); first? c.moveTo(x,y):c.lineTo(x,y); first=false; });
      c.stroke();
    });
  }
  function renderTrends(){ if($('#tab-trends').hidden) return; cfg.trends.forEach((tr,i)=>chart($('#trend'+i),tr)); }

  /* ---------- fault & attack lab ---------- */
  function netH(){ return Math.max(210, 40+(cfg.otNodes||[]).length*48); }
  function buildLab(){
    $('#faultList').innerHTML=cfg.faults.map(f=>`<label class="fault-item"><input type="checkbox" data-fault="${f.id}"><div><b>${f.id} · ${esc(f.name)}</b><span>${esc(f.desc)}</span></div></label>`).join('');
    $$('#faultList input').forEach(i=>i.addEventListener('change',()=>{ setFault(i.dataset.fault,i.checked); renderLab(); }));
    $('#clearFaults').addEventListener('click',()=>{ cfg.faults.forEach(f=>setFault(f.id,false)); renderLab(); });
    $('#mysteryGuess').innerHTML='<option value="">Your diagnosis…</option>'+cfg.faults.map(f=>`<option value="${f.id}">${esc(f.name)}</option>`).join('')+cfg.attacks.map(a=>`<option value="${a.id}">Attack: ${esc(a.name)}</option>`).join('');
    $('#mysteryBtn').addEventListener('click',()=>{
      clearMystery();
      const pool=cfg.mysteryPool, id=pool[Math.floor(Math.random()*pool.length)];
      C.S.mystery=id; if(id.startsWith('A')) launchAttack(id,true);
      const r=$('#mysteryResult'); r.textContent='A mystery fault is now active. Run the plant and gather evidence.'; r.style.color='';
    });
    $('#mysterySubmit').addEventListener('click',()=>{
      const S=C.S, g=$('#mysteryGuess').value, r=$('#mysteryResult');
      if(!S.mystery){ r.textContent='Inject a mystery fault first.'; return; }
      if(!g){ r.textContent='Pick a diagnosis first.'; return; }
      const name=id=>(cfg.faults.find(f=>f.id===id)||cfg.attacks.find(a=>a.id===id)).name;
      if(g===S.mystery){ r.textContent=`Correct: ${name(S.mystery)}. The fault has been cleared.`; r.style.color='var(--ok)'; S.flags['mystery-solved']=true; C.event('OPER',`Mystery diagnosed: ${name(S.mystery)}`); clearMystery(); }
      else { r.textContent=`Not quite. "${name(g)}" doesn't explain all the evidence. Keep investigating.`; r.style.color='var(--bad)'; }
    });
    $('#attackOrigin').addEventListener('change',e=>{ C.S.origin=e.target.value; reevaluate(); renderLab(); });
    $('#defenseList').innerHTML=DEFENSES.map(d=>`<label class="check" title="${esc(d.desc)}"><input type="checkbox" data-def="${d.id}"> <span><b>${esc(d.name)}</b> <span class="muted small">· ${esc(d.desc)}</span></span></label>`).join('');
    $$('#defenseList input').forEach(i=>i.addEventListener('change',()=>{ C.S.defense[i.dataset.def]=i.checked; C.event('OPER',`Defense ${i.checked?'enabled':'disabled'}: ${DEFENSES.find(d=>d.id===i.dataset.def).name}`); reevaluate(); renderLab(); }));
    $('#restoreBtn').addEventListener('click',restoreBackup);
    (cfg.labButtons||[]).forEach((b,i)=>$(`[data-labbtn="${i}"]`).addEventListener('click',()=>{ b.fn(C); renderLab(); }));
    $('#stopAttacks').addEventListener('click',()=>{ Object.keys(C.S.attack).forEach(id=>{ if(!C.S.attack[id].insider) stopAttack(id); }); C.event('OPER','Attacker evicted: sessions killed, accounts disabled'); renderLab(); });
  }
  function setFault(id,on){
    const S=C.S, f=cfg.faults.find(x=>x.id===id);
    if(on && !S.faults[id]){ S.faults[id]=true; C.event('FIELD',`Fault injected: ${f.name}`); cfg.onFault&&cfg.onFault(id,true,C); }
    else if(!on && S.faults[id]){ delete S.faults[id]; C.event('FIELD',`Fault cleared: ${f.name}`); cfg.onFault&&cfg.onFault(id,false,C); }
  }
  C.setFault=setFault;
  function clearMystery(){
    const S=C.S, m=S.mystery; if(!m) return;
    if(m.startsWith('A')){ const a=cfg.attacks.find(x=>x.id===m);
      if(a.kind==='mitm'){ S.mitm=null; delete S.attack[m]; } else if(a.kind==='dos'){ S.dos=false; delete S.attack[m]; }
      else if(a.kind==='prog') S.logicMod=false; else { delete S.attack[m]; cfg.clearAttack&&cfg.clearAttack(m,C); } }
    else cfg.onFault&&cfg.onFault(m,false,C);
    S.mystery=null; C.syncOperator();
  }
  function renderLab(){
    const S=C.S;
    $$('#faultList input').forEach(i=>{ i.checked=!!S.faults[i.dataset.fault]; i.closest('.fault-item').classList.toggle('on',i.checked); });
    $$('#defenseList input').forEach(i=>i.checked=!!S.defense[i.dataset.def]);
    $('#attackOrigin').value=S.origin;
    $('#attackList').innerHTML=cfg.attacks.map(a=>{ const pers=a.persist||a.kind==='mitm'||a.kind==='dos', live=pers && S.attack[a.id] && !S.attack[a.id].insider;
      return `<div class="attack-item ${live?'live':''}"><div><b>${a.id} · ${esc(a.name)}</b><span>${esc(a.desc)}</span></div><button class="btn sm ${live?'stop':''}" type="button" data-atk="${a.id}">${live?'Stop':'Launch'}</button></div>`; }).join('');
    $$('#attackList [data-atk]').forEach(b=>b.addEventListener('click',()=>{ const id=b.dataset.atk, st=C.S.attack[id];
      if(st && !st.insider){ stopAttack(id); C.event('CYBER',`Attack stopped: ${cfg.attacks.find(x=>x.id===id).name}`); renderLab(); } else launchAttack(id,false); }));
    renderNet();
  }
  C.renderLab=()=>renderLab();
  function renderNet(){
    const S=C.S, D=S.defense, o=S.origin, nodes=cfg.otNodes||[], H=netH(), mid=H/2;
    const node=(x,y,w,label,ip,cls)=>`<g class="net-node ${cls||''}"><rect x="${x-w/2}" y="${y-16}" width="${w}" height="32"/><text x="${x}" y="${y-2}">${esc(label)}</text><text class="ip" x="${x}" y="${y+10}">${esc(ip)}</text></g>`;
    const ys=nodes.map((n,i)=>nodes.length===1?mid:36+i*(H-72)/(nodes.length-1));
    const left=cfg.itNodes||[{label:'Shore · VSAT',ip:'satellite link'},{label:'Crew Wi-Fi laptop',ip:'10.20.0.66',origin:'crew'},{label:"Officers' PCs",ip:'10.20.0.0/24'}];
    const ly=left.map((n,i)=>36+i*(H-72)/(left.length-1));
    const nn=n=>typeof n==='function'?n(C):n;
    $('#netDiagram').innerHTML=`
      <rect class="net-zone it" x="6" y="6" width="168" height="${H-12}" rx="10"/><text class="net-zone-lbl" x="14" y="20" fill="var(--info)">${esc(cfg.itZone||'BUSINESS / CREW (L4–5)')}</text>
      <rect class="net-zone ot" x="262" y="6" width="252" height="${H-12}" rx="10"/><text class="net-zone-lbl" x="270" y="20" fill="var(--ok)">${esc(cfg.otZone||'OT NETWORK (L1–3)')}</text>
      <line class="net-link" x1="90" y1="${ly[0]}" x2="90" y2="${ly[ly.length-1]}"/><line class="net-link" x1="90" y1="${mid}" x2="218" y2="${mid}"/><line class="net-link" x1="218" y1="${mid}" x2="330" y2="${mid}"/>
      ${ys.map(y=>`<line class="net-link" x1="330" y1="${mid}" x2="450" y2="${y}"/>`).join('')}
      <line class="net-link" x1="330" y1="${mid}" x2="330" y2="${H-40}"/>
      ${left.map((n,i)=>node(90,ly[i],128,n.label,n.ip,n.origin&&o===n.origin?'attacker':'')).join('')}
      <g class="net-node fw ${D.seg?'on':''}"><rect x="190" y="${mid-17}" width="56" height="34"/><text x="218" y="${mid-2}">Firewall</text><text class="ip" x="218" y="${mid+10}">${D.seg?'deny IT→OT':'any → any'}</text></g>
      ${node(330,mid,70,'OT switch',D.ids?'IDS span ✓':'—')}${node(330,H-40,104,cfg.vendorLabel||'Vendor jump host',ORIGINS.vendor?ORIGINS.vendor.ip:'',o==='vendor'?'attacker':'')}
      ${nodes.map((n,i)=>{ n=nn(n); return node(450,ys[i],112,n.label,n.ip,n.origin&&o===n.origin?'attacker':''); }).join('')}`;
  }

  /* ---------- operator sync ---------- */
  C.syncOperator=()=>{
    const S=C.S;
    $$('#speedSeg button').forEach(b=>b.setAttribute('aria-pressed',String(Number(b.dataset.speed)===S.speed)));
    const lt=$('#labelsToggle'); if(lt) lt.checked=S.labels;
    cfg.syncOperator&&cfg.syncOperator(C);
  };

  /* ---------- checkpoints and record ---------- */
  const CHECKS=cfg.checks.concat([{id:'quiz', lab:'Check', text:'Knowledge check ≥ 80 %', test:()=>false}]);
  const rec=Labs.record(cfg.key,{name:'',course:'',instructor:'',date:'',checks:{},notes:{},quiz:null});
  C.rec=rec;
  function checkProgress(){
    const done={...rec.data.checks}; let ch=false;
    CHECKS.forEach(c=>{ if(!done[c.id] && c.test(C.S.flags,C)){ done[c.id]=new Date().toISOString(); ch=true; C.event('OPER',`Checkpoint complete: ${c.lab}: ${c.text}`); } });
    if(ch) rec.set({checks:done});
  }
  function renderRecord(){
    const d=rec.data, n=CHECKS.filter(c=>d.checks[c.id]).length;
    $('#progressText').textContent=`${n} / ${CHECKS.length} checkpoints`; $('#progressBar').style.width=(100*n/CHECKS.length)+'%';
    $$('.checkpoint').forEach(el=>el.classList.toggle('done',!!d.checks[el.dataset.check]));
    $('#recSummary').innerHTML=CHECKS.map(c=>`<li class="${d.checks[c.id]?'done':''}"><span>${d.checks[c.id]?'✓':'○'}</span><span><b>${c.lab}</b> · ${esc(c.text)}${c.id==='quiz'&&d.quiz?` (${d.quiz.score}/${d.quiz.total})`:''}</span></li>`).join('');
  }
  function buildRecord(){
    $('#recordBox').innerHTML=`<div class="grid g2"><div class="panel"><div class="grid g2">
      <label class="field">Name<input type="text" id="recName" autocomplete="name"></label><label class="field">Course and section<input type="text" id="recCourse"></label>
      <label class="field">Instructor<input type="text" id="recInstructor"></label><label class="field">Date started<input type="date" id="recDate"></label></div>
      <div style="margin-top:16px"><div style="display:flex;justify-content:space-between"><b>Progress</b><span id="progressText">0 / 0</span></div><div class="progress" style="margin-top:6px"><span id="progressBar"></span></div></div>
      <div class="row wrap no-print" style="margin-top:16px"><button class="btn primary sm" type="button" id="btnSaveFile">Download record</button><label class="btn sm" for="fileLoad">Load record…</label>
      <input type="file" id="fileLoad" accept="application/json" hidden><button class="btn sm" type="button" id="btnPrint">Print lab record</button><button class="btn sm" type="button" id="btnClear">Clear my work</button></div></div>
      <div class="panel"><h4>Checkpoints</h4><ul id="recSummary" class="rec-summary"></ul></div></div>`;
    const d=rec.data;
    [['#recName','name'],['#recCourse','course'],['#recInstructor','instructor'],['#recDate','date']].forEach(([id,k])=>{ const el=$(id); el.value=d[k]||''; el.addEventListener('input',()=>rec.set({[k]:el.value})); });
    if(!d.date){ const t=new Date().toISOString().slice(0,10); $('#recDate').value=t; rec.set({date:t}); }
    $$('textarea[data-note]').forEach(t=>{ t.value=(d.notes||{})[t.dataset.note]||''; t.addEventListener('input',()=>rec.set({notes:{...rec.data.notes,[t.dataset.note]:t.value}})); });
    $('#btnSaveFile').addEventListener('click',()=>rec.download(`${cfg.fileStem}-lab-record${rec.data.name?'-'+rec.data.name.replace(/\W+/g,'-'):''}.json`));
    $('#fileLoad').addEventListener('change',e=>{ const f=e.target.files[0]; if(f) rec.load(f).then(()=>location.reload()).catch(()=>alert('That file is not a valid lab record.')); });
    $('#btnPrint').addEventListener('click',()=>window.print());
    $('#btnClear').addEventListener('click',()=>{ if(confirm('Clear your name, notes, checkpoints and quiz score from this browser?')){ rec.clear(); location.reload(); } });
    rec.onChange(renderRecord); renderRecord();
  }

  /* ---------- loop ---------- */
  let last=performance.now(), uiAcc=0, slowAcc=0;
  function frame(now){
    const dtReal=Math.min(0.1,(now-last)/1000); last=now;
    let rem=dtReal*C.S.speed; while(rem>1e-6){ const h=Math.min(rem,0.04); tick(h); rem-=h; }
    cfg.renderScene(dtReal*C.S.speed,C);
    uiAcc+=dtReal; slowAcc+=dtReal;
    if(uiAcc>=0.2){ uiAcc=0; cfg.renderUI(C);
      const comm=$('#hmiComm'); if(comm){ comm.className='pill '+(C.S.dos?'bad':'ok'); comm.innerHTML=`<span class="dot"></span>${C.S.dos?`${esc(cfg.plcName||'PLC')} link TIMEOUT: data stale`:`${esc(cfg.plcName||'PLC')} link OK`}`; }
      $('#simClock').textContent=C.clock(C.S.t);
      $('#scene').classList.toggle('nolabels',!C.S.labels);
      renderLadder(); renderAlarms(); renderEvents(); renderModbus(); renderTrends(); }
    if(slowAcc>=0.5){ slowAcc=0; renderIO(); renderInspector(); checkProgress(); if(!$('#tab-lab').hidden) renderNet(); }
    requestAnimationFrame(frame);
  }

  // advance the simulation synchronously (used by automated checks; the page itself runs on requestAnimationFrame)
  C.step=sec=>{ let rem=sec; while(rem>1e-6){ const h=Math.min(rem,0.04); tick(h); rem-=h; } cfg.renderScene(0,C); cfg.renderUI(C); renderLadder(); renderAlarms(); renderEvents(); renderModbus(); renderIO(); checkProgress(); };
  window.Console.last=C;
  C.start=()=>{
    cfg.buildScene(C);
    buildConsole(); buildLadder(); buildLab();
    C.showTab=Labs.tabs($('#consoleTabs'));
    $$('#consoleTabs [role=tab]').forEach(b=>b.addEventListener('click',()=>setTimeout(()=>{ renderIO(); renderTrends(); renderLadder(); },0)));
    $('#alarmTable').addEventListener('click',e=>{ const b=e.target.closest('[data-ack]'); if(b && C.hmiOnline('ACK')) C.ack(b.dataset.ack); });
    $('#ackAll').addEventListener('click',()=>{ if(C.hmiOnline('ACK')) Object.keys(C.S.alarms).forEach(C.ack); });
    $$('#speedSeg button').forEach(b=>b.addEventListener('click',()=>{ C.S.speed=Number(b.dataset.speed); C.syncOperator(); }));
    const lt=$('#labelsToggle'); if(lt) lt.addEventListener('change',e=>C.S.labels=e.target.checked);
    const rs=$('#resetSim'); if(rs) rs.addEventListener('click',()=>C.reset());
    const svg=$('#scene');
    svg.addEventListener('click',e=>{ const g=e.target.closest('.dev'); if(g) C.select(g.dataset.dev); });
    svg.addEventListener('keydown',e=>{ const g=e.target.closest('.dev'); if(g && (e.key==='Enter'||e.key===' ')){ e.preventDefault(); C.select(g.dataset.dev); } });
    cfg.buildOperator(C);
    C.reset();
    buildRecord();
    Labs.quiz($('#quizBox'),cfg.quiz,(score,total)=>{ rec.set({quiz:{score,total,at:new Date().toISOString()}}); if(score/total>=0.8 && !rec.data.checks.quiz) rec.set({checks:{...rec.data.checks,quiz:new Date().toISOString()}}); });
    Labs.glossary($('#glossaryGrid'),cfg.glossary);
    $$('[data-try]').forEach(b=>b.addEventListener('click',()=>{ const f=cfg.tryIt&&cfg.tryIt[b.dataset.try]; if(f) f(C); renderLab(); $('#simulator').scrollIntoView({behavior:'smooth'}); }));
    document.addEventListener('themechange',renderTrends);
    if(cfg.firstSelect) C.select(cfg.firstSelect);
    requestAnimationFrame(t=>{ last=t; requestAnimationFrame(frame); });
  };
  return C;
}
window.Console={create};
})();
