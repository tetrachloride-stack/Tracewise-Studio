"""Self-contained, read-only review console for sanitized incident packages.

The only browser output is a user-initiated local JSON download. A review
annotates the exported copy without changing the verified approval fields.
"""
import base64
import hashlib

from .desk import _payload


def html(reports):
    """Return one offline document. Reject executable or applied packages."""
    data = (_payload(reports).replace("&", "\\u0026").replace("<", "\\u003c")
            .replace(">", "\\u003e"))
    digest = base64.b64encode(hashlib.sha256(_JS.encode("utf8")).digest()).decode()
    return (_SHELL.replace("%%DIGEST%%", digest)
            + '<script type="application/json" id="records">' + data
            + "</script><script>" + _JS + "</script></body></html>")


_SHELL = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-%%DIGEST%%'; style-src 'unsafe-inline'; connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'">
<title>Tracewise · Incident review</title>
<style>
*{box-sizing:border-box}
:root{--ink:#172d3b;--teal:#076c65;--sub:#516577;--line:#d8e1e6;--sea:#e0f3ef;--bg:#f3f6f8;--warn:#8c440e;--hot:#a23f27;--code:ui-monospace,Consolas,monospace}
body{margin:0;background:var(--bg);font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--ink);overflow-wrap:anywhere}
button,input,select,textarea{font:inherit;min-width:0;border:1px solid #bdcdd2;background:white;color:inherit;border-radius:7px;padding:8px 11px}
button,summary,select{cursor:pointer}
button{font-weight:600;line-height:1.32}
button:hover:not(:disabled),summary:hover{color:var(--teal);background:var(--sea)}
:focus-visible{outline:3px solid #3473d5;outline-offset:2px}
button:disabled{opacity:.48;cursor:default}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(22px,2vw,30px);line-height:1.25;letter-spacing:-.025em}
h2{font-size:17px;line-height:1.4;letter-spacing:-.015em}
h3{font-size:14px}
header,.row,.between,.brand{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.between,header{justify-content:space-between}
header{background:#102c3a;color:white;min-height:58px;padding:10px 24px}
.brand{font-weight:650;font-size:20px;letter-spacing:-.03em}
.brand span{border-left:1px solid #446071;margin-left:10px;padding-left:15px;color:#c1d6e2;font-size:14px;letter-spacing:0;font-weight:400}
header small{font-size:13px;color:#bfe4df}
main{max-width:1680px;margin:auto;display:grid;grid-template-columns:238px minmax(0,1fr);gap:20px;padding:20px}
main>*,article>*,section,details{min-width:0}
nav{position:sticky;top:15px;align-self:start;max-height:calc(100vh - 40px);overflow-y:auto;padding:4px}
nav input,nav select,textarea{width:100%;margin-top:9px}
#queue{display:grid;grid-template-columns:minmax(0,1fr);gap:6px;margin:12px 0}
#queue button{display:block;width:100%;text-align:left;border:1px solid transparent;background:transparent;padding:12px}
#queue button:hover{background:#e5eeef}
#queue [aria-current=true]{border-color:#95c9c2;background:white;box-shadow:inset 4px 0 var(--teal)}
#queue button strong,#queue button>span{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#queue button strong{margin:5px 0;font-size:14px}
.sub,small{font-size:13px;font-weight:400;color:var(--sub)}
.micro,.eyebrow,.badge{font-size:12px;font-weight:600}
.eyebrow{text-transform:uppercase;letter-spacing:.085em;color:var(--sub)}
.badge{padding:3px 8px;border-radius:6px;display:inline-block;line-height:1.45;background:#ecf0f3;color:#435c6e}
.good{color:var(--teal);background:var(--sea)}
.hot{color:var(--hot);background:#fce9e4}
.warn{color:var(--warn);background:#fff2d9}
.dot{display:inline-block;width:7px;height:7px;background:currentColor;border-radius:50%;margin-right:6px}
.head{margin:3px 0 16px}
.head h1{margin:5px 0}
.columns{display:grid;grid-template-columns:minmax(0,1.56fr) minmax(310px,1fr);align-items:start;gap:16px}
.stack{display:grid;grid-template-columns:minmax(0,1fr);gap:14px;min-width:0}
.panel,details{background:white;border:1px solid var(--line);border-radius:11px}
.panel{padding:18px}
.panel>*+*,.chunk>*+*{margin-top:9px}
.focus{border-top:3px solid var(--teal)}
.lead{font-size:16px;font-weight:550;line-height:1.48}
.callout{background:#fff5df;color:#743800;padding:10px 12px;border-radius:7px}
.statline{padding-top:12px;border-top:1px solid var(--line);gap:8px 15px}
.label{color:var(--sub);font-size:13px;font-weight:500}
summary{font-size:14px;font-weight:600;padding:13px 16px;border-radius:10px}
details[open]>summary{border-bottom:1px solid var(--line);border-radius:10px 10px 0 0}
.chunk{padding:12px 16px}
.chunk+.chunk{border-top:1px solid var(--line)}
.chunk p{white-space:pre-wrap}
.chunk .row{gap:5px}
.cite{font:600 12px var(--code);border:1px solid #cbe1dd;color:var(--teal);background:#f2f9f8;padding:4px 6px}
.map{overflow:auto;max-height:300px;margin:14px 0 0;border-radius:7px;outline-offset:0;background:radial-gradient(#dfe6ea .7px,transparent .9px) 1px 1px / 13px 13px,#f8fafb}
.map svg{display:block;max-width:none;margin:auto}
.legend{display:inline-block;width:20px;border-top:2px solid var(--teal)}
.legend.dash{border-top:2px dashed #627584;margin-left:8px}
.changes{max-height:265px;overflow:auto;background:#122f3e;color:#f3f8f8;font:13px/1.6 var(--code);padding:12px;white-space:pre-wrap;border-radius:7px}
.plus{color:#96f4d8}.minus{color:#ffb9a8}
.review{background:#f9fcfb;border:1px solid #accfc9}
.controls{display:grid;grid-template-columns:1fr 1fr;gap:7px}
.controls button:last-child{grid-column:1/-1}
.controls button[aria-pressed=true],.primary{background:var(--teal);border-color:var(--teal);color:white}
.controls button[aria-pressed=true]:hover,.primary:hover:not(:disabled){background:#085951;color:white}
.primary{padding:11px 15px;font-size:14px}
.textlink{font-size:13px;padding:5px 7px;border:none;color:var(--teal);background:transparent}
textarea{resize:vertical;display:block;min-height:48px;max-height:160px}
.review p{font-size:13px}
.review .note{padding:6px 0;color:var(--teal);background:transparent;border:0;font-size:13px}
.review .primary{padding:9px 12px}
dialog{border:1px solid var(--line);border-radius:14px;box-shadow:0 20px 80px #0e293740;width:min(630px,95vw);max-height:85vh;padding:0;color:var(--ink)}
dialog::backdrop{background:#0f283b73}
dialog>.between{position:sticky;top:0;background:white;padding:13px 15px;border-bottom:1px solid var(--line);z-index:1}
#record{background:#f2f9f8}
#record p{font-family:var(--code);font-size:14px}
.mutedline{border-top:1px solid var(--line);margin-top:12px;padding-top:10px}
.empty{text-align:center;color:var(--sub);padding:40px}
.hide{display:none!important}
@media(max-width:1160px){main{grid-template-columns:205px minmax(0,1fr);padding:14px;gap:12px}.panel{padding:14px}.columns{gap:12px}}
@media(max-width:980px){main{display:block}nav{position:static;max-height:none;margin-bottom:14px}nav input{width:56%}nav select{width:42%;float:right}#queue{display:flex;overflow:auto;margin:8px 0}#queue button{min-width:184px;max-width:205px;flex-shrink:0;padding:8px 10px}}
@media(max-width:740px){.columns{display:flex;flex-direction:column}.stack{display:contents}.stack>*{width:100%}.focus{order:-4}.plan{order:-3}.review{order:-2}.graph{order:-1}header{padding:9px 16px}.brand span{display:none}main{padding:10px}.head{padding:0 5px}.between{gap:7px}}
@media print{nav,header,button,textarea,.controls,.review label,dialog{display:none!important}main,.columns,.stack{display:block}body{background:white}.panel,details{break-inside:avoid;margin-bottom:8px}}
</style></head><body>
<header><div class="brand">
<svg viewBox="0 0 32 32" width="30" height="30" aria-hidden="true"><path d="M5 7h22M5 16h9l5 9h8" stroke="#6cddd0" fill="none" stroke-width="3" stroke-linecap="round"/><path d="M16 7v9" stroke="white" stroke-width="3"/><circle cx="16" cy="16" r="4" fill="white"/></svg>
Tracewise <span>Incident review</span></div>
<small>1.0 &nbsp; · &nbsp; Offline &nbsp; · &nbsp; Read-only</small></header>
<main>
<nav aria-label="Review queue">
<div class="between"><h2>Review queue</h2><span class="badge" id="total"></span></div>
<input type="search" placeholder="Search cases" aria-label="Search cases" id="search" maxlength="160">
<select id="filter" aria-label="Filter cases">
<option value="">All cases</option><option value="incident">Incidents</option>
<option value="insufficient_evidence">Insufficient evidence</option><option value="false_alarm">False alarms</option>
<option value="pending">Awaiting decision</option><option value="done">Reviewed</option></select>
<div id="queue"></div>
<div class="between"><button id="prev" aria-label="Previous page">‹</button><small id="range" aria-live="polite"></small><button id="next" aria-label="Next page">›</button></div>
</nav>
<article id="view" aria-label="Selected incident"></article>
</main>
<dialog id="evidence" aria-labelledby="citation"><div class="between"><h2 id="citation">Evidence</h2><button id="close">Close</button></div><div id="record" class="chunk"></div></dialog>
"""


_JS = r"""
'use strict';
const $ = id => document.getElementById(id);
const rows = JSON.parse($('records').textContent);
const decisions = new Map(), notes = new Map(), size = 10;
let current = -1, offset = 0, matches = [];
const arr = x => Array.isArray(x) ? x : x == null ? [] : [x];
const str = x => x == null ? '' : typeof x==='object' ? JSON.stringify(x) : String(x);
const label = x => str(x).replaceAll('_',' ');
const time = x => str(x).replace('T',' ').replace(/Z$/,' UTC');
function el(parent,tag,text='',cls=''){
  const n=document.createElement(tag);
  if(cls)n.className=cls;
  n.textContent=str(text);
  parent.append(n);
  return n;
}
const div=(p,cls='')=>el(p,'div','',cls);
const button=(p,txt,run,cls='')=>{
  const b=el(p,'button',txt,cls);
  b.type='button'; b.addEventListener('click',run);
  return b;
};
const badge=(p,x,tone='')=>el(p,'span',label(x),'badge '+tone);
const verdict=(p,r)=>badge(p,({incident:'Incident',insufficient_evidence:'Insufficient evidence',false_alarm:'False alarm'})[r.verdict]||label(r.verdict),
                           r.verdict==='incident'?'hot':r.verdict==='false_alarm'?'good':'warn');
function detail(p,title,count){
  const d=el(p,'details');
  el(d,'summary',title+(count==null?'':' · '+count));
  return d;
}
function lines(p,x){
  for(const s of arr(x))el(p,'p',s);
}
function fact(p,k,v){
  if(!arr(v).length)return;
  const d=div(p); el(d,'h3',k);lines(d,v);
}
function list(){
  const q=$('queue');q.replaceChildren();
  $('total').textContent=matches.length+' / '+rows.length;
  const end=Math.min(offset+size,matches.length);
  for(const i of matches.slice(offset,end)){
    const r=rows[i],b=button(q,'',()=>{current=i;list();render();$('title').focus()});
    b.setAttribute('aria-current',String(i===current));
    const top=div(b,'between');verdict(top,r);
    el(top,'span','#'+(i+1),'sub');el(b,'strong',r.target||r.id);
    el(b,'span',decisions.get(i)?.decision||r.domain||label(r.cause_status),'sub');
  }
  $('prev').disabled=!offset;
  $('next').disabled=end>=matches.length;
  $('range').textContent=matches.length?(offset+1)+'–'+end+' of '+matches.length:'No matches';
  q.scrollLeft=0;
  const active=q.querySelector('[aria-current=true]');
  if(active&&q.scrollWidth>q.clientWidth)q.scrollLeft=active.offsetLeft-q.offsetLeft;
}
function search(reset){
  const term=$('search').value.trim().toLowerCase(), f=$('filter').value;
  matches=[];
  rows.forEach((r,i)=>{
    if(f&&!(f==='pending'?!decisions.has(i):f==='done'?decisions.has(i):r.verdict===f))return;
    if(term&&![r.target,r.component,r.id,r.domain,r.family,r.cause,r.summary].some(x=>str(x).toLowerCase().includes(term)))return;
    matches.push(i);
  });
  if(reset||!matches.includes(current)){offset=0;current=matches[0]??-1}
  else offset=Math.floor(matches.indexOf(current)/size)*size;
  list();render();
}
function page(delta){
  if(matches[offset+delta]===undefined)return;
  offset+=delta;current=matches[offset];list();render();
}
$('prev').onclick=()=>page(-size);$('next').onclick=()=>page(size);
$('search').oninput=$('filter').onchange=()=>search(true);
$('close').onclick=()=>$('evidence').close();
function show(record){
  const d=$('record');d.replaceChildren();
  $('citation').textContent='Evidence · '+record.id;
  el(d,'h3',record.source);el(d,'small',time(record.at));
  el(d,'p',record.detail);
  $('evidence').showModal();$('evidence').scrollTop=0;
}
function graph(p,dep,refs){
  const nodes=arr(dep.nodes),edges=arr(dep.edges);
  if(!nodes.length)return;
  const box=div(p,'panel graph');
  const top=div(box,'between');el(top,'h2','Dependency map');
  const legend=div(top,'row sub');
  el(legend,'i','','legend');el(legend,'span','Observed');
  el(legend,'i','','legend dash');el(legend,'span','Other links');
  // A bounded, deterministic layered layout. Never infer the cause from layout.
  const remaining=new Set(nodes.map(n=>n.id)),position=new Map(),layers=[];
  if(nodes.length<=80&&edges.length<=180){
    while(remaining.size){
      const blocked=new Set(edges.filter(e=>remaining.has(e.from)).map(e=>e.to));
      const layer=[...remaining].filter(id=>!blocked.has(id));
      if(!layer.length)break;
      layers.push(layer);
      layer.forEach(id=>remaining.delete(id));
    }
  }
  if(!remaining.size){
    const width=layers.length*185-20, height=88*Math.max(...layers.map(x=>x.length));
    const map=div(box,'map');map.tabIndex=0;
    const svg=(parent,tag,attrs,txt='')=>{
      const n=document.createElementNS('http://www.w3.org/2000/svg',tag);
      for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);
      n.textContent=str(txt);parent.append(n);return n;
    };
    const root=svg(map,'svg',{viewBox:'0 0 '+width+' '+height,role:'img','aria-label':'Dependency map. All links are listed below.'});
    root.style.width='100%';root.style.minWidth=Math.round(width*.85)+'px';
    root.style.maxWidth=Math.round(width*1.13)+'px';
    layers.forEach((layer,col)=>layer.forEach((id,i)=>position.set(id,[10+col*185,(i+.5)*height/layer.length])));
    for(const e of edges){
      if(!position.has(e.from)||!position.has(e.to))continue;
      const [a,b]=position.get(e.from),[x,y]=position.get(e.to);
      const start=a+145,mid=(start+x)/2,color=e.role==='observed'?'#076c65':'#627584';
      svg(root,'path',{d:'M'+start+' '+b+' C'+mid+' '+b+' '+mid+' '+y+' '+(x-4)+' '+y,fill:'none',stroke:color,'stroke-width':2,'stroke-dasharray':e.role==='observed'?'none':'5 4'});
      svg(root,'path',{d:'M'+(x-7)+' '+(y-4)+'l7 4-7 4z',fill:color});
    }
    for(const n of nodes){
      const [x,y]=position.get(n.id),origin=n.role==='root',target=n.role==='target';
      const group=svg(root,'g',{transform:'translate('+x+' '+y+')'});
      svg(group,'title',{},n.id);
      svg(group,'rect',{x:0,y:-27,width:145,height:54,rx:7,fill:origin?'#e0f3ef':target?'#e6effc':'#fff',stroke:origin?'#629e93':target?'#7f9cbe':'#bac9d2'});
      svg(group,'text',{x:72,y:-6,'text-anchor':'middle',fill:'#516577','font-size':11,'font-weight':600},label(n.role).toUpperCase());
      const name=str(n.id);
      svg(group,'text',{x:72,y:13,'text-anchor':'middle',fill:'#172d3b','font-size':13,'font-weight':600},name.length>18?name.slice(0,16)+'…':name);
    }
  }else el(box,'p','See the link list for this large or cyclic graph.','sub');
  if(edges.length){
    const table=detail(box,'Links and evidence',edges.length);
    for(const e of edges){
      const c=div(table,'chunk');badge(c,e.role,e.role==='observed'?'good':'');
      el(c,'p',e.from+' → '+e.to);refs(c,e.refs);
    }
  }else el(box,'p','No dependency links supplied.','sub');
}
function save(r,i){
  const review={...decisions.get(i),decision:decisions.get(i)?.decision||'Pending',note:notes.get(i)||'',local_only:true,applied:false};
  const body=JSON.stringify({...r,review},null,2);
  const url=URL.createObjectURL(new Blob([body],{type:'application/json'}));
  const a=el(document.body,'a');a.href=url;a.download='Tracewise_review_'+(i+1)+'.json';
  a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function controls(p,r,i){
  const wrap=div(p,'panel review');
  const head=div(wrap,'between');el(head,'h2','Engineer decision');
  const state=el(wrap,'p','','micro');state.setAttribute('role','status');
  const choices=div(wrap,'controls');
  const buttons=[];
  function sync(){
    const value=decisions.get(i)?.decision;
    state.textContent=value?'Recorded locally · '+value:'Awaiting human review';
    buttons.forEach(b=>b.setAttribute('aria-pressed',String(value===b.textContent)));
    clear.disabled=!value;
  }
  function choose(choice){
    if(choice)decisions.set(i,{decision:choice,reviewed_at:new Date().toISOString()});
    else decisions.delete(i);
    if(['done','pending'].includes($('filter').value)){
      // Keep the selected case visible after a decision so it can be exported.
      $('filter').value='';
      search(false);
    }else{sync();list()}
  }
  const clear=button(head,'Clear decision',()=>choose(null),'textlink');
  for(const c of ['Approve','Reject','Request more investigation']){
    buttons.push(button(choices,c,()=>choose(c)));
  }
  const actions=div(wrap,'between');
  button(actions,'Export review JSON',()=>save(r,i),'primary');
  const toggle=button(actions,'Add a note',()=>{
    note.hidden=!note.hidden;
    toggle.setAttribute('aria-expanded',String(!note.hidden));
    toggle.textContent=note.hidden?'Show note':'Hide note';
    if(!note.hidden)text.focus();
  },'note');
  const note=el(wrap,'label','Optional note for the exported review','sub');
  note.hidden=!notes.get(i);
  toggle.setAttribute('aria-expanded',String(!note.hidden));
  if(!note.hidden)toggle.textContent='Hide note';
  const text=el(note,'textarea');text.maxLength=1000;text.rows=2;
  text.placeholder='Record a reason or an evidence request';text.value=notes.get(i)||'';
  text.oninput=()=>notes.set(i,text.value);
  el(wrap,'p','Export to retain your decision. No change is applied and no request is sent.','sub');
  sync();
}
function render(){
  const view=$('view'),i=current,r=rows[i];
  view.replaceChildren();
  if(!r){el(view,'p',rows.length?'No matching cases. Try a different filter.':'No cases in this package.','panel empty');return}
  const index=new Map(arr(r.evidence).map(e=>[e.id,e]));
  const refs=(p,ids)=>{
    if(!arr(ids).length)return;
    const line=div(p,'row');
    for(const id of new Set(arr(ids))){
      const e=index.get(id),b=button(line,id,()=>show(e),'cite');
      b.disabled=!e;b.title=e?str(e.source):'Record unavailable';
      b.setAttribute('aria-label','Evidence '+id+' · '+b.title);
    }
  };
  const h=div(view,'head');
  const first=div(h,'between');
  const meta=div(first,'row');
  verdict(meta,r); badge(meta,label(r.severity||'Unknown')+' severity');
  el(meta,'span',time(r.at),'sub');
  el(first,'span',r.id,'sub');
  const title=el(h,'h1',r.target||r.summary||'Review package');title.id='title';title.tabIndex=-1;
  const columns=div(view,'columns'),left=div(columns,'stack'),right=div(columns,'stack');
  const focus=div(left,'panel focus'),top=div(focus,'between');
  el(top,'h2',r.cause_status==='confirmed'?'Root cause':r.cause_status==='likely'?'Likely cause':'Assessment');
  badge(top,label(r.confidence||'unknown')+' confidence',r.confidence==='high'?'good':'warn');
  el(focus,'p',r.cause||r.summary,'lead');
  refs(focus,arr(r.chain)[0]?.refs||r.citations);
  if(r.conflict)el(focus,'p','Conflicting evidence needs investigation.','callout');
  if(arr(r.missing).length)fact(div(focus,'callout'),'Missing evidence',r.missing);
  if(r.review_lead){
    const lead=div(focus,'callout');
    fact(lead,'Unverified lead',[r.review_lead.component,r.review_lead.next_check]);
    refs(lead,r.review_lead.refs);
  }
  if(arr(r.warnings).length)fact(div(focus,'callout'),'Warnings',r.warnings);
  if(r.severity_reason)el(focus,'p',r.severity_reason,'sub');
  const stat=div(focus,'row statline');
  const u=r.usage||{};
  for(const [k,v] of [['rounds',r.rounds],['tool calls',u.tool_calls],['records',index.size],['ms',u.elapsed_ms==null?null:Math.round(u.elapsed_ms)]]){
    if(v!=null)el(stat,'span',str(v)+' '+k,'label');
  }
  const a=r.approval,change=a.change||r.change;
  const plan=div(right,'panel plan'),upper=div(plan,'between');
  el(upper,'h2','Recommendation');badge(upper,'Not applied','good');
  el(plan,'p',a.proposal);
  if(change){
    const diff=detail(plan,change.path||'Proposed change');
    const body=div(diff,'chunk');
    if(change.rationale)el(body,'p',change.rationale);
    if(change.diff){
      const code=el(body,'pre','','changes');
      for(const line of str(change.diff).split('\n')){
        el(code,'span',line+'\n',line.startsWith('+')?'plus':line.startsWith('-')?'minus':'');
      }
    }
    refs(body,change.refs);
  }
  fact(plan,'Potential impact',a.impact);
  const checks=detail(plan,'Risks, validation and rollback'),review=div(checks,'chunk');
  fact(review,'Risks',a.risks);fact(review,'Validation',a.validation);fact(review,'Rollback',a.rollback);
  controls(right,r,i);
  graph(left,r.dependency||{},refs);
  function series(title,items,make){
    if(!arr(items).length)return;
    const bucket=detail(left,title,items.length);
    items.forEach((item,j)=>{
      const step=div(bucket,'chunk');
      make(step,item,j);refs(step,item.refs);
    });
  }
  series('Causal chain',r.chain,(p,item,j)=>el(p,'p',(j+1)+'. '+item.text));
  series('Hypotheses',r.hypotheses,(p,item)=>{
    const head=div(p,'between');el(head,'h3',item.name);
    badge(head,item.status,item.status==='supported'?'good':item.status==='open'?'warn':'');
    el(p,'p',item.reason);
  });
  series('Evidence timeline',[...index.values()].sort((a,b)=>Date.parse(a.at)-Date.parse(b.at)),(p,item)=>{
    const head=div(p,'row');refs(head,[item.id]);el(head,'h3',item.source);el(head,'small',time(item.at));
    el(p,'p',item.detail);
  });
  series('Investigation trace',r.trace,(p,item,j)=>{
    el(p,'h3',(j+1)+'. '+item.action);el(p,'p',item.reason);
  });
  series('Related incidents',r.related,(p,item)=>{
    el(p,'h3',item.id);if(item.similarity!=null)el(p,'small','Similarity · '+item.similarity);
    el(p,'p',item.resolution);
  });
  const audit=detail(left,'Signals, policy checks and usage');
  const guard=div(audit,'chunk');
  const gate=r.gate||{};
  if(r.signal){
    fact(guard,'Signal source',r.signal.mode);
    if(r.signal.samples!=null)fact(guard,'Telemetry',r.signal.samples+' new samples · '+r.signal.history+' historical samples · '+arr(r.signal.leads).length+' leads');
  }
  if(arr(r.alerts).length>1)fact(guard,'Grouped alert IDs',r.alerts);
  fact(guard,'Review gate',gate.formal?'Lean '+str(gate.lean_version)+' checked the review conditions.':gate.review_only?'Local policy check. No formal attestation.':'No formal attestation supplied.');
  if(r.preview_verification){
    const v=r.preview_verification;
    fact(guard,'Change preview policy',v.formal?'Lean '+str(v.version)+' checked the preview conditions.':'Local policy check. No formal attestation.');
  }
  if(gate.formal||r.preview_verification?.formal){
    el(guard,'p','Formal checks cover the rules for supplied inputs. The diagnosis still depends on the observed evidence.','sub');
  }
  fact(guard,'Checks',r.safety);
  fact(guard,'Triggered signals',arr(r.triggers).join(', ')||'None recorded');
  fact(guard,'Model',u.model??'Undeclared');
  fact(guard,'Tokens',u.tokens);
  fact(guard,'External services',u.external_services==null?'Undeclared':u.external_services.length?u.external_services:'None');
}
search(true);
"""
