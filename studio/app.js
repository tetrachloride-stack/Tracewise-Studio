"use strict";
const $=s=>document.querySelector(s), main=$('#main'), modal=$('#modal'), busy=$('#busy');
const esc=v=>String(v??'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
const paths={
 upload:'M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5',
 arrow:'M4 12h16m-7-7 7 7-7 7',back:'M20 12H4m7-7-7 7 7 7',up:'M6 18 18 6M6 6h12v12',down:'M6 9l6 6 6-6',play:'M6 4v16l14-8Z',
 db:'M4 6c0-5 16-5 16 0s-16 5-16 0v12c0 5 16 5 16 0V6M4 12c0 5 16 5 16 0',
 lock:'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4m-4 4v2',pulse:'M2 12h5l3-9 4 18 3-9h5',
 shield:'M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM8.8 12l2.1 2.1 4.5-4.7',
 eye:'M2 12q10-16 20 0-10 16-20 0zM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
 history:'M3 4v6h6m-6 0a9 9 0 1 1 1 7m8-10v5l3 2',check:'m5 12 4 4 10-10',cross:'m6 6 12 12m0-12L6 18',
 file:'M6 2h8l5 5v15H5V2zM14 2v6h5M9 12h6m-6 4h4',
 layers:'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
 tree:'M6 3v9a6 6 0 0 0 6 6h3M6 8h9M16 5h5v6h-5zM16 15h5v6h-5z',
 search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6',
 download:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
 clock:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2',
 code:'m7 7-5 5 5 5M17 7l5 5-5 5M14 4l-4 16',warn:'M12 3 2 21h20zM12 10v4m0 3v.1',
 plus:'M5 12h14m-7-7v14',bars:'M4 20V12m5 8V7m5 13V3m5 17V9',
 book:'M12 6Q8 3 2 4v15q6-1 10 2 4-3 10-2V4q-6-1-10 2v15',
 refresh:'M20 4v6h-6m6 0a8 8 0 0 0-15-2M4 20v-6h6m-6 0a8 8 0 0 0 15 2',
 table:'M3 4h18v16H3zM3 9h18m-12 0v11m-6-6h18',chev:'m9 6 6 6-6 6',
 edit:'m4 16 12-12 4 4-12 12-5 1zM13 7l4 4',target:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0',
};
const I=(name,n=18)=>`<svg class="icon" aria-hidden="true" width="${n}" height="${n}" viewBox="0 0 24 24" fill="${name==='play'?'currentColor':'none'}" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="${paths[name]}"/></svg>`;
const brand=`<svg aria-hidden="true" viewBox="0 0 38 38" width="39" height="39" fill="none"><g stroke-linecap="round" stroke-width="5.4"><path d="M3 22 9.2 10.5" stroke="#69caff"/><path d="M10.2 29 23.7 4.3" stroke="#2474ff"/><path d="M20 32 32 10" stroke="#1746ed"/><path d="M30.4 30 35 21.5" stroke="#1034a1"/></g></svg>Tracewise`;
const cases={
 upload:{icon:'upload',label:'Local file',name:'Uploaded incident',tone:'blue'},
 incident:{icon:'db',label:'SQLite · Live',name:'Parcel ETA ingestion',description:'Investigate a rejected row in a live local database and review the fix.',tone:'blue'},
 iam:{icon:'lock',label:'BigQuery · Replay',name:'Warehouse permissions',description:'Compare repairs and test the approval gate with a missing policy.',tone:'violet'},
 healthy:{icon:'pulse',label:'SQLite · Live',name:'Healthy control',description:'Send a valid row through the same pipeline and check for false alarms.',tone:'green'}
};
let runtime={};
let runs=[], current=null, view='overview', tab='diagnosis', pending=false, messageTimer;
const row=(k,v)=>`<div class="kv"><span>${k}</span><b>${v}</b></div>`;
const cap=s=>s?esc(s.charAt(0).toUpperCase()+s.slice(1)):'Unknown';
const time=s=>esc(s?.slice(11,19))+' UTC';
const badge=(v,tone='',icon='')=>`<span class="badge ${tone}">${icon?I(icon,14):'<i></i>'}${v}</span>`;
const btn=(a,v,k='secondary',i='')=>`<button data-act="${a}" class="btn ${k}">${i?I(i):''}${v}</button>`;
function head(){
 $('#header').innerHTML=`<div class="wrap header"><button class="brand" data-act="home">${brand}</button>
 <nav aria-label="Main"><button class="${view==='overview'?'on':''}" data-act="home">Overview</button><button data-act="history" class="${view!=='overview'?'on':''}">Investigations${runs.length?'<small>'+runs.length+'</small>':''}</button><button data-act="guide">How it works</button></nav>
 <div class="session"><span><i></i>${runtime.model?'Dory · CPU':'Local session'}</span><span>${I('shield',17)}Read-only</span></div></div>`;
}
function home(){
 view='overview';current=null; head();
 main.innerHTML=`<section class="hero"><div class="wrap">
 <div class="field" aria-hidden="true"><canvas></canvas><div class="pin"><div><span></span>Abnormal signal</div></div></div>
 <div class="copy"><div class="eyebrow line">Incident intelligence</div>
 <h1>From alert to<br><span>root cause.</span></h1>
 <p>Tracewise follows the evidence, explains what failed and prepares a repair for human approval.</p>
 <div class="actions">${btn('upload','Upload data','primary large','upload')}${btn('run:incident','Run live incident','secondary large','play')}</div>
 </div></div></section>
 <section id="cases" class="wrap"><div class="across"><h2>Investigation scenarios</h2><span class="muted">${I('layers',16)}3 scenarios</span></div>
 <div class="tiles">${Object.entries(cases).filter(([k])=>k!=='upload').map(([key,s])=>`<button data-act="run:${key}" class="tile ${s.tone}">
 <span class="across"><span class="flex"><span class="ico">${I(s.icon,22)}</span><span class="kicker">${s.label}</span></span>${I('up',20)}</span>
 <strong>${s.name}</strong><span class="description">${s.description}</span></button>`).join('')}</div></section>${footer()}`;
 signalField($('canvas'));
}
function footer(){return `<footer class="wrap"><span>Tracewise ${esc(runtime.studio||"Studio")}</span><span>Local CPU &nbsp; · &nbsp; Lean ${esc(runtime.lean||"unavailable")} &nbsp; · &nbsp; ${esc(runtime.model||"Evidence only")}</span></footer>`}
const actions={approve:'Approved',reject:'Rejected',send_back:'Sent back',withdraw_evidence:'Policy withdrawn',restore_evidence:'Policy restored'};
function status(x){
 if(x.decision)return badge(actions[x.decision.decision],x.decision.decision==='approve'?'green':'');
 if(x.report.verdict==='insufficient_evidence')return badge('Needs evidence','amber');
 if(x.report.verdict==='false_alarm')return badge('Cleared','green');
 return x.review_ready?badge('Awaiting review','blue'):badge('Approval blocked','red');
}
function history(){
 view='history';current=null;head();
 main.innerHTML=`<div class="wrap work"><div class="across title"><h1>Investigations</h1>${btn('upload','Upload data','primary','upload')}</div>
 <p class="sub">Latest revisions from this local session. Download a report before you stop the server.</p>
 <div class="panel log">${runs.map(x=>`<button data-act="open:${esc(x.id)}" class="entry"><span class="ico ${cases[x.scenario].tone}">${I(cases[x.scenario].icon,23)}</span>
 <div><strong>${x.scenario==='upload'?esc(x.receipt.signal.component):cases[x.scenario].name}</strong><p>${x.scenario==='upload'?esc(x.receipt.upload.format.toUpperCase())+' · Local file':cases[x.scenario].label} &nbsp; · &nbsp; ${esc(x.id.slice(0,8))}</p></div><div>${status(x)}</div><span>${(x.elapsed_ms/1000).toFixed(1)} s</span>${I('chev')}</button>`).join('')||`<section class="empty">${I('history',36)}<h2>No runs yet</h2>${btn('run:incident','Run live incident','primary','play')}</section>`}</div></div>${footer()}`;
}
function pop(title,html){
 modal.innerHTML=`<div class="across"><h2 id="dialog-title">${title}</h2><button aria-label="Close" class="close" data-act="close">${I('cross',22)}</button></div>${html}`;
 modal.setAttribute('aria-labelledby','dialog-title');modal.showModal();
}
function guide(){
 pop('How Tracewise works',`<p class="sub">Follow one alert from a pipeline to a human decision.</p>${[
 ['pulse','Observe the signal','Upload a file to investigate your own alert. You can also run a live SQLite exercise or a simulated BigQuery incident.'],
 ['search','Investigate the cause','The agent reads scoped records, ranks hypotheses and cites the evidence behind its finding.'],
 ['layers','Compare possible causes',runtime.model?'Dory compares explanations against the retrieved records on CPU. Its selection is checked against the formal evidence policy.':'The evidence engine ranks hypotheses without calling a model.'],
 ['shield','Check the proposed repair','Lean checks formal evidence and policy conditions. Withdrawing a required policy record blocks the repair.'],
 ['edit','Record a human decision','Approve, reject or send the proposal back. All decisions stay in memory. Tracewise never applies a repair.']
 ].map(([i,t,p])=>`<div class="guide"><span class="ico blue">${I(i,21)}</span><div><strong>${t}</strong><p>${p}</p></div></div>`).join('')}
 ${btn('run:incident','Run live incident','primary','play')}`);
}
async function api(path,body){
 const r=await fetch('/api/'+path,body?{method:'POST',headers:{'Content-Type':'application/json','X-Tracewise-Review':'local'},body:JSON.stringify(body)}:{});
 const data=await r.json();if(!r.ok)throw Error(data.error||'The local service could not complete this request.');return data;
}
function notify(note){
 clearTimeout(messageTimer);const t=$('#toast');t.textContent=note;t.hidden=false;messageTimer=setTimeout(()=>t.hidden=true,5400);
}
async function update(path,body){
 if(pending)return;pending=true;
 const s=path==='upload'?'upload':body.scenario||current.scenario;
 const title=path==='upload'?'Investigating your data':path==='run'?'Investigating the signal':path==='evidence'?'Rechecking approval':'Recording your review';
 const info=path==='upload'?'Checking the selected file and matching the alert to its evidence.':path==='run'?(s==='iam'?'Comparing the audit log, policy history and freshness signal.':'Checking the SQLite execution against its table definition.'):path==='evidence'?'Lean is checking the revised set of evidence.':'Only the local decision record will change.';
 if(modal.open)modal.close();
 busy.innerHTML=`<div class="loading"><div class="scan">${I(path==='run'?'pulse':'shield',32)}</div>
 <div class="eyebrow">${cases[s].label}</div><h2>${title}</h2><p>${info}</p><div class="linebar"></div><small>Read-only investigation &nbsp; · &nbsp; <span id="elapsed">0.0</span> s</small></div>`;
 busy.hidden=false; main.inert=true;$('#header').inert=true; const start=performance.now();
 const ticker=setInterval(async()=>{
   try{
    const {stage,text}=await api('progress');
    if(!pending||!stage||!text)return;
    const title=$('#busy h2'),detail=$('#busy p');
    if(title&&detail&&detail.textContent!==text){
      title.textContent=({source:'Reading the signal',scope:'Tracing the evidence',model:'Dory 2.0 4B is reviewing',policy:'Verifying with Lean'})[stage]||'Investigating';
      detail.textContent=text;
    }
   }catch(_){} 
 },350);
 const clock=setInterval(()=>$('#elapsed').textContent=((performance.now()-start)/1000).toFixed(1),100);
 try {
  const x=path==='upload'?await fileRequest('upload',body):await api(path,body);
  runs=[x,...runs.filter(r=>r.id!==body.id)].slice(0,24);
  current=x; tab=(path==='run'||path==='upload')?'diagnosis':path==='review'?'review':tab;renderCase();scrollTo(0,0);
 } catch(err){notify(err.message+(path==='upload'?'':' Refresh to reload session state.'))}
 finally{clearInterval(ticker);clearInterval(clock);busy.hidden=true;pending=false;main.inert=false;$('#header').inert=false}
}
function download(kind,label,style='secondary'){
 return `<a class="btn ${style}" data-export="${kind}" download href="/api/export/${encodeURIComponent(current.id)}/${kind}">${I('download',17)}${label}</a>`;
}
function renderCase(){
 if(current.scenario==='upload')return importedCase(current);
 view='case';head();
 const x=current,d=x.report,s=cases[x.scenario],ok=d.verdict==='false_alarm',iam=x.scenario==='iam';
 const title=ok?'Parcel ETA loaded successfully':iam?'Parcel ETA table is stale':'Parcel ETA ingestion failed';
 const tabs=[['diagnosis','target','Diagnosis'],['hypotheses','layers','Hypotheses'],['timeline','history','Timeline'],['evidence','file','Evidence'],...ok?[]:[['repair','tree',iam?'Compare repairs':'Repair plan'],['review','shield','Approval']]];
 const sections={diagnosis,hypotheses,timeline,evidence,repair,review};
 main.innerHTML=`<div class="wrap work">
 <div class="across toolrow"><div class="flex"><button data-act="home" class="crumb">${I('back',17)}Overview</button><span class="slash">/</span><span class="source">${s.label}${iam?' · Simulated':''}</span></div>
 <div class="flex">${btn('details','Run details','link','code')}<div class="menu">${btn('export','Export '+I('down',15),'secondary','download')}<div id="exports" hidden>${download('json','Approval JSON')}${download('html','Readable HTML')}${download('trace','Reasoning trace')}</div></div></div></div>
 <div class="title"><h1>${title}</h1>${ok?badge('Alert cleared','green','check'):badge('Incident','red')}</div>
 <div class="meta"><span>${I('clock',15)}${time(x.receipt.signal.at)}</span><span>${I('layers',16)}${esc(d.domain)}</span><span>${I('bars',16)}${cap(d.confidence)} confidence</span></div>
 <div class="tabs" aria-label="Investigation sections">${tabs.map(([id,icon,name])=>`<button data-act="tab:${id}" ${id===tab?'aria-current="page"':''}>${I(icon,17)}${name}${id==='review'&&x.withdrawn?I('lock',14):''}</button>`).join('')}</div>
 <div class="two">${sections[tab](x,d,iam,ok)}</div>
 <div class="casefoot"><span>${I('shield',17)} ${x.receipt.source_unchanged?'Source unchanged':'Source check unavailable'} &nbsp; · &nbsp; ${x.receipt.changes_applied} changes applied</span>
 ${ok||tab==='review'&&x.decision?btn('details','Inspect run '+I('up',16),'link'):iam?btn('run:healthy','Run healthy control '+I('arrow',16),'link'):btn('run:iam','Try BigQuery replay '+I('arrow',16),'link')}</div>
 </div>`;
}
function label(text,icon='target',tone='blue'){
 return `<div class="eyebrow ${tone}">${I(icon,17)}${text}</div>`;
}
function pair(left,a,right,b,ok,iam=false){
 return `<div class="pair"><div class="node"><span class="muted">${I(iam?'lock':'code',18)}${esc(left)}</span><strong class="${ok?'green':'red'}">${esc(a)}</strong></div>
 <div class="join ${ok?'green':'red'}"><span>${I(ok?'check':iam?'arrow':'cross',17)}</span></div>
 <div class="node"><span class="muted">${I(iam?'clock':'table',18)}${esc(right)}</span><strong>${esc(b)}</strong></div></div>`;
}
function diagnosis(x,d,iam,ok){
 const r=x.receipt,m=r.signal.metric,t=r.contract,a=r.outcome;
 const severity=(!d.severity||['unknown','unassessed'].includes(d.severity))?(d.workflow23.impact?.severity||d.severity||'unassessed'):d.severity;
 const eventTime=kind=>esc(d.evidence.find(row=>row.kind===kind&&row.observed_at)?.at?.slice(11,16)||'—');
 const denial=iam&&d.causal20.mechanism==='permission_denied';
 const mismatch=!iam&&d.causal20.mechanism==='schema_mismatch';
 const heading=denial?'Warehouse write denied':mismatch?'Column type mismatch':ok?'The row matched the contract':'Review the source records';
 const text=denial?`The warehouse lost permission to write to <code>parcel_eta</code>. The table was ${m.value} minutes behind, past its ${m.max}-minute limit.`:mismatch?`SQLite rejected ${m.value===1?'one row':esc(m.value)+' rows'}. The producer sent <code>${esc(t.column)}</code> as ${esc(a.actual_type.toLowerCase())}. The table requires an ${esc(t.expected_type.toLowerCase())}.`:ok?'SQLite accepted the arrival time as an integer. The load completed with zero rejected rows.':esc(d.cause);
 return `<section class="panel lead">${label(ok?'Cleared signal':'Root cause',ok?'check':'target',ok?'green':'blue')}<h2>${heading}</h2>
 <p class="body">${text}</p>
 ${iam?pair(eventTime('iam_denial')+' · Write','Denied',eventTime('failure')+' · Monitor','Blocked',false,true):pair('Producer output',a.actual_type,'Table contract',t.expected_type,ok)}
 <div class="across smallrow">${iam?`<span>${I('tree',16)} dispatch-warehouse-load</span>`:`<span>${I('db',16)} ${esc(t.dataset)}.${esc(t.column)}</span>`}${btn('tab:evidence','Inspect evidence '+I('arrow',16),'link')}</div>
 </section><aside class="panel summary"><h3>Investigation summary</h3>
 ${row('Severity',badge(cap(severity),ok?'green':severity==='high'?'red':''))}
 ${row(iam?'Freshness lag':'Rows rejected',esc(m.value)+(iam?' minutes':''))}
 ${row('Tool calls',btn('trace','View trace · '+esc(d.usage.tool_calls)+' calls '+I('up',14),'link trace'))}
 ${row(runtime.model?'Dory 2.0 4B':'Hypotheses',btn('tab:hypotheses',(runtime.model?modelLabel(d):'Compare')+' '+I('up',14),'link trace'))}
 ${row('Lean policy',r.lean&&d.studio_gate.formal?'<span class="green">'+I('check',17)+' '+esc(d.studio_gate.version)+' verified</span>':'Unavailable')}
 ${row('Review',ok?'No action needed':status(x))}
 ${ok?btn('history','View investigations '+I('arrow'),'primary wide'):btn('tab:repair',(iam?'Compare repairs':'View repair plan')+' '+I('arrow'),'primary wide')}</aside>`;
}
function receipts(x){
 if(!x.receipt.synthetic) {
   const r=x.receipt,t=r.contract;
   return [['Execution record',r.outcome.ended,r.sqlite_error||'SQLite committed the row successfully.',r.outcome,'outcome'],
           ['Table schema',r.signal.at,t.dataset+'.'+t.column+'   '+t.expected_type,r.contract,'contract'],
           ['Monitor signal',r.signal.at,r.signal.metric.name+' · '+r.signal.metric.value,r.signal,'signal']];
 }
 return [...x.report.sources23].sort((a,b)=>a.at.localeCompare(b.at)).map(e=>[e.source.replace(/^Fixture /,''),e.at,e.detail,e,e.id]);
}
function evidence(x,d,iam){
 const records=receipts(x);
 return `<section class="panel evidence">${label(iam?'Timeline':'Source records','layers')}
 <h2>${iam?'What happened first?':'Evidence from the same run'}</h2>
 <div class="records">${records.map(([title,t,detail,obj,id],i)=>`<button class="record" data-act="raw:${i}">
 <div class="across"><strong>${I(iam?'clock':['code','table','pulse'][i],17)}${esc(title)}</strong><span>${time(t)} ${I('up',15)}</span></div>
 <div class="snippet ${!iam&&i===0&&x.receipt.sqlite_error?'error':''}">${esc(detail)}</div></button>`).join('')}</div>
 </section>
 <aside class="panel summary"><h3>Evidence trail</h3>
 ${row('Source',iam?'Simulated records':esc(x.receipt.engine))}
 ${row('Records',records.length)}${row('Tool calls',btn('trace','View trace · '+esc(d.usage.tool_calls)+' calls '+I('up',14),'link trace'))}
 ${row('Source integrity',x.receipt.source_unchanged?'Unchanged':'Check needed')}
 <p class="hint">${iam?'Select any record to inspect its timestamp and source.':'The monitor, execution and schema share one run ID.'}</p>
 ${d.verdict==='false_alarm'?btn('tab:diagnosis','Back to diagnosis','secondary wide','back'):btn('tab:repair',(iam?'Compare repairs':'View repair plan')+' '+I('arrow'),'primary wide')}</aside>`;
}
function gate(x){
 const plan=x.report.remediation,c=plan.comparison,block=!x.review_ready&&!x.decision;
 const g=x.report.studio_gate, checked=g.formal&&!!(c?.verification.formal??plan.verification.formal);
 return `<aside class="panel summary gate ${block?'held':''}"><h3>${I(block?'lock':'shield',21)}${block?'Approval blocked':x.decision?'Review complete':'Ready for review'}</h3>
 <div class="proof">${checked?'Lean '+esc(plan.verification.version)+' · Policy checked':'Policy check unavailable'}</div>
 ${c?[
 ['current_denied','Access denial'],['audit_removal','Binding removal'],['prior_success','Prior successful write'],['prior_policy','Prior policy record']
 ].map(([k,v])=>`<div class="proofrow ${!c.inputs[k]?'missing':''}">${I(c.inputs[k]?'check':'cross',17)}${v}${!c.inputs[k]?'<b>Missing</b>':''}</div>`).join(''):
 `<div class="proofrow">${I('check')}Execution matches the alert</div><div class="proofrow">${I('check')}Contract revision identified</div><div class="proofrow">${I('check')}Change requires a human</div>`}
 ${g.has_claim?'<div class="proofrow '+(g.advice_supported?'':'missing')+'">'+I(g.advice_supported?'check':'cross',17)+(g.advice_supported?'Dory citation supported':'Unsupported model selection')+'</div>':''}
 ${!g.has_claim&&['withheld','unavailable'].includes(x.report.dory_review.status)?'<div class="proofrow missing">'+I('cross',17)+'Model review incomplete</div>':''}
 ${c?btn('toggle',x.withdrawn?'Restore policy evidence':'Withdraw policy evidence','secondary wide',x.withdrawn?'refresh':'eye'):''}
 ${tab!=='review'?(block?`<button disabled class="btn primary wide">${I('lock')}Approval blocked</button>`:btn('tab:review',(x.decision?'View decision':'Review proposal')+' '+I('arrow'),'primary wide')):''}
 </aside>`;
}
function repair(x,d,iam){
 const p=d.remediation,t=p.target,c=p.comparison;
 if(iam&&c){
  return `<section class="panel compare">${label('Repair comparison','tree')}
  <h2>${x.withdrawn?'Hold the change':'Restore access to one table'}</h2>
  <p class="body">${x.withdrawn?'The write denial still stands. Without the prior policy, Tracewise cannot verify what access to restore.':'The writer needs access to parcel_eta. A broader grant would reach other tables.'}</p>
  <div class="options">${c.candidates.map((a,j)=>`<button data-act="candidate:${j}" class="option ${a.id===c.selected?'selected':''}">
   <span class="radio"></span><div><strong>${esc(a.label)}</strong><small>${esc(a.id==='restore_exact'?'Confirm this writer is still authorized for this table.':a.risk)}</small></div>
   ${a.id===c.selected?badge(a.id==='hold'?'On hold':'Recommended',a.id==='hold'?'amber':'blue'):a.id==='broaden'?badge('Rejected','red'):badge(cap(a.status),a.status==='blocked'?'red':'')}${I('chev',16)}</button>`).join('')}</div></section>${gate(x)}`;
 }
 return `<section class="panel plan">${label('Proposed repair','tree')}<h2>Correct the producer mapping</h2>
 <p class="body">Restore integer output for <code>${esc(t.dataset)}.${esc(t.column)}</code> after confirming what downstream consumers expect.</p>
 <div class="diff"><span>${I('code',17)}${esc(t.path)} &nbsp; · &nbsp; Mapping preview</span>
 <code class="remove">− &nbsp; ${esc(t.column)} &nbsp; ${esc(t.actual_type)}</code><code class="add">+ &nbsp; ${esc(t.column)} &nbsp; ${esc(t.expected_type)}</code></div>
 ${[['Risk','Conversion can introduce nulls or change time semantics.'],['Validate','Check sample rows, rejected counts and downstream output.'],['Roll back','Revert the mapping if validation fails.']].map(([k,v])=>`<div class="instruction"><b>${k}</b><span>${v}</span></div>`).join('')}</section>${gate(x)}`;
}
function review(x,d,iam){
 const p=d.remediation;
 if(x.decision){
   const a=x.decision;
   return `<section class="panel done"><span class="stamp">${I('check',33)}</span><h2>${a.decision==='approve'?'Approval recorded':a.decision==='reject'?'Proposal rejected':'Sent back for investigation'}</h2>
   <p class="body">This decision applies only to revision <code>${esc(a.revision.slice(0,8))}</code>. Tracewise made no changes to the source.</p>
   ${a.note?'<p class="hint">'+esc(a.note)+'</p>':''}<div class="actions">${download('json','Download JSON','primary')}${download('html','Download HTML')}</div>
   </section><aside class="panel summary"><h3>Decision receipt</h3>
   ${row('Decision',status(x))}${row('Recorded at',time(a.at))}${row('Changes applied',esc(x.receipt.changes_applied))}${row('Source',x.receipt.source_unchanged?'Unchanged':'Unverified')}
   ${btn(iam?'run:healthy':'run:iam',(iam?'Run healthy control':'Try BigQuery replay')+' '+I('arrow'),'primary wide')}</aside>`;
 }
 return `<section class="panel review">${label('Human decision','edit')}<h2>${x.review_ready?'Review the proposal':'More evidence required'}</h2>
 <p class="body">${esc(p.proposal)}</p>
 <label for="note">Review note <span>Optional</span></label>
 <textarea id="note" maxlength="512" placeholder="Add a reason or request more evidence"></textarea>
 <div class="actions"><button class="btn primary" data-act="decide:approve" ${!x.review_ready?'disabled':''}>${I(x.review_ready?'check':'lock')}${x.review_ready?'Approve plan':'Approval blocked'}</button>
 ${btn('decide:reject','Reject')}${btn('decide:send_back','Send back')}</div><p class="hint">${I('shield',15)} Your decision is recorded locally. No change will be applied.</p></section>${gate(x)}`;
}
const modelLabel=d=>({
 selected:d.studio_gate.advice_supported?'Cited evidence':'Disputed',
 abstained:'Abstained', withheld:'Withheld', unavailable:'Unavailable',skipped:'Skipped'
})[d.dory_review.status]||'No selection';
function citation(d,id,text){
 const idx=d.sources23.findIndex(r=>r.id===id);
 if(idx<0)return '';
 return '<button class="cite" data-act="cite:'+idx+'" title="'+esc(id)+'">'+I('file',13)+esc(text||id)+I('up',12)+'</button>';
}
function hypotheses(x,d){
 const {hypotheses:rows}=d.investigation25,g=d.studio_gate,v=d.dory_review,u=d.usage;
 const chosen=v.status==='selected'&&rows[v.index];
 const labels={supported:['Supported','green'],weakened:['Weaker','amber'],ruled_out:['Ruled out',''],open:['Open','blue']};
 return `<section class="panel reasoning">${label('Evidence review','layers')}<h2>Competing hypotheses</h2>
 <div class="alternatives">${rows.map((h,i)=>{
  const [name,tone]=labels[h.status]||labels.open;
  return `<article class="theory ${h.status}"><div class="across"><strong>${esc(h.title)}</strong>${badge(name,tone)}</div>
   <p>${esc(h.reason)}</p><div class="refs">${h.refs.map(k=>citation(d,k)).join('')}</div></article>`;
 }).join('')}</div></section>
 <aside class="panel summary modelcard">
 <div class="across">${label('Independent review','bars','violet')}${badge('CPU','blue')}</div>
 <h2>${runtime.model?esc(u.model):'Evidence only'}</h2>
 ${chosen?`<p class="modelpick">${esc(chosen.title)}</p><div class="refs">${citation(d,v.record_id)}</div>`:`<p class="hint">${esc(v.reason)}</p>`}
 ${row('Inference calls',esc(x.receipt.model_calls))}
 ${row('Tokens in / out',esc(u.prompt_tokens??'—')+' / '+esc(u.completion_tokens??'—'))}
 ${row('Lean '+esc(g.version),chosen?badge(g.advice_supported?'Citation checked':'Blocked',g.advice_supported?'green':'red',g.advice_supported?'check':'cross'):esc(modelLabel(d)))}
 <p class="hint">${chosen?'Dory saw the records and candidate names. The scores and verdict were hidden.':'Only retrieved evidence can support a diagnosis.'}</p>
 ${btn('tab:timeline','See investigation timeline '+I('arrow',16),'primary wide')}
 </aside>`;
}
function timeline(x,d){
 const t=d.investigation25.timeline,w=d.workflow23;
 return `<section class="panel chronology">${label('Source events · UTC','clock')}<h2>Incident timeline</h2>
 <div class="events">${t.map((e,i)=>`<div class="event"><time>${esc(e.at.slice(11,19))}</time><span class="trail"></span>
 <div><button data-act="cite:${d.sources23.findIndex(row=>row.id===e.refs[0])}">${esc(e.title)}${I('up',14)}</button><p>${esc(e.detail)}</p></div></div>`).join('')}</div></section>
 <aside class="panel summary tasklog"><div class="across"><h3>Agent activity</h3>${badge(w.steps.length+' reads','blue')}</div>
 ${w.steps.map((step,i)=>`<button data-act="trace" class="toolstep"><span>${i+1}</span><div><b>${esc(({read_target_outcome:'Check execution outcome',read_blocking_operation:'Follow upstream dependency',read_terminal_diagnostics:'Inspect diagnostic records',read_change_history:'Look up earlier changes'})[step.tool]||step.tool)}</b><p>${esc(step.result)}</p></div></button>`).join('')}
 ${x.receipt.model_calls?`<div class="toolstep"><span>${I('bars',15)}</span><div><b>Dory · ${esc(modelLabel(d))}</b><p>${esc(d.usage.tokens??'Unmetered')} tokens · CPU only</p></div></div>`:''}
 <div class="toolstep"><span>${I('shield',16)}</span><div><b>Lean ${esc(d.studio_gate.version)}</b><p>${d.verdict==='false_alarm'?'No repair needed.':d.studio_gate.eligible?'Eligible for human review.':'Approval blocked.'}</p></div></div>
 </aside>`;
}

function trace(){
 const d=current.report, hs=d.semantic22, check=d.evidence_verification.ranking;
 const scores=hs.hypotheses.map(h=>row(cap(h.mechanism.replaceAll('_',' ')),(h.id===hs.selected?badge('Selected','green')+' &nbsp; ':'')+esc(h.score))).join('');
 pop('Investigation trace',`<p class="sub">Evidence available at ${time(d.workflow23.cutoff)} · ${d.workflow23.passes} passes</p>
 ${scores?label('Hypothesis scores','bars')+scores+`<p class="hint">Minimum score ${check.min_score} · Required lead ${check.margin} points. These are evidence scores, not probabilities.</p>`:esc(d.cause)}
 <div class="steps">${label('Read-only tool calls','search')}
 ${d.workflow23.steps.map((s,i)=>`<div class="detail"><b>${i+1}. ${esc(s.question)}</b><p>${esc(s.result)}</p><code>${esc(s.records.join(' · ')||'No records')}</code></div>`).join('')}</div>
 ${download('trace','Download trace','primary')}`);
}
function details(){
 const {report:d,receipt:r,elapsed_ms:ms,history:h}=current;
 pop('Run details',`<div class="details">${row('Investigation time',(ms/1000).toFixed(2)+' s')}${row('Tracewise',esc(d.version))}${row('Run',esc(r.signal.id))}
 ${row('Execution','CPU only')}${row('Lean',esc(d.evidence_verification.version))}${row('Model',esc(d.usage.model))}
 ${row('Inference calls',r.model_calls)}${row('Input / output tokens',esc(d.usage.prompt_tokens??'—')+' / '+esc(d.usage.completion_tokens??'—'))}
 ${row('GPU layers',esc(d.usage.gpu_layers??0))}
 ${row('Cloud calls',r.cloud_calls)}${row('Changes applied',r.changes_applied)}${h.map(e=>row(time(e.at),esc(actions[e.decision]||e.decision))).join('')}</div>
 <p class="hint">Lean checks formal conditions on the supplied evidence. The records below show what the agent used.</p>${download('trace','Download reasoning trace','primary')}${current.scenario==='upload'?btn('forget','Remove from this session','link forget','cross'):''}`);
}
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-act]'),menu=$('#exports');
 if(menu&&el?.dataset.act!=='export')menu.hidden=true;
 if(e.target.closest('[data-export]')){return}
 if(!el||pending){if(e.target===modal)modal.close();return}
 const [a,v]=el.dataset.act.split(':');
 if(a==='home'||a==='history'){a==='home'?home():history();scrollTo(0,0)}
 if(a==='open'){current=runs.find(r=>r.id===v);tab='diagnosis';renderCase();scrollTo(0,0)}
 if(a==='guide')guide();
 if(a==='upload')openUpload();
 if(a==='forget')forgetUpload(current.id);
 if(a==='trace')trace();
 if(a==='cite'){
  const ref=current.report.sources23[Number(v)];
  if(ref)pop(esc(ref.source),'<p class="hint">'+esc(ref.id)+'</p><pre>'+esc(JSON.stringify(ref,null,2))+'</pre>');
 }
 if(a==='details')details();
 if(a==='close')modal.close();
 if(a==='run')update('run',{scenario:v});
 if(a==='tab'){tab=v;renderCase();scrollTo(0,0)}
 if(a==='toggle')update('evidence',{id:current.id,withdrawn:!current.withdrawn});
 if(a==='export')menu.hidden=!menu.hidden;
 if(a==='raw'){const [title,,,raw]=receipts(current)[v];pop(esc(title),'<pre>'+esc(JSON.stringify(raw,null,2))+'</pre>')}
 if(a==='candidate'){
  const c=current.report.remediation.comparison.candidates[v];
  pop(esc(c.label),['expected','access_delta','risk','validation','rollback'].map(k=>`<div class="detail"><b>${cap(k.replace('_',' '))}</b><p>${esc(c[k])}</p></div>`).join(''));
 }
 if(a==='decide') update('review',{id:current.id,decision:v,note:$('#note').value});
});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&$('#exports'))$('#exports').hidden=true});
api('session').then(data=>{runtime=data.runtime||{};runs=data.runs;home()}).catch(()=>{home();notify('Local service unavailable. Start Tracewise with python start_local.py.')});
