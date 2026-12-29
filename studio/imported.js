"use strict";

// Render only server results. File contents are never parsed as UI or commands.
function importedCase(x) {
  view='case';
  head();
  const d=x.report, w=d.workflow23, p=d.remediation, g=d.studio_gate;
  const file=x.receipt.upload, signal=x.receipt.signal, sources=d.sources23;
  const clear=d.verdict==='false_alarm', incident=d.verdict==='incident';
  const unresolved=!clear&&!incident;
  const impact=w.impact||{}, coverage=file.status;
  const severity=(!d.severity||['unknown','unassessed'].includes(d.severity))?
    impact.severity||d.severity||'unassessed':d.severity;
  const verdict=clear?badge('Alert cleared','green','check'):incident?
    badge('Incident','red'):badge('Insufficient evidence','amber','warn');
  const format=String(file.format||'file').toUpperCase();
  const timeLabel=at=>esc(String(at||'').replace('T',' ').replace(/Z$/,' UTC'));
  const warnings=file.warnings||[], gaps=[...new Set([...warnings,...(d.missing||[])])];
  const lead=d.dory_advisory;
  const advisory=x.receipt.model_calls&&d.dory_review.status==='skipped'&&lead&&lead.status!=='not_needed';
  const modelStatus=advisory?(lead.status==='proposed'?'Provisional lead':cap(lead.status)):modelLabel(d);
  const tabs=[['diagnosis','target','Diagnosis'],['hypotheses','layers','Hypotheses'],
    ['timeline','history','Timeline'],['evidence','file','Evidence']];
  if(!clear) tabs.push(['repair','tree',p.status==='proposed'?'Repair plan':'Next steps'],['review','shield','Approval']);
  if(!tabs.some(([id])=>id===tab)) tab='diagnosis';

  function refs(ids) {
    const links=(ids||[]).map(id=>citation(d,id)).join('');
    return links?'<div class="refs">'+links+'</div>':'';
  }
  function notes(title,items) {
    return items.length?'<div class="import-notes"><h3>'+esc(title)+'</h3><ul>'+
      items.map(t=>'<li>'+esc(t)+'</li>').join('')+'</ul></div>':'';
  }
  function overview() {
    const support=d.investigation25.hypotheses.find(h=>h.status==='supported'&&h.refs.length);
    const missing=!support&&!clear;
    const chain=(w.chain||[]).map(id=>sources.find(s=>s.id===id)).filter(Boolean);
    const title=support?.title||(unresolved?'Execution outcome unconfirmed':'Cause unresolved');
    const reason=support?.reason||d.cause;
    const badgeTitle=clear?'Cleared signal':missing?'Current finding':w.diagnosis?'Root cause':'Observed impact';
    const first=chain.length>1?chain[0].component:w.first_failure;
    const action=clear?btn('tab:evidence','Inspect evidence '+I('arrow',16),'primary wide'):
      btn('tab:repair',(p.status==='proposed'?'View repair plan':'See next steps')+' '+I('arrow',16),'primary wide');
    return `<section class="panel lead">
      ${label(badgeTitle,clear?'check':missing?'search':'target',clear?'green':missing?'amber':'blue')}
      <h2>${esc(title)}</h2>${file.metric?metricPanel(file.metric):""}<p class="body">${esc(reason)}</p>${refs(support?.refs||w.chain)}
      ${first?`<div class="import-path">
        <div>${I('tree')}<span>First failure</span><b>${esc(first)}</b></div>
        ${w.target&&first!==w.target?`<div>${I('arrow')}<span>Alerted component</span><b>${esc(w.target)}</b></div>`:''}
      </div>`:''}
      ${impact.reason?`<div class="instruction"><b>Impact</b><span>${esc(impact.reason)}</span></div>`:''}
      ${impact.downstream?.length?`<div class="instruction"><b>Downstream</b><span>${esc(impact.downstream.join(', '))}</span></div>`:''}
      ${notes(missing?'Evidence needed':'Review notes',gaps.slice(0,3))}
      <div class="across smallrow"><span>${I('file',16)} ${esc(file.records)} uploaded · ${sources.length} retrieved</span>
        ${btn('tab:evidence','Inspect evidence '+I('arrow',16),'link')}</div>
    </section>
    <aside class="panel summary"><h3>Investigation summary</h3>
      ${row('Severity',badge(cap(severity),clear?'green':['high','critical'].includes(severity)?'red':''))}
      ${row('Alert',esc(signal.id))}
      ${row('Tool calls',btn('trace','View trace · '+esc(d.usage.tool_calls)+' calls '+I('up',14),'link trace'))}
      ${row(runtime.model?'Dory 2.0 4B':'Hypotheses',btn('tab:hypotheses',(runtime.model?modelStatus:'Compare')+' '+I('up',14),'link trace'))}
      ${row('Lean policy',g.formal?'<span class="green">'+I('check',17)+' '+esc(g.version)+' checked</span>':'Unavailable')}
      ${row('Review',clear?'No action needed':status(x))}
      ${action}</aside>`;
  }

  function evidencePanel() {
    const records=sources.map((s,index)=>({s,index})).sort((a,b)=>String(a.s.at).localeCompare(String(b.s.at)));
    const preview=file.preview||[];
    return `<section class="panel evidence">${label('Source records','file')}
      <h2>${records.length?'Retrieved evidence':'No matching evidence yet'}</h2>
      ${records.length?`<div class="records">${records.map(({s,index})=>`<button class="record" data-act="cite:${index}">
        <div class="across"><strong>${I('file',16)}${esc(s.source||s.id)}</strong><span>${timeLabel(s.at)}${I('up',15)}</span></div>
        <div class="snippet">${esc(s.detail)}</div><div class="source-id">${esc(s.id)}</div></button>`).join('')}</div>`:
        '<p class="body">The investigator could not match an outcome to this alert. Raw text alone cannot establish a root cause.</p>'}
      ${preview.length&&!records.length?`<h3 class="preview-heading">File preview</h3><p class="hint">These masked lines are context only.</p><pre>${preview.map(s=>esc(s)).join('\n')}</pre>`:''}
      ${notes(records.length?'Import notes':'Evidence needed',records.length?warnings:gaps)}
    </section>
    <aside class="panel summary"><h3>Evidence trail</h3>
      ${row('Format',esc(format))}${row('Uploaded',esc(file.records))}
      ${file.admitted!=null?row('Admitted',esc(file.admitted)):''}
      ${row('Retrieved',sources.length)}${row('Scope',cap(coverage))}
      ${row('Cutoff',timeLabel(file.cutoff||w.cutoff))}
      <p class="hint">Only records the investigator retrieved can support a claim. Select a record to inspect its content and timestamps.</p>
      ${btn('tab:timeline','See timeline '+I('arrow',16),'primary wide')}</aside>`;
  }

  function gatePanel() {
    const blocked=!x.review_ready;
    const checks=[
      [w.outcome_policy?.scope_resolved,'Execution identified'],
      [p.status==='proposed'&&p.verification?.formal,'Verified repair proposal'],
      [g.citations_bound,'Repair citations matched']
    ];
    if(g.has_claim) checks.push([g.advice_supported,'Model citation supported']);
    return `<aside class="panel summary gate ${blocked&&!x.decision?'held':''}">
      <h3>${I(blocked&&!x.decision?'lock':'shield',21)}${x.decision?'Review complete':blocked?'Approval blocked':'Ready for review'}</h3>
      <p class="proof">${g.formal?'Lean '+esc(g.version)+' · Policy checked':'Policy check unavailable'}</p>
      ${checks.map(([ok,title])=>`<div class="proofrow ${ok?'':'missing'}">${I(ok?'check':'cross',17)}${title}</div>`).join('')}
      ${!x.decision&&blocked&&g.missing?.length?`<p class="hint">${esc(g.missing[0])}</p>`:''}
      ${tab==='review'?'':btn('tab:review',(x.decision?'View decision':blocked?'Review evidence gap':'Review proposal')+' '+I('arrow'),'primary wide')}
    </aside>`;
  }
  function planPanel() {
    const proposed=p.status==='proposed', comparison=p.comparison;
    return `<section class="panel plan">${label(proposed?'Proposed repair':'Further investigation','tree')}
      <h2>${proposed?'Review the recommended change':'Hold the change'}</h2>
      <p class="body">${esc(p.proposal)}</p>${refs(p.refs)}
      ${comparison?.candidates?.length?`<div class="options">${comparison.candidates.map((a,i)=>`<button class="option ${a.id===comparison.selected?'selected':''}" data-act="candidate:${i}"><div><strong>${esc(a.label)}</strong><small>${esc(a.risk)}</small></div>${badge(cap(a.status))}${I('chev',16)}</button>`).join('')}</div>`:''}
      ${[['Risk',p.risks],['Impact',p.impact],['Validate',p.validation],['Roll back',p.rollback]].map(([title,values])=>
        values?.length?`<div class="instruction"><b>${title}</b><span>${values.map(t=>esc(t)).join('<br>')}</span></div>`:'').join('')}
      ${notes('Evidence needed',gaps)}
    </section>${gatePanel()}`;
  }
  function reviewPanel() {
    if(x.decision) {
      const a=x.decision;
      return `<section class="panel done"><span class="stamp">${I('check',33)}</span>
        <h2>${a.decision==='approve'?'Approval recorded':a.decision==='reject'?'Proposal rejected':'Sent back for investigation'}</h2>
        <p class="body">Your decision applies to revision <code>${esc(x.id.slice(0,8))}</code>. No change was applied.</p>
        ${a.note?'<p class="hint">'+esc(a.note)+'</p>':''}
        <div class="actions">${download('json','Download JSON','primary')}${download('html','Download HTML')}</div></section>
        <aside class="panel summary"><h3>Decision receipt</h3>${row('Decision',status(x))}${row('Recorded at',timeLabel(a.at))}
        ${row('Changes applied',esc(x.receipt.changes_applied))}${btn('upload','New upload','primary wide','plus')}</aside>`;
    }
    return `<section class="panel review">${label('Human decision','edit')}
      <h2>${x.review_ready?'Review the proposal':'More evidence required'}</h2>
      <p class="body">${esc(p.proposal)}</p>${refs(p.refs)}
      ${x.review_ready?'':notes('Evidence needed',gaps)}
      <label for="note">Review note <span>Optional</span></label>
      <textarea id="note" maxlength="512" placeholder="Add a reason or request more evidence"></textarea>
      <div class="actions"><button class="btn primary" data-act="decide:approve" ${x.review_ready?'':'disabled'}>${I(x.review_ready?'check':'lock')}${x.review_ready?'Approve plan':'Approval blocked'}</button>
      ${btn('decide:reject','Reject')}${btn('decide:send_back','Send back')}</div>
      <p class="hint">${I('shield',15)} This decision stays in the local session. No change will be applied.</p></section>${gatePanel()}`;
  }
  const sections={diagnosis:overview, evidence:evidencePanel, repair:planPanel, review:reviewPanel,
    hypotheses:()=>hypotheses(x,d),timeline:()=>timeline(x,d)};
  main.innerHTML=`<div class="wrap work imported">
    <div class="across toolrow"><div class="flex"><button data-act="home" class="crumb">${I('back',17)}Overview</button>
      <span class="slash">/</span><span class="source">${esc(format)} · Local upload</span></div>
      <div class="flex">${btn('details','Run details','link','code')}<div class="menu">${btn('export','Export '+I('down',15),'secondary','download')}
      <div id="exports" hidden>${download('json','Approval JSON')}${download('html','Readable HTML')}${download('trace','Reasoning trace')}</div></div></div></div>
    <div class="title"><h1>${esc(signal.component||w.target||signal.id||'Uploaded incident')}</h1>${verdict}</div>
    <div class="meta"><span>${I('clock',15)}${timeLabel(file.cutoff||w.cutoff)}</span><span>${I('layers',16)}${esc(d.domain)}</span>
      <span>${I('bars',16)}${cap(d.confidence)} confidence</span></div>
    <div class="tabs" aria-label="Investigation sections">${tabs.map(([id,icon,name])=>`<button data-act="tab:${id}" ${id===tab?'aria-current="page"':''}>${I(icon,17)}${name}${id==='review'&&!x.review_ready&&!x.decision?I('lock',14):''}</button>`).join('')}</div>
    <div class="two">${sections[tab]()}</div>
    <div class="casefoot"><span>${I('shield',17)} Read-only upload &nbsp; · &nbsp; ${esc(x.receipt.changes_applied)} changes applied</span>
      ${btn('upload','New upload','link','plus')}</div></div>`;
  if(tab==='timeline'&&!d.investigation25.timeline.length) {
    main.querySelector('.events').innerHTML='<p class="body">No timestamped records could be linked to this alert.</p>'+btn('tab:evidence','Inspect the upload','secondary wide','file');
  }
  if(tab==='hypotheses'&&advisory) {
    const panel=main.querySelector('.modelcard');
    panel.innerHTML=`${label('Diagnostic review','bars','violet')}<h2>${esc(d.usage.model)}</h2>
      <p class="modelpick">${modelStatus}</p><p class="hint">${esc(lead.mechanism||lead.reason)}</p>
      ${lead.record_id?refs([lead.record_id]):''}
      ${row('Inference calls',esc(x.receipt.model_calls))}
      ${row('Tokens in / out',esc(d.usage.prompt_tokens??'—')+' / '+esc(d.usage.completion_tokens??'—'))}
      <p class="hint">A provisional lead cannot authorize a repair.</p>
      ${btn('tab:timeline','See investigation timeline '+I('arrow',16),'primary wide')}`;
  }
  if(tab==='timeline'&&advisory) {
    const labelNode=main.querySelector('.tasklog .toolstep:nth-last-child(2) b');
    if(labelNode)labelNode.textContent='Dory · '+(lead.status==='proposed'?'Provisional lead':lead.status);
  }
}
