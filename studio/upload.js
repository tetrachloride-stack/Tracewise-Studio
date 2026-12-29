"use strict";
// Local file contents are sent only to the loopback app, without a filename or path.
async function fileRequest(path, {bytes,format}) {
  const response=await fetch('/api/'+path,{method:'POST',body:bytes,headers:{
    'Content-Type':'application/octet-stream','X-Tracewise-Review':'local','X-Tracewise-Format':format
  }});
  const data=await response.json();
  if(!response.ok)throw Error(data.error||'This file could not be read.');
  return data;
}
function openUpload() {
  if(modal.open) modal.close();
  pop('Upload data',`<section id="upload">
    <p class="sub">Investigate one incident or check the latest point in a metric series.</p>
    <div class="ways"><button type="button" aria-pressed="true" id="file-mode">${I('file',16)}File</button>
      <button type="button" aria-pressed="false" id="text-mode">${I('edit',16)}Paste text</button></div>
    <div id="choose">
      <input type="file" hidden id="incident-file" accept=".json,.csv,.jsonl,.ndjson,.log,.txt" aria-label="Incident file">
      <button id="drop" type="button" aria-describedby="file-rules">
        <span class="ico blue">${I('upload',23)}</span>
        <strong>Drop a file here or <span>choose a file</span></strong>
        <small>CSV, JSON, JSONL, LOG or TXT</small></button>
    </div>
    <div id="paste" hidden><label>Format<select id="input-format">
      <option value="json">JSON</option><option value="csv">CSV</option><option value="jsonl">JSONL</option><option value="log">Log / plain text</option></select></label>
      <textarea aria-label="Paste incident data" spellcheck="false" autocomplete="off" id="paste-data" placeholder="Paste a JSON alert, CSV rows or logs here"></textarea></div>
    <p class="limits" id="file-rules">One UTF-8 file · Up to 1 MiB · 256 records</p>
    <div id="input-state" role="status" aria-live="polite"></div>
    <div id="input-error" role="alert" hidden></div>
    <div class="samples">Examples
      <a href="/sample/incident.json" download>${I('download',15)}Incident JSON</a>
      <a href="/sample/events.csv" download>${I('download',15)}Event CSV</a>
      <a href="/sample/metric.csv" download>${I('download',15)}Metric CSV</a>
    </div>
    <details class="filehelp"><summary>What should the file contain?</summary>
      <p><b>Executions</b> need timestamp, observed_at, component, run_id, attempt_id, operation_id and status. Add a message and the error code. Use timestamps with a time zone.</p>
      <p><b>Incident JSON</b> can include an alert and its source records. A repair requires matching evidence for the change. A plain log alone can only provide context.</p>
      <p><b>Metrics</b> need timestamp and value. Include eight earlier points for a baseline.</p></details>
    <div class="import-end"><span>${I('shield',17)}Local processing only</span>
    <button id="investigate-file" class="btn primary" disabled>Investigate ${I('arrow',17)}</button></div>
  </section>`);
  const root=$('#upload'),drop=$('#drop'),input=$('#incident-file'),paste=$('#paste-data'),format=$('#input-format');
  const go=$('#investigate-file'),state=$('#input-state'),error=$('#input-error');
  let selected=null,epoch=0,timer;
  const reset=()=>{
    clearTimeout(timer);++epoch;selected=null;state.replaceChildren();go.disabled=true;
    error.hidden=true;drop.classList.remove('over');drop.classList.remove('short');
  };
  const invalid=message=>{reset();error.textContent=message;error.hidden=false};
  async function preview(bytes,type,display,seq) {
    if(seq!==epoch||!root.isConnected||!modal.open)return;
    if(!bytes.byteLength||bytes.byteLength>1048576) return invalid('Use a non-empty file up to 1 MiB.');
    state.textContent='Checking file structure…';
    try{
      const data=await fileRequest('preview',{bytes,format:type});
      if(seq!==epoch||!root.isConnected||!modal.open)return;
      const okay=data.status==='resolved', metric=data.metric;
      const name=metric?'Metric series':okay?'Execution matched':'More evidence needed';
      state.innerHTML=`<div class="selected-file"><div class="across"><strong>${esc(display)}</strong>${badge(name,metric?'blue':okay?'green':'amber')}</div>
        <p>${esc(type.toUpperCase())} · ${data.records} ${data.records===1?'record':'records'} · ${esc(data.component)}</p>
        ${data.preview?.length?'<pre>'+data.preview.slice(0,2).map(r=>esc(r)).join('\n')+'</pre>':''}
        ${!okay&&data.warnings.length?'<p class="scope-note">'+esc(data.warnings.slice(0,metric?1:2).join(' '))+'</p>':''}</div>`;
      selected={bytes,format:type};go.disabled=false;drop.classList.add('short');
      go.scrollIntoView({block:'nearest'});
    }catch(err){if(seq===epoch)invalid(err.message)}
  }
  async function read(files) {
    reset();
    if(files.length!==1)return invalid('Select one file for each investigation.');
    const file=files[0],seq=epoch;
    let type=file.name.toLowerCase().match(/\.(jsonl|ndjson|csv|json|txt|log)$/)?.[1];
    if(!type)return invalid('Unsupported file type. Use a CSV, JSON, JSONL, LOG or TXT file.');
    if(type==='ndjson')type='jsonl';
    if(file.size<1||file.size>1048576)return invalid('Use a non-empty file up to 1 MiB.');
    try{await preview(await file.arrayBuffer(),type,file.name,seq)}
    catch(err){if(epoch===seq)invalid('This file could not be opened. Select it again.')}
  }
  function parseText(){
    reset();
    if(!paste.value.trim())return;
    if(paste.value.length>1048576)return invalid('Paste up to 1 MiB of text.');
    const seq=epoch;
    timer=setTimeout(()=>preview(new TextEncoder().encode(paste.value),format.value,'Pasted text',seq),350);
  }
  function mode(text) {
    reset();$('#file-mode').setAttribute('aria-pressed',String(!text));$('#text-mode').setAttribute('aria-pressed',String(text));
    $('#choose').hidden=text;$('#paste').hidden=!text;
    if(text){paste.focus();parseText()}else{input.value='';drop.focus()}
  }
  $('#file-mode').onclick=()=>mode(false);
  $('#text-mode').onclick=()=>mode(true);
  drop.onclick=()=>input.click();
  input.onchange=()=>{if(input.files.length)read(input.files);input.value=''};
  drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};
  drop.ondragleave=()=>drop.classList.remove('over');
  drop.ondrop=e=>{e.preventDefault();read(e.dataTransfer.files)};
  paste.oninput=parseText;format.onchange=parseText;
  go.onclick=()=>{if(selected&&!pending)update('upload',selected)};
  modal.addEventListener('close',()=>{reset();paste.value='';input.value='';root.remove()},{once:true});
}
async function forgetUpload(id) {
  pop('Remove this upload?',`<p class="sub">This removes the investigation and its local review from session history. Your file and any downloaded reports stay on your computer.</p>
  <div class="actions"><button class="btn secondary" data-act="close">Cancel</button><button id="remove-upload" class="btn primary">Remove from session</button></div>`);
  $('#remove-upload').onclick=async()=>{
    if(pending)return;
    pending=true;
    try{
      await api('forget',{id});runs=runs.filter(x=>x.id!==id);modal.close();history();
    } catch(err){modal.close();notify(err.message)}
    finally{pending=false}
  };
}
function metricPanel(m){
  const vals=m.values, fmt=n=>Number(n.toPrecision(5)).toString();
  if(!vals?.length)return '';
  const domain=[...vals,...[m.lower,m.upper].filter(v=>v!=null)];
  const low=Math.min(...domain),high=Math.max(...domain), span=high-low||1;
  const y=v=>high===low?68:118-(v-low)/span*100;
  const x=i=>16+520*i/Math.max(1,vals.length-1);
  const stroke=m.flagged?'#cc5927':'#174ff4';
  const band=m.lower==null?'':`<rect x="16" width="520" y="${y(m.upper)}" height="${y(m.lower)-y(m.upper)}" fill="#dce9ff"/>`;
  const path=vals.map((v,i)=>x(i)+','+y(v)).join(' ');
  const range=m.flagged==null?'More history needed':m.flagged?'Outside the baseline range':'Within the baseline range';
  return `<div class="metric-panel"><div class="across"><b>Latest value &nbsp; ${esc(fmt(m.value))}</b>${badge(range,m.flagged?'amber':'blue')}</div>
    <svg viewBox="0 0 552 135" role="img" aria-label="${esc(m.values.length+' values in timestamp order. '+range)}">
     ${band}<polyline points="${path}" fill="none" stroke="#174ff4" stroke-width="2.8" stroke-linejoin="round"/>
     <circle cx="${x(vals.length-1)}" cy="${y(m.value)}" r="5.4" fill="${stroke}" stroke="white" stroke-width="1.7"/></svg>
    <p>${m.sample_size} earlier points${m.baseline==null?'':' · Median '+esc(fmt(m.baseline))+' · Range '+esc(fmt(m.lower))+' to '+esc(fmt(m.upper))}</p></div>`;
}
