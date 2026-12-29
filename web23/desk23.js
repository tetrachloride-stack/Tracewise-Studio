'use strict';

const state = { alerts: [], current: null, result: null, tab: 'investigation', busy: false };
const get = id => document.getElementById(id);
const list = input => Array.isArray(input) ? input : input == null || input === '' ? [] : [input];
const display = input => {
  if (input == null || input === '') return '';
  if (Array.isArray(input)) return input.map(display).filter(Boolean).join(' · ');
  if (typeof input === 'object') return Object.entries(input).map(([key, value]) => `${key.replaceAll('_', ' ')} ${display(value)}`).join(' · ');
  return String(input);
};
const titleCase = text => display(text).replaceAll('_', ' ').replace(/^./, char => char.toUpperCase());

function element(tag, text, parent, klass) {
  const item = document.createElement(tag);
  if (klass) item.className = klass;
  if (text != null) item.textContent = display(text);
  if (parent) parent.append(item);
  return item;
}
function badge(text, parent, tone = '') {
  if (text) element('span', text, parent, `badge ${tone}`);
}
function details(label, parent) {
  const block = element('details', null, parent, 'expand');
  element('summary', label, block);
  return block;
}
function fact(label, data, parent) {
  if (!display(data)) return;
  const group = element('div', null, parent, 'fact');
  element('small', label, group);
  element('p', data, group);
}
function sequence(label, items, parent) {
  const values = list(items).filter(item => display(item));
  if (!values.length) return;
  element('h3', label, parent);
  const ul = element('ul', null, parent);
  for (const v of values) element('li', v, ul);
}
function refs(ids, parent) {
  const values = list(ids).filter(id => typeof id === 'string' && id);
  if (!values.length) return;
  const row = element('div', null, parent, 'refs');
  for (const id of values) {
    const link = element('a', id, row, 'ref');
    link.href = '#evidence';
    link.setAttribute('aria-label', `See evidence ${id}`);
    link.onclick = event => {
      event.preventDefault();
      state.tab = 'evidence';
      renderResults();
      const source = document.getElementById(`source-${id}`);
      if (source) {
        source.open = true;
        source.scrollIntoView({block: 'nearest'});
        source.querySelector('summary')?.focus();
      }
    };
  }
}
function announce(text, error = false) {
  const item = get('notice');
  item.textContent = text;
  item.classList.toggle('bad', error);
}
function refresh() {
  for (const step of get('stages').children) {
    const stages = ['observe', 'investigate', 'diagnose', 'review'];
    const active = state.busy ? 1 : state.result ? 3 : 0;
    const index = stages.indexOf(step.dataset.stage);
    step.classList.toggle('active', index === active);
    step.classList.toggle('done', index < active);
    if (index === active) step.setAttribute('aria-current', 'step');
    else step.removeAttribute('aria-current');
  }
  get('run').disabled = state.busy || !state.current;
  get('download').disabled = state.busy || !state.result;
  get('download-html').disabled = state.busy || !state.result;
  get('download-trace').disabled = state.busy || !state.result;
  get('upload').disabled = state.busy;
  for (const item of get('queue-list').children) item.disabled = state.busy;
}
async function fetchJson(path, body) {
  const response = body === undefined ? await fetch(path, {cache: 'no-store'})
    : await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Tracewise-Review': 'local'}, body: JSON.stringify(body)});
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || 'The local server did not complete this request.');
  return value;
}
function selectAlert(alert) {
  state.current = alert;
  state.result = null;
  state.tab = 'investigation';
  get('source-label').textContent = display(alert.kind || alert.source || 'Incoming signal');
  get('title').textContent = display(alert.title || alert.summary || alert.id);
  get('summary').textContent = display(alert.note || alert.description || alert.component || 'Run this alert to request related evidence.');
  for (const btn of get('queue-list').children) btn.setAttribute('aria-pressed', String(btn.dataset.caseId === alert.id));
  announce('');
  renderResults();
  refresh();
}
function renderAlerts(preferred) {
  const queue = get('queue-list');
  queue.replaceChildren();
  get('count').textContent = `${state.alerts.length}`;
  for (const alert of state.alerts) {
    const btn = element('button', null, queue, 'alert');
    btn.type = 'button';
    btn.dataset.caseId = alert.id;
    element('strong', alert.title || alert.summary || alert.id, btn);
    element('small', alert.component || alert.source || alert.id, btn);
    btn.onclick = () => selectAlert(alert);
  }
  if (state.alerts.length) selectAlert(state.alerts.find(alert => alert.id === preferred) || state.alerts[0]);
  else {
    get('title').textContent = 'No alerts in this workspace';
    get('summary').textContent = 'Start the desk with an incident bundle.';
  }
}
async function uploadAlert() {
  const field = get('intake-file');
  const [file] = field.files;
  field.value = '';
  if (!file || state.busy) return;
  if (file.size > 512 * 1024) {
    announce('Choose an intake file up to 512 KiB.', true);
    return;
  }
  state.busy = true;
  refresh();
  announce('Reading the alert and normalizing available evidence…');
  try {
    const {alert} = await fetchJson('/api/intake', JSON.parse(await file.text()));
    state.alerts.push(alert);
    renderAlerts(alert.id);
    announce('Alert added. Run the investigation to review its evidence.');
  } catch (error) {
    announce(error instanceof SyntaxError ? 'The alert file is not valid JSON.' : error.message, true);
  } finally {
    state.busy = false;
    refresh();
  }
}
async function run() {
  state.busy = true;
  refresh();
  announce('Reading the selected run and its available evidence…');
  renderResults();
  try {
    state.result = await fetchJson('/api/investigate', {case_id: state.current.id});
    state.tab = 'investigation';
    announce('Investigation complete. The approval package is ready to open.');
  } catch (error) {
    announce(error.message, true);
  } finally {
    state.busy = false;
    refresh();
    renderResults();
  }
}
async function review(decision, focus) {
  state.busy = true;
  refresh();
  renderResults();
  announce(decision === 'investigate' ? 'Reviewing the outstanding evidence request…' : 'Recording the decision in this local session…');
  try {
    const request = {case_id: state.current.id, decision, revision: state.result.revision};
    if (focus) request.focus = focus;
    state.result = await fetchJson('/api/review', request);
    const row = state.result.review_history.at(-1);
    if (decision === 'investigate') state.tab = 'investigation';
    announce(row?.outcome || (decision === 'approve' ? 'Approval recorded locally. The proposal remains unapplied.' : 'Rejection recorded locally. The proposal remains unapplied.'));
  } catch (error) {
    announce(error.message, true);
  } finally {
    state.busy = false;
    refresh();
    renderResults();
  }
}
async function changeEvidence(action, evidenceId) {
  state.busy = true;
  refresh();
  renderResults();
  announce('Rechecking the investigation with the selected evidence view.');
  try {
    state.result = await fetchJson('/api/evidence-variant', {
      case_id: state.current.id, revision: state.result.revision, action, evidence_id: evidenceId,
    });
    const comparison = state.result.package.remediation?.comparison;
    announce(action === 'withdraw'
      ? 'Prior policy evidence withdrawn from this view. The source bundle is intact.'
      : 'Prior policy evidence restored. Review the new revision.');
    if (action === 'withdraw' && comparison?.verification?.formal && comparison.selected === 'hold') {
      announce('Lean blocked repair approval. The permission-denial finding is still visible.');
    }
  } catch (error) {
    announce(error.message, true);
  } finally {
    state.busy = false;
    refresh();
    renderResults();
    get('evidence-view-control')?.focus();
  }
}

function evidenceRows(p) {
  const byId = new Map();
  for (const entry of [...list(p.evidence), ...list(p.sources23), ...list(p.workflow23?.evidence)]) {
    if (!entry || typeof entry !== 'object' || !entry.id) continue;
    byId.set(entry.id, {...byId.get(entry.id), ...entry});
  }
  return Array.from(byId.values()).sort((a, b) => display(a.at).localeCompare(display(b.at)));
}
function describe(p, parent) {
  const panel = element('section', null, parent, 'card');
  element('h2', 'Diagnosis', panel);
  badge(titleCase(p.verdict || 'unknown'), panel, p.verdict === 'false_alarm' ? 'good' : 'warn');
  if (p.confidence) badge(`${titleCase(p.confidence)} confidence`, panel);
  if (p.evidence_verification?.formal) badge('Lean checked', panel, 'good');
  const summary = p.cause || p.summary;
  if (summary) element('p', summary, panel);
  const facts = element('div', null, panel, 'split');
  const workflow = p.workflow23 || {};
  const impact = workflow.impact || {};
  const signal = workflow.monitor_signal;
  if (signal?.value != null) {
    fact('Monitor signal', [signal.name, String(signal.value) + (signal.unit ? ' ' + signal.unit : '')], facts);
    const limits = [];
    if (signal.minimum != null) limits.push('Minimum ' + signal.minimum);
    if (signal.maximum != null) limits.push('Maximum ' + signal.maximum);
    if (signal.breach != null) limits.push(signal.breach ? 'Threshold breached' : 'Within threshold');
    fact('Monitor threshold', limits, facts);
  }
  fact('Alerted component', workflow.target || p.component, facts);
  fact('First failed operation', workflow.first_failure, facts);
  fact('Immediate mechanism', titleCase(p.causal20?.mechanism || p.root23?.mechanism || p.mechanism), facts);
  const impactSummary = [impact.severity && impact.severity !== 'unassessed' ? titleCase(impact.severity) : '', impact.reason, impact.downstream?.length ? `Downstream: ${display(impact.downstream)}` : ''].filter(Boolean);
  fact('Business impact', impactSummary.length ? impactSummary : p.severity_reason || p.severity, facts);
  refs(p.witness_refs?.length ? p.witness_refs : p.citations, panel);
  if (workflow.chain?.length > 1) {
    const chain = details('Verified blocking path', panel);
    element('p', 'Read from the initiating operation to the alerted component.', chain);
    refs(workflow.chain, chain);
  }
  if (workflow.corroboration?.statement) {
    const support = details('Corroborating change', panel);
    element('p', workflow.corroboration.statement, support);
    refs(workflow.corroboration.refs, support);
  }
  const options = state.result.focus_options;
  if (options.length) sequence('Evidence still needed', options, panel);
}
function doryAdvisory(p, parent) {
  const advisory = p.dory_advisory;
  const labels = {
    proposed: 'Cited suggestion',
    abstained: 'No suggestion',
    withheld: 'Suggestion withheld',
    unavailable: 'Reviewer unavailable',
    not_needed: 'Review skipped',
    insufficient_evidence: 'More evidence needed',
  };
  if (typeof advisory?.status !== 'string' || !Object.hasOwn(labels, advisory.status)) return;

  const bounded = (value, limit) => typeof value === 'string' ? Array.from(value.trim()).slice(0, limit).join('') : '';
  const grounded = advisory.mechanism_basis === 'receipt_spans';
  const mechanism = bounded(advisory.mechanism, grounded ? 601 : 128);
  const quote = typeof advisory.quote === 'string' && Array.from(advisory.quote).length <= (grounded ? 300 : 200)
    ? advisory.quote : '';
  const companion = typeof advisory.context_quote === 'string' ? advisory.context_quote : '';
  const reason = bounded(advisory.reason, 260);
  const source = advisory.status === 'proposed' && mechanism && quote.trim()
    ? evidenceRows(p).find(row => row.id === advisory.record_id
      && typeof row.detail === 'string' && row.detail.includes(quote)
      && (!companion || grounded && Array.from(companion).length <= 300 && row.detail.includes(companion)))
    : null;
  const missingCitation = advisory.status === 'proposed' && !source;
  const panel = element('section', null, parent, 'card dory-advisory');
  element('h2', 'Dory advisory', panel);
  badge(missingCitation ? labels.withheld : labels[advisory.status], panel, source ? 'warn' : '');
  const model = bounded(advisory.model, 80);
  if (advisory.claim_scope) fact('Claim scope', titleCase(advisory.claim_scope), panel);
  if (model) element('span', model, panel, 'mono muted');

  if (source) {
    element('p', 'Model suggestion for engineer review.', panel, 'muted');
    if (grounded) fact('Selected diagnostic evidence', mechanism, panel);
    else {
      fact(advisory.mechanism_basis === 'receipt_reason' ? 'Reported cause' : 'Suggested mechanism', mechanism, panel);
      element('blockquote', quote, panel, 'advisory-quote');
    }
    refs(source.id, panel);
  }
  if (missingCitation) element('p', 'The suggestion could not be matched to evidence in this package.', panel);
  else if (reason) element('p', reason, panel);
}
function approval(p, parent) {
  const proposal = p.remediation || p.approval || {};
  const stateName = proposal.status || 'investigate';
  const panel = element('section', null, parent, 'card');
  element('h2', 'Approval package', panel);
  badge(stateName === 'proposed' ? 'Proposed · unapplied' : titleCase(stateName), panel, stateName === 'proposed' ? 'good' : 'warn');
  if (proposal.verification?.formal) badge('Remediation verified', panel, 'good');
  if (proposal.proposal || proposal.summary) element('p', proposal.proposal || proposal.summary, panel);
  const facts = element('div', null, panel, 'split');
  fact('Target', proposal.target || proposal.resource, facts);
  fact('Scope', proposal.scope, facts);
  sequence('Impact', proposal.impact, panel);
  sequence('Risks', proposal.risks, panel);
  sequence('Validation', proposal.validation, panel);
  sequence('Rollback', proposal.rollback, panel);
  refs(proposal.refs, panel);

  const gate = element('div', null, panel, 'review');
  element('h3', 'Engineer decision', gate);
  const history = state.result.review_history || [];
  const closed = history.some(row => row.revision === state.result.revision && ['approve','reject'].includes(row.decision));
  const actions = element('div', null, gate, 'actions');
  const approve = element('button', 'Approve', actions, 'primary');
  approve.type = 'button';
  approve.disabled = state.busy || closed || !state.result.review_ready;
  approve.onclick = () => review('approve');
  const reject = element('button', 'Reject', actions, 'danger');
  reject.type = 'button';
  reject.disabled = state.busy || closed;
  reject.onclick = () => review('reject');
  const more = element('button', 'Investigate further', actions, 'secondary');
  more.type = 'button';
  more.disabled = state.busy || closed;
  const options = state.result.focus_options;
  const select = options.length ? element('select', null, gate) : null;
  if (select) {
    select.setAttribute('aria-label', 'Outstanding evidence request');
    for (const item of options) element('option', item, select).value = item;
    select.disabled = state.busy || closed;
  }
  more.onclick = () => review('investigate', select?.value || null);
  if (closed) element('p', 'Review recorded. Run the signal again for a new package.', gate, 'review-note muted');
  else if (!state.result.review_ready) {
    const held = proposal.comparison?.verification?.formal && proposal.comparison.selected === 'hold';
    element('p', held ? 'Lean blocked approval. Review the missing repair evidence below.'
      : 'Approval is available for a concrete proposed change.', gate, 'review-note muted');
  }
  if (history.length) {
    const trail = details(`Review history · ${history.length}`, gate);
    for (const row of [...history].reverse()) {
      element('p', [titleCase(row.decision), row.at, row.evidence_id, row.focus,
        row.revision !== state.result.revision ? 'Earlier review revision' : '', row.outcome].filter(Boolean), trail);
    }
  }
}
function compareRepairs(p, parent) {
  const comparison = p.remediation?.comparison;
  if (!comparison) return;
  const panel = element('section', null, parent, 'card repair-comparison');
  element('h2', 'Repair comparison', panel);
  const formal = comparison.verification?.formal;
  const eligible = comparison.selected === 'restore_exact';
  badge(formal ? (eligible ? 'Lean allows review' : 'Lean blocks approval') : 'Formal check unavailable',
    panel, eligible ? 'good' : 'warn');
  element('p', 'Expected results come from the retained permission evidence. Check the actual pipeline outcome after any operator-approved change.', panel, 'muted');
  const omitted = state.result.excluded;
  const evidenceId = omitted || comparison.withdrawable_ref;
  if (evidenceId) {
    const controls = element('div', null, panel, 'actions evidence-control');
    const control = element('button', omitted ? 'Restore prior policy evidence' : 'Withdraw prior policy evidence', controls, 'secondary');
    control.id = 'evidence-view-control';
    control.type = 'button';
    control.disabled = state.busy;
    control.onclick = () => changeEvidence(omitted ? 'restore' : 'withdraw', evidenceId);
    if (omitted) element('span', 'Excluded from this view: ' + omitted, controls, 'mono muted');
  }
  sequence('Evidence still needed', comparison.missing, panel);
  const alternatives = element('div', null, panel, 'repair-options');
  for (const option of list(comparison.candidates)) {
    const block = element('article', null, alternatives, 'repair-option');
    element('h3', option.label, block);
    badge(option.id === comparison.selected && option.id === 'hold' ? 'Selected hold' : titleCase(option.status),
      block, option.eligible ? 'good' : option.status === 'rejected' ? 'warn' : '');
    fact('Expected outcome', option.expected, block);
    fact('Access delta', option.access_delta, block);
    fact('Risk', option.risk, block);
    fact('Validation', option.validation, block);
    fact('Rollback', option.rollback, block);
  }
  refs(comparison.refs, panel);
}

function investigation(p, panel) {
  const rows = [...list(p.workflow23?.steps)];
  if (p.trace) rows.push(...list(p.trace));
  if (!rows.length) element('p', 'No investigation steps were exported.', panel, 'empty');
  const steps = element('ol', null, panel, 'steps');
  for (const step of rows) {
    const card = element('li', null, steps, 'step');
    element('strong', titleCase(step.tool || step.action || step.name || 'Review'), card);
    if (step.question || step.reason) element('p', step.question || step.reason, card);
    if (step.result) element('p', step.result, card);
    refs(step.records || step.refs, card);
  }
}
function hypotheses(p, panel) {
  const rows = list(p.hypotheses);
  if (!rows.length) element('p', 'No hypotheses were exported.', panel, 'empty');
  for (const row of rows) {
    const block = details(row.name || titleCase(row.mechanism) || 'Hypothesis', panel);
    badge(titleCase(row.status || 'open'), block, row.status === 'supported' ? 'good' : 'warn');
    if (row.reason) element('p', row.reason, block);
    refs(row.refs, block);
  }
}
function evidence(p, panel) {
  const rows = evidenceRows(p);
  if (!rows.length) element('p', 'No evidence records were retrieved.', panel, 'empty');
  for (const row of rows) {
    const block = details([row.source || row.kind || 'Evidence', row.id], panel);
    block.id = `source-${row.id}`;
    if (row.at || row.component) element('p', [row.at, row.component].filter(Boolean), block, 'mono muted');
    if (row.detail) element('p', row.detail, block);
  }
}
function usage(p, panel) {
  const data = p.usage || {};
  const model = p.semantic22_model || p.qwen || {};
  const wf = p.workflow23 || {};
  const facts = element('div', null, panel, 'split');
  fact('Model', model.model || data.model, facts);
  fact('Model revision', model.revision || data.model_revision, facts);
  fact('Tool calls', wf.tool_calls ?? data.tool_calls ?? wf.steps?.length, facts);
  fact('Model token use', data.model_status === 'partial' ? 'Partly measured' : model.total_tokens ?? data.tokens, facts);
  fact('Prompt tokens', data.prompt_tokens ?? data.known_prompt_tokens, facts);
  fact('Completion tokens', data.completion_tokens ?? data.known_completion_tokens, facts);
  fact('Model requests', data.model_http_calls, facts);
  fact('Provider reads', data.provider_reads, facts);
  fact('Elapsed milliseconds', data.elapsed_ms == null ? null : Math.round(data.elapsed_ms), facts);
  fact('Policy', p.evidence_verification?.policy || p.evidence_verification?.ranking?.policy, facts);
  fact('External services', list(data.external_services).length ? data.external_services : 'None declared', facts);
}
function renderResults() {
  const area = get('results');
  area.replaceChildren();
  if (!state.result) return;
  const p = state.result.package;
  const summary = element('div', null, area, 'overview');
  describe(p, summary);
  approval(p, summary);
  compareRepairs(p, area);
  doryAdvisory(p, area);
  const panel = element('section', null, area, 'card');
  const tabs = element('div', null, panel, 'tabs');
  const views = {
    investigation: ['Investigation', investigation],
    hypotheses: ['Hypotheses', hypotheses],
    evidence: ['Evidence timeline', evidence],
    usage: ['Usage and checks', usage],
  };
  for (const [key, [label]] of Object.entries(views)) {
    const bt = element('button', label, tabs);
    bt.type = 'button';
    bt.setAttribute('aria-pressed', String(key === state.tab));
    bt.onclick = () => {
      state.tab = key;
      renderResults();
      const selectedTab = Array.from(document.querySelectorAll('.tabs button')).find(node => node.textContent === label);
      selectedTab?.focus();
    };
  }
  views[state.tab][1](p, panel);
}
function saveFile(content, suffix) {
  const url = URL.createObjectURL(content);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `Tracewise_${String(state.current.id).replace(/[^a-zA-Z0-9_-]/g, '_')}_${suffix}`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 300);
}
function download() {
  if (!state.result) return;
  const data = {
    ...state.result.package,
    review23: {revision: state.result.revision, decisions: state.result.review_history, applied: false},
  };
  saveFile(new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'}), 'approval.json');
}
async function exportPackage(format) {
  if (!state.result || state.busy) return;
  state.busy = true;
  refresh();
  try {
    const body = {case_id: state.current.id, revision: state.result.revision, format};
    const response = await fetch('/api/export', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Tracewise-Review': 'local'},
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      const problem = await response.json();
      throw new Error(problem.error || 'Unable to export this package.');
    }
    saveFile(await response.blob(), format === 'html' ? 'approval.html' : 'trace.json');
  } catch (error) {
    announce(error.message, true);
  } finally {
    state.busy = false;
    refresh();
  }
}
get('run').onclick = run;
get('download').onclick = download;
get('download-html').onclick = () => exportPackage('html');
get('download-trace').onclick = () => exportPackage('trace');
get('upload').onclick = () => get('intake-file').click();
get('intake-file').onchange = uploadAlert;
fetchJson('/api/alerts').then(data => {
  state.alerts = data.alerts || [];
  renderAlerts();
}).catch(() => {
  get('title').textContent = 'Local desk unavailable';
  get('summary').textContent = 'Start the Tracewise review server and reload this page.';
});
