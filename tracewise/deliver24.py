"""Make portable, inert review packages and decision traces from the same report."""
from html import escape


def decision_trace(report, review=None):
    workflow = report.get('workflow23', {})
    return {
        'release': report.get('release'),
        'case_id': report.get('id'),
        'cutoff': workflow.get('cutoff'),
        'scope': workflow.get('scope'),
        'verdict': report.get('verdict'),
        'confidence': report.get('confidence'),
        'intake': report.get('intake24'),
        **({'upload26':report['upload26']} if 'upload26' in report else {}),
        'steps': workflow.get('steps', []),
        'hypotheses': report.get('hypotheses', []),
        'causal_chain': workflow.get('chain', []),
        'advisory': report.get('dory_advisory'),
        'studio_version': report.get('studio_version'),
        'investigation25': report.get('investigation25'),
        'dory_review': report.get('dory_review'),
        'studio_gate': report.get('studio_gate'),
        'retrieved': report.get('sources23', []),
        'missing': report.get('missing', []),
        'source_limits': workflow.get('source_limits', {}),
        'monitor_signal': workflow.get('monitor_signal'),
        'outcome_policy': workflow.get('outcome_policy'),
        'evidence_verification': report.get('evidence_verification'),
        'causal_policy': workflow.get('causal_policy'),
        'causal_evidence': workflow.get('causal_evidence', []),
        'approval_status': (report.get('approval') or {}).get('status'),
        'repair_comparison': (report.get('remediation') or {}).get('comparison'),
        'local_evidence_view': report.get('local_evidence_view'),
        'usage': report.get('usage', {}),
        'review': review or {'decisions': [], 'applied': False},
    }


def _show(value):
    if isinstance(value, (list, tuple)):
        return ' · '.join(_show(item) for item in value if item is not None)
    if isinstance(value, dict):
        return ' · '.join(f'{escape(str(key).replace("_", " "))} {_show(item)}' for key, item in value.items()
                          if item is not None and item != '')
    return '' if value is None else escape(str(value).replace('\x00', ''))


def _field(label, value):
    body = _show(value)
    return f'<dt>{escape(label)}</dt><dd>{body}</dd>' if body else ''


def _details(heading, body):
    return (f'<section><h2>{escape(heading)}</h2><dl>{body}</dl></section>' if body else '')


def _references(values, anchors):
    values = values if isinstance(values, list) else []
    return ' · '.join(
        f'<a href="#{anchors[item]}">{escape(item)}</a>' if item in anchors else escape(item)
        for item in values if isinstance(item, str)
    )


def render_approval(report, review=None):
    """Escape all report values and emit an offline-readable HTML document."""
    workflow = report.get('workflow23') or {}
    impact = workflow.get('impact') or {}
    severity = report.get('severity')
    if severity in (None, '', 'unknown', 'unassessed') and impact.get('severity') in ('low', 'medium', 'high', 'critical'):
        severity = impact['severity']
    remediation = report.get('remediation') or {}
    usage = report.get('usage') or {}
    advisory = report.get('dory_advisory') or {}
    evidence = [row for row in report.get('sources23', []) if isinstance(row, dict) and row.get('id')]
    anchors = {row['id']: f'evidence-{index}' for index, row in enumerate(evidence, 1)}
    observed = {row['id']: row['observed_at'] for row in workflow.get('causal_evidence', [])
                if isinstance(row, dict) and row.get('id') and row.get('observed_at')}
    why = advisory.get('mechanism') if advisory.get('status') == 'proposed' else advisory.get('reason')
    title = _show(report.get('summary') or report.get('id') or 'Incident review')
    revision = (review or {}).get('revision')
    contents = _details('What happened', ''.join([
        _field('Verdict', report.get('verdict')),
        _field('Failure domain', report.get('domain')),
        _field('Confidence', report.get('confidence')),
        _field('First affected component', impact.get('first_affected') or report.get('component')),
        _field('Severity', severity or impact.get('severity')),
        _field('Monitor signal', workflow.get('monitor_signal')),
        _field('Diagnosis', report.get('cause')),
        _field('Decision cutoff', workflow.get('cutoff')),
        _field('Evidence still needed', report.get('missing')),
    ]))
    if upload := report.get('upload26'):
        metric = upload.get('metric') or {}
        contents += _details('Local file', ''.join([
            _field('Format', upload.get('format')), _field('Input rows', upload.get('records')),
            _field('Admitted records', upload.get('admitted')), _field('File SHA-256', upload.get('sha256')),
            _field('Latest value', metric.get('value')), _field('Baseline median', metric.get('baseline')),
            _field('Outside expected range', metric.get('flagged')), _field('Limitations', upload.get('warnings'))
        ]))
    projection = report.get('investigation25') or {}
    for field, label in [('hypotheses', 'Competing hypotheses'), ('timeline', 'Incident timeline')]:
        items = ''
        for item in projection.get(field, []):
            items += (f'<li><strong>{_show(item["title"])}</strong> · {_show(item.get("at") or item.get("status"))}'
                      f'<p>{_show(item.get("reason") or item.get("detail"))}</p>'
                      f'<p>{_references(item["refs"], anchors)}</p></li>')
        if items:
            contents += f'<section><h2>{label}</h2><ol>{items}</ol></section>'
    if gate := report.get('studio_gate'):
        rank = report['dory_review']
        selected = rank.get('index')
        review_title = projection['hypotheses'][selected]['title'] if selected is not None else None
        contents += _details('Independent model review', ''.join([
            _field('Status', rank['status']), _field('Selected explanation', review_title),
            _field('Evidence', rank.get('record_id')), _field('Reason', rank.get('reason')),
            _field('Inference calls', usage.get('inference_calls',0)),
            _field('Lean policy', gate['version']), _field('Eligible at time of review', gate['eligible']),
            _field('Missing checks', gate['missing']), _field('Revision digest', gate['package_sha256'])
        ]))
    if advisory and advisory.get('status') != 'not_needed':
        advisory_section = _field('Status', advisory.get('status')) + _field('Finding', why)
        advisory_section += _field('Claim scope', advisory.get('claim_scope'))
        ref = _references([advisory.get('record_id')], anchors)
        if ref:
            advisory_section += f'<dt>Receipt</dt><dd>{ref}</dd>'
        contents += _details('Model advisory', advisory_section)
    contents += _details('Human approval', ''.join([
        _field('Status', remediation.get('status') or (report.get('approval') or {}).get('status')),
        _field('Suggested change', remediation.get('proposal')),
        _field('Change target', remediation.get('target')),
        _field('Risks', remediation.get('risks')),
        _field('Impact', remediation.get('impact')),
        _field('Validation', remediation.get('validation')),
        _field('Rollback', remediation.get('rollback')),
        _field('Applied', 'No'),
        _field('Revision', revision),
        _field('Recorded decisions', (review or {}).get('decisions')),
    ]))
    comparison = remediation.get('comparison')
    if comparison:
        matrix = _field('Selected', comparison.get('selected'))
        matrix += _field('Lean verified', comparison.get('verification', {}).get('formal'))
        matrix += _field('Evidence still needed', comparison.get('missing'))
        matrix += _field('Local evidence view', report.get('local_evidence_view'))
        for option in comparison.get('candidates', []):
            matrix += _field(option['label'], [option[key] for key in (
                'status', 'expected', 'access_delta', 'risk', 'validation', 'rollback')])
        links = _references(comparison.get('refs'), anchors)
        if links:
            matrix += f'<dt>Cited records</dt><dd>{links}</dd>'
        contents += _details('Repair comparison', matrix)
    steps = ''.join(
        f'<li><strong>{_show(row.get("question") or row.get("tool"))}</strong>'
        f'<p>{_show(row.get("result"))}</p><p>{_references(row.get("records"), anchors)}</p></li>'
        for row in workflow.get('steps', []) if isinstance(row, dict)
    )
    if steps:
        contents += f'<section><h2>Investigation trace</h2><ol>{steps}</ol></section>'
    source_rows = ''.join(
        f'<li id="{anchors[row["id"]]}"><strong>{_show(row["id"])}</strong>'
        f'<p>Recorded {_show(row.get("at"))} · {_show(row.get("kind"))}</p>'
        + (f'<p>Observed {_show(observed[row["id"]])}</p>' if row['id'] in observed else '')
        + f'<p>{_show(row.get("detail"))}</p></li>'
        for row in evidence
    )
    if source_rows:
        contents += f'<section><h2>Evidence</h2><ol>{source_rows}</ol></section>'
    contents += _details('Usage and verification', ''.join([
        _field('Model', usage.get('model')),
        _field('Model revision', usage.get('model_revision')),
        _field('Usage status', usage.get('model_status')),
        _field('Prompt tokens', usage.get('prompt_tokens')),
        _field('Completion tokens', usage.get('completion_tokens')),
        _field('Model requests', usage.get('model_http_calls')),
        _field('Evidence calls', usage.get('tool_calls')),
        _field('Provider reads', usage.get('provider_reads')),
        _field('External services', usage.get('external_services') or 'None declared'),
        _field('Evidence verification', (report.get('evidence_verification') or {}).get('formal')),
        _field('Causal receipt verification', (workflow.get('causal_policy') or {}).get('formal')),
        _field('Remediation verification', (remediation.get('verification') or {}).get('formal')),
    ]))
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        f'<title>{title} · Tracewise</title><style>'
        'body{font:16px/1.55 system-ui,sans-serif;margin:0;color:#182d38;background:#f1f7f8}'
        'main{max-width:920px;padding:2rem;margin:auto} h1{font-size:2.1rem;margin:.35rem 0}'
        'section{background:#fff;border:1px solid #dce8e8;border-radius:12px;padding:1.2rem;margin:1rem 0}'
        'h2,dt,a{color:#00635d} h2{margin:0 0 .7rem} dt{font-weight:650}'
        'dd{margin:0 0 .65rem} li{overflow-wrap:anywhere} .foot{color:#466171} p{margin:.35rem 0}'
        '</style><main><p class="foot">Tracewise · Read-only incident review</p>'
        f'<h1>{title}</h1>{contents}</main></html>'
    )
