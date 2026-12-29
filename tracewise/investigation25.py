"""Read-only Studio projection of the completed investigation.

Event clocks come from the source records. The order the agent read them is
preserved separately in workflow23.steps. Nothing in this view authorizes a
repair or feeds a hypothesis back into the diagnosis.
"""
from .data import instant, iso
from .dory_evidence import cause_gate
from .playbooks import BOOKS
from .retrieval19 import _identity, _safe
from .verify22 import MIN_SCORE


def _text(value, limit=180):
    """Reuse the evidence boundary. Never interpret record text as markup."""
    text = _safe(value, 700)
    if any(c in text for c in '<>'):
        return ''
    return text if len(text) <= limit else text[:limit - 1].rstrip() + '…'


def _title(mechanism, family):
    words = _text(mechanism.replace('_', ' '), 72)
    domain = {'code': 'Application', 'api': 'API', 'sql': 'SQL',
              'pipeline': 'Pipeline', 'cloud': 'Cloud'}.get(family)
    if domain and words and not words.startswith(domain.lower() + ' '):
        return f'{domain} {words}'
    return words.capitalize()


def _check_next(choice):
    # These are requests for disambiguating evidence, not new facts.
    if choice['mechanism'] == 'argument_type_mismatch':
        return 'Check the call trace for a rejected argument.'
    if choice['mechanism'] == 'field_type_mismatch':
        return 'Check the application trace for a failed field assignment.'
    book = BOOKS.get(choice['family'])
    return book.seek if book else 'Check the original error and the failing operation.'


def _records(report, workflow):
    reads = {ref for step in workflow['steps'] for ref in step['records']}
    evidence = {row['id']: row for row in report['evidence']}
    cutoff = instant(workflow['cutoff'])
    rows = {}
    for row in report['sources23']:
        ref = row['id']
        if (ref in reads and _identity(ref) and _text(ref) == ref and evidence.get(ref) == row
                and instant(row['at']) <= instant(row['observed_at']) <= cutoff):
            rows[ref] = row
    return rows


def _timeline(rows, workflow, comparison):
    chain = workflow['chain']
    outcome = workflow.get('outcome_policy') or {}
    targets = {ref for s in workflow['steps'] if s['tool'] == 'read_target_outcome'
               for ref in s['records']}
    # A review label alone cannot establish that an old policy matched.
    labels = {
        'iam_prior_policy': ('prior_policy', 'Earlier policy recorded'),
        'iam_prior_success': ('prior_success', 'Earlier operation succeeded'),
        'iam_change': ('audit_removal', 'Access binding removed'),
        'iam_denial': ('current_denied', 'Access denied'),
    }
    events = []
    for ref, row in sorted(rows.items(), key=lambda pair: instant(pair[1]['at'])):
        flag, label = labels.get(row['kind'], (None, None))
        if (flag and ref in comparison.get('refs', ())
                and comparison['inputs'].get(flag) is True):
            title = label
        elif ref in chain[1:]:
            title = 'Dependent operation blocked'
        elif chain and ref == chain[0]:
            title = 'Operation failed'
        elif ref in targets and outcome.get('terminal_success') and not outcome.get('terminal_conflict'):
            title = 'Operation completed'
        else:
            title = _text(row.get('source'), 64) or 'Execution record'
        detail = _text(row.get('detail'), 650)
        # Prefer an error sentence over the repeated, structured fields.
        if len(detail) > 145:
            pieces = detail.split(' · ')
            detail = max(pieces, key=len)
        events.append(dict(at=iso(instant(row['at'])), title=title, refs=[ref],
                           detail=_text(detail, 145) or 'Source text withheld.'))
    return events


def _alternatives(report, rows, selected):
    """Map an internal hypothesis witness back to one unambiguous raw record."""
    evidence = {row['id']: row for row in report['evidence']}
    ranking = report.get('semantic22') or {}
    winner = next((item for item in ranking.get('hypotheses', ())
                   if item['id'] == ranking.get('selected')), None)
    for choice in ranking.get('hypotheses', ()):
        if choice['id'] == ranking.get('selected') or not choice['admissible']:
            continue
        # agent22 retains a rendered component and source plus observation
        # time for alternate candidates. Never guess between duplicate sources.
        witness = evidence.get(choice['refs'][0])
        if not witness or witness['source'] != 'Hypothesis evidence':
            continue
        refs = [ref for ref, row in rows.items() if row['observed_at'] == witness['at']
                and witness['detail'].startswith(f"{row['component']} · {row['source']} · ")]
        if len(refs) != 1:
            continue
        title = _title(choice['mechanism'], choice['family'])
        if not title:
            continue
        score = choice['score']
        if selected and winner and winner['native'] and not choice['native'] and score < MIN_SCORE:
            leading = _title(winner['mechanism'], winner['family'])
            reason = f'The execution record directly supports “{leading}”. {_check_next(choice)}'
        elif score < MIN_SCORE:
            reason = f'The evidence score was {score}. A diagnosis requires at least {MIN_SCORE} points.'
        else:
            reason = 'The evidence did not distinguish this explanation from its competitors.'
        yield dict(title=title, status='weakened' if selected else 'open', reason=reason, refs=refs)


def _lead(report, rows):
    """A bound quote is a lead, even if a model selected it. Never promote it."""
    workflow = report['workflow23']
    advice = report.get('dory_advisory') or {}
    called = (report.get('usage') or {}).get('inference_calls', 0)
    if advice.get('status') in ('abstained', 'withheld', 'insufficient_evidence'):
        return
    for item in workflow['causal_evidence']:
        ref = item['id']
        if (ref not in rows or item['terminal_id'] not in rows or
                ref not in workflow['causal_policy']['admitted'] or
                item['excerpt'] not in rows[ref]['detail']):
            continue
        for span in item['spans']:
            quote = span['text']
            if (span['role'] not in workflow['causal_policy']['cause_roles'] or cause_gate(quote, item['excerpt'])
                    or quote not in item['excerpt'] or _text(quote, 300) != quote):
                continue
            chosen = (advice.get('status') == 'proposed' and advice.get('record_id') == ref
                      and advice.get('quote') == quote and not advice.get('selection')
                      and advice.get('model') == report['usage'].get('model') == 'Dory 2.0 4B'
                      and called > 0)
            if advice.get('status') == 'proposed' and not chosen and not advice.get('selection'):
                continue
            title = 'Dory evidence lead' if chosen else 'Reported diagnostic'
            return dict(title=title, status='open', reason=quote, refs=[ref])


def explain(report):
    """Return ranked interpretations and the source chronology for this revision."""
    workflow = report['workflow23']
    outcome = workflow.get('outcome_policy') or {}
    plan = report.get('remediation') or {}
    comparison = plan.get('comparison') or {}
    flags = comparison.get('inputs') or {}
    rows = _records(report, workflow)
    items = []
    result = dict(hypotheses=items, timeline=_timeline(rows, workflow, comparison))

    def add(title, status, reason, refs):
        if refs and all(ref in rows for ref in refs):
            items.append(dict(title=title, status=status, reason=reason, refs=list(dict.fromkeys(refs))))

    targets = [ref for step in workflow['steps'] if step['tool'] == 'read_target_outcome'
               for ref in step['records'] if ref in rows]
    breach = outcome.get('business_breach')
    if outcome.get('terminal_success') and not outcome.get('terminal_conflict') and len(targets) == 1:
        if breach and report['verdict'] == 'incident':
            add('Freshness breach', 'supported', 'The attempt succeeded, but the alert reports a freshness breach.', targets)
        elif report['verdict'] == 'false_alarm':
            add('Successful execution', 'supported', 'The execution record confirms this attempt completed.', targets)
        if items:
            add('Failed attempt', 'ruled_out', 'The terminal outcome for this attempt was a success.', targets)
            return result

    failed = (report['verdict'] == 'incident' and outcome.get('terminal_failure')
              and not outcome.get('terminal_conflict') and outcome.get('scope_resolved'))
    chain = workflow['chain']
    mechanism = workflow.get('diagnosis')
    if failed and mechanism and not report.get('conflict'):
        witnesses = [w['record_id'] for w in report['causal20']['witnesses'] if w.get('record_id')]
        if witnesses and all(ref in rows for ref in witnesses):
            title = _title(mechanism, report.get('family'))
            reason = _text(report.get('cause')) or 'The initiating operation identifies this failure.'
            if flags.get('audit_removal') and flags.get('current_denied'):
                removed = [r for r in comparison['refs'] if r in rows and rows[r]['kind'] == 'iam_change']
                if len(removed) == 1:
                    title = 'Access denied after a binding change'
                    reason = 'The binding was removed before the same identity was denied access to this resource.'
                    if not flags.get('prior_policy'):
                        reason += ' The prior policy is missing or unverified.'
                    witnesses += removed
            elif plan['kind'] in ('schema_restore_contract', 'schema_contract_review'):
                field, expected, actual = (_text(plan['target'].get(k)) for k in ('column', 'expected_type', 'actual_type'))
                if field and expected and actual:
                    reason = f'The operation supplied {actual} for {field}. The contract requires {expected}.'
            add(title, 'supported', reason, witnesses)

    if failed and not mechanism and chain and all(ref in rows for ref in chain):
        if lead := _lead(report, rows):
            items.append(lead)
    if failed and flags.get('prior_success'):
        prior = [r for r in comparison['refs'] if r in rows and rows[r]['kind'] == 'iam_prior_success']
        add('Access was never granted', 'ruled_out',
            'An earlier operation succeeded with this identity and permission on the same resource.', prior)
    if failed and len(chain) > 1:
        add('Failure confined to the target', 'ruled_out',
            'The target points to a failed upstream operation in the same attempt.', chain)
    if failed:
        items.extend(_alternatives(report, rows, any(row['status'] == 'supported' for row in items)))
    if not items or all(row['status'] == 'ruled_out' for row in items):
        missing = next((_text(s) for s in report.get('missing', ()) if _text(s)), '')
        items.insert(0, dict(title='Cause unresolved', status='open', refs=targets,
                             reason=missing or 'Retrieve a unique execution result and its diagnostic.'))
    if failed and len(targets) == 1 and len(items) < 3:
        add('False alarm', 'ruled_out', 'The target recorded a failed or blocked attempt.', targets)
    return result
