"""Add a provisional Dory lead from formally admitted execution diagnostics."""
import re

from .data import MASK, clean
from .dory_evidence import cause_gate, diagnostic_spans, evidence_role, literal_span, supporting_span
from .inquiry import UNSAFE
from .semantic22 import diagnostic_unsafe

MODEL = 'Dory 2.0 4B'
CAUSAL_CONNECTIVE = re.compile(r'\b(?:because|due to)\s+(.+)', re.IGNORECASE)
REPLY_FAILURES = {'invalid_proposal', 'invalid_selection', 'incomplete_response', 'prompt_budget',
                  'completion_metadata', 'unexpected_reasoning', 'reasoning_metadata'}


def _status(status, reason, *, gate=None):
    result = dict(status=status, model=MODEL, reason=reason)
    if gate:
        result['gate'] = gate
    return result


def _plain(text, limit, *, narrative=False):
    return (isinstance(text, str) and text == text.strip() and 0 < len(text) <= limit
            and text.isprintable() and '<|' not in text and '|>' not in text
            and '<think' not in text.lower() and '</think' not in text.lower()
            and not (diagnostic_unsafe(text) if narrative else UNSAFE.search(text)))


def _terminal_receipts(workflow, sources):
    """Keep the legacy helper name while admitting separate bound diagnostics."""
    admitted = set(workflow['causal_policy']['admitted'])
    source_text = {row['id']: row['detail'] for row in sources}
    receipts = {}
    # A matched trace can contain the detailed finding missing from the
    # status receipt. Keep room for it even if a status summary is long.
    records = sorted(workflow['causal_evidence'], key=lambda row: row['binding'] != 'linked_diagnostic')
    for row in records:
        evidence_id, text = row['id'], row['excerpt']
        if (evidence_id not in admitted or text not in source_text.get(evidence_id, '')
                or not _plain(text, 640, narrative=True) or text == MASK):
            continue
        receipts[f'R{len(receipts) + 1}'] = (evidence_id, text)
        if len(receipts) == 3:
            break
    return receipts


def _reported_reason(quote):
    """Keep a concrete reason stated by the cited execution receipt."""
    match = CAUSAL_CONNECTIVE.search(quote)
    if not match:
        return ''
    reason = re.split(r'[.!?](?=\s|$)', match[1], maxsplit=1)[0].strip()
    return reason if _plain(reason, 128) and len(reason) >= 8 and clean(reason, 128) == reason else ''


def _span_advisory(proposal, scoped):
    alias = proposal.get('receipt')
    if type(alias) is not str or alias not in scoped:
        return _status('withheld', 'The selected receipt was outside the verified scope.', gate='receipt')
    record_id, source = scoped[alias]
    quote, context = proposal.get('quote'), proposal.get('context_quote', '')
    statements = diagnostic_spans(source)
    if (not literal_span(quote) or quote not in statements
            or type(context) is not str or context and (not literal_span(context) or context not in statements)):
        return _status('withheld', 'The selected evidence did not match the receipt.', gate='verbatim_span')
    if gate := cause_gate(quote, source):
        return _status('abstained', 'The selected statement reports failure without a cause.', gate=gate)
    role = evidence_role(quote)
    context_role = evidence_role(context) if context else None
    # Context can explain consequence or scope without being promoted into
    # the mechanism sentence that the operator reviews.
    causal_context = context if context and supporting_span(context) else ''
    spans = sorted({quote, causal_context} - {''}, key=source.index)
    result = dict(status='proposed', model=MODEL, mechanism=' '.join(spans),
                  mechanism_basis='receipt_spans', record_id=record_id, quote=quote,
                  claim_scope=role, verification='provisional')
    if context and context != quote:
        result['context_quote'] = context
        result['context_role'] = context_role
    if proposal.get('attempts') == 2:
        result['attempts'] = 2
    return result


def _single_native_mechanism(scoped):
    candidates = [(alias, span) for alias, (_, text) in scoped.items()
                  for span in diagnostic_spans(text) if not cause_gate(span, text)]
    if len(candidates) == 1 and evidence_role(candidates[0][1]) == 'immediate_mechanism':
        alias, span = candidates[0]
        result = _span_advisory(dict(receipt=alias, quote=span), scoped)
        result['selection'] = 'single_bound_immediate_mechanism'
        return result
    return None


def review(report, reviewer, *, evidence_only=False):
    """Evaluate an advisory without modifying the diagnosis or action certificate."""
    workflow = report['workflow23']
    if workflow['diagnosis'] or report['verdict'] == 'false_alarm':
        return _status('not_needed', 'The investigation already has a resolved outcome or diagnosis.')

    outcome = workflow.get('outcome_policy') or {}
    if (evidence_only or report['verdict'] != 'incident' or not workflow['chain']
            or report['evidence_verification'].get('formal') is not True
            or outcome.get('formal') is not True or outcome.get('terminal_failure') is not True
            or outcome.get('terminal_conflict') is not False
            or (workflow.get('causal_policy') or {}).get('formal') is not True):
        return _status('insufficient_evidence', 'A verified failed terminal with a resolved evidence path is required.')

    scoped = _terminal_receipts(workflow, report['sources23'])
    if not scoped:
        return _status('insufficient_evidence', 'No bound diagnostic survived the scoped evidence read.')

    gates = {cause_gate(span, text) for _, text in scoped.values() for span in diagnostic_spans(text)}
    if None not in gates:
        gate = next(iter(gates)) if len(gates) == 1 else 'context_only'
        return _status('abstained', 'The bound receipts do not establish a specific cause.', gate=gate)

    receipts = [dict(id=alias, text=entry[1]) for alias, entry in scoped.items()]
    try:
        proposal = reviewer.propose(receipts, thinking=False, reasoning_tokens=0,
                                    max_tokens=112, schema=True)
    except (OSError, RuntimeError, ValueError):
        return _status('unavailable', 'The local Dory runtime could not complete this advisory.')
    if not isinstance(proposal, dict):
        return _status('withheld', 'Dory returned an invalid advisory.', gate='response_shape')
    if proposal.get('failure') == 'local_request':
        return _status('unavailable', 'The local Dory runtime could not complete this advisory.')
    if failure := proposal.get('failure'):
        gate = failure if type(failure) is str and failure in REPLY_FAILURES else 'response_shape'
        return _status('withheld', 'The advisory did not pass the response and evidence checks.', gate=gate)
    decision = proposal.get('decision')
    if decision == 'propose' and proposal.get('mechanism_basis') == 'receipt_spans':
        return _span_advisory(proposal, scoped)
    mechanism, quote, alias = (proposal.get(key) for key in ('mechanism', 'quote', 'receipt'))
    if decision == 'abstain' and not (mechanism or quote or alias):
        if immediate := _single_native_mechanism(scoped):
            return immediate
        return _status('abstained', 'Dory did not find a specific supported cause.')
    if (decision != 'propose' or not _plain(mechanism, 128) or len(mechanism) < 3
            or clean(mechanism, 128) != mechanism or not _plain(quote, 200, narrative=True) or len(quote) < 8
            or not isinstance(alias, str) or alias not in scoped or quote not in scoped[alias][1]):
        return _status('withheld', 'The proposed mechanism or its citation could not be validated.',
                       gate='legacy_mechanism_or_citation')
    source = scoped[alias][1]
    enclosing = [statement for statement in diagnostic_spans(source) if quote in statement]
    if not enclosing or any(cause_gate(statement, source) for statement in enclosing) or cause_gate(quote, source):
        gate = next((reason for statement in enclosing if (reason := cause_gate(statement, source))),
                    cause_gate(quote, source) or 'verbatim_span')
        return _status('abstained', 'The selected statement reports failure without a cause.', gate=gate)
    reason = _reported_reason(quote)
    advisory = dict(status='proposed', model=MODEL, mechanism=reason or mechanism,
                    mechanism_basis='receipt_reason' if reason else 'model_summary',
                    record_id=scoped[alias][0], quote=quote,
                    claim_scope=evidence_role(enclosing[0]), verification='provisional')
    if proposal.get('attempts') == 2:
        advisory['attempts'] = 2
    return advisory
