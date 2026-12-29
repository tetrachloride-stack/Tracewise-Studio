"""Validate the Studio package before display and again on human approval.

The host checks provenance, chronology, exact claim text and model accounting.
Lean checks eligibility, index membership, citation closure and human review.
The report is server-owned. A client can only identify the current revision,
never supply a report or a proof receipt to the authorization endpoint.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess

from . import causal_policy24, guard21, outcome23, remediation23, repair24, verify22
from .advisory23 import _span_advisory, _terminal_receipts
from .data import instant
from .dory_evidence import cause_gate, options_for
from .dory_review25 import _prompt, options
from .investigation25 import explain

PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'StudioGate25.lean'
VERSION = '4.37.1'


def _digest(report):
    data = {k: v for k, v in report.items() if k != 'studio_gate'}
    return sha256(json.dumps(data, allow_nan=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _native_proofs(report):
    evidence, flow, plan = report['evidence_verification'], report['workflow23'], report['remediation']
    if not flow.get('outcome_policy') or not evidence.get('native_outcome'):
        return False
    checks = [
        (evidence, guard21.PROOF),
        (evidence['ranking'], verify22.PROOF),
        (flow['outcome_policy'], outcome23.PROOF),
        (plan['verification'], remediation23.PROOF),
    ]
    if flow['causal_policy']['admitted']:
        checks.append((flow['causal_policy'], causal_policy24.PROOF))
    if 'comparison' in plan:
        checks.append((plan['comparison']['verification'], repair24.PROOF))
    return (evidence['native_outcome'] == flow['outcome_policy']
            and all(receipt and receipt.get('formal') is True
                    and receipt.get('version', VERSION) == VERSION
                    and receipt.get('proof_sha256') == sha256(path.read_bytes()).hexdigest()
                    for receipt, path in checks))


def _sources(report):
    """Only the same, time-valid source in the read trace and evidence can be cited."""
    flow = report['workflow23']
    cutoff = instant(report['at'])
    reads = {ref for step in flow['steps'] for ref in step['records']}
    evidence = {row['id']: row for row in report['evidence']}
    rows = {row['id']: row for row in report['sources23']}
    if (len(rows) != len(report['sources23']) or len(evidence) != len(report['evidence'])
            or cutoff != instant(flow['cutoff'])):
        return {}
    return {key: row for key, row in rows.items()
            if key in reads and evidence.get(key) == row
            and instant(row['at']) <= instant(row['observed_at']) <= cutoff}


def _proposed(report, rows):
    """A safe model answer can never create a typed repair."""
    flow, plan = report['workflow23'], report['remediation']
    ranking = report['semantic22']
    diagnosis = flow['diagnosis']
    winner = verify22.choose(ranking['hypotheses'], report['verdict'] == 'incident')
    witnesses = report['causal20']['witnesses']
    refs = plan['refs']
    if (plan['status'] != 'proposed' or not plan['target'].get('revision') or not refs
            or not diagnosis or not witnesses or not winner
            or not (winner == ranking['selected'] == report['evidence_verification']['ranking']['selected'])
            or not any(r['id'] == winner and r['mechanism'] == diagnosis for r in ranking['hypotheses'])
            or diagnosis != report['causal20']['mechanism']
            or not flow['chain'] or refs[0] != witnesses[0]['record_id'] or refs[0] != flow['chain'][0]
            or not set(flow['chain']) <= rows.keys() or len(refs) != len(set(refs))):
        return False
    kinds = [rows.get(ref, {}).get('kind') for ref in refs]
    if diagnosis == 'schema_mismatch':
        return (plan['kind'] == 'schema_restore_contract' and kinds == ['schema_mismatch']
                and 'comparison' not in plan)
    c = plan.get('comparison') or {}
    return (diagnosis == 'permission_denied' and plan['kind'] == 'iam_restore_prior_binding'
            and kinds == ['iam_denial', 'iam_change', 'iam_prior_policy', 'iam_prior_success']
            and c.get('selected') == 'restore_exact' and c['refs'] == refs
            and c['target'] == plan['target'].get('resource')
            and all(c['inputs'].get(flag) is True for flag in repair24.REQUIREMENTS)
            and c['verification']['results'] == {'hold': [False, False],
                                                 'restore_exact': [True, False], 'broaden': [False, False]})


def _selection(report, rows):
    """Encode a 0-based hypothesis index as a positive Lean ID (zero is unknown)."""
    rank = report.get('dory_review', {'status': 'skipped'})
    lead = report.get('dory_advisory', {'status': 'not_needed'})
    selected, proposed = rank.get('status') == 'selected', lead.get('status') == 'proposed'
    if not selected and not proposed:
        safe = (rank.get('status') in ('skipped', 'abstained')
                and lead.get('status') in ('not_needed', 'insufficient_evidence', 'abstained')
                and not any(row.get(k) is not None for row in (rank, lead)
                            for k in ('record_id', 'index', 'mechanism', 'quote')))
        return False, safe, 0, []
    calls = report['usage'].get('inference_calls')
    if type(calls) is not int or calls < 1 or selected and proposed:
        return True, False, 0, []
    if selected:
        choices = report['investigation25']['hypotheses']
        index, ref = rank.get('index'), rank.get('record_id')
        menu, sources = options(report)
        candidates = {k: v[0] for k, v in menu.items()}
        records = {k: row['id'] for k, row in sources.items()}
        prompt = sha256(json.dumps(_prompt(menu, sources), sort_keys=True).encode()).hexdigest()
        pick = rank.get('selection') or {}
        valid = (type(index) is int and 0 <= index < len(choices)
                 and isinstance(ref, str) and ref in rows
                 and lead.get('status') == 'not_needed'
                 and rank.get('prompt_sha256') == prompt
                 and candidates == rank.get('candidates') and records == rank.get('records')
                 and isinstance(pick, dict) and set(pick) == {'choice', 'receipt'}
                 and candidates.get(pick['choice']) == index and records.get(pick['receipt']) == ref
                 and choices == explain(report)['hypotheses'])
        allowed = [i + 1 for i, item in enumerate(choices)
                   if item['status'] == 'supported' and ref in item['refs'] and set(item['refs']) <= rows.keys()]
        return True, valid, index + 1 if valid else 0, allowed

    # Provisional leads must be the exact rendering of a verbatim, admitted
    # source span. This can attest provenance but never upgrade a lead to a plan.
    flow = report['workflow23']
    refs = _terminal_receipts(flow, list(rows.values()))
    if not refs or flow['diagnosis'] or rank.get('status') not in ('abstained', 'skipped'):
        return True, False, 0, []
    spans = options_for([dict(id=k, text=v[1]) for k, v in refs.items()])
    eligible, choice, bound = [], 0, False
    for i, (alias, quote) in enumerate(spans.values(), 1):
        record, text = refs[alias]
        if not cause_gate(quote, text):
            eligible.append(i)
        if record == lead.get('record_id') and quote == lead.get('quote'):
            choice = i
            rendered = _span_advisory(dict(receipt=alias, quote=quote, attempts=lead.get('attempts'),
                                           context_quote=lead.get('context_quote', '')), refs)
            bound = (rendered == {k: v for k, v in lead.items() if k != 'selection'}
                     and lead.get('selection') in (None, 'single_bound_immediate_mechanism')
                     and flow['causal_policy'].get('formal') is True)
    return True, bound, choice, eligible


def _native(flags, choice, allowed, refs, retrieved, expected):
    binary = shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')
    if not binary:
        raise ValueError(f'Lean {VERSION} is required for Studio approval.')
    digest = sha256(PROOF.read_bytes()).hexdigest()
    def indices(values):
        return ','.join(map(str, values)) or '-'
    def bits(values):
        return ''.join('1' if value else '0' for value in values)
    request = ' '.join((bits(flags), str(choice), indices(allowed), indices(refs), indices(retrieved)))
    result = subprocess.run([binary, '-j1', '--run', str(PROOF)], input=request + '\n',
                            capture_output=True, text=True, timeout=45, check=False)
    if (result.returncode or result.stderr.strip()
            or result.stdout.splitlines() != [f'TW25-STUDIO {VERSION}', bits(expected)]
            or sha256(PROOF.read_bytes()).hexdigest() != digest):
        raise ValueError(f'Lean {VERSION} did not verify the Studio review policy.')
    return digest


def _evaluate(report, previous=None):
    package = _digest(report)
    human = previous is not None
    current = human and package == previous.get('package_sha256')
    flow, plan, approval = report['workflow23'], report['remediation'], report['approval']
    outcome = flow.get('outcome_policy') or {}
    incident = (report['verdict'] == 'incident' and outcome.get('verdict') == 'incident'
                and outcome.get('terminal_failure') is True and outcome.get('terminal_conflict') is False
                and outcome.get('scope_resolved') is True and not report.get('conflict'))
    read_only = (all(item.get('executable') is False and item.get('applied') is False
                     for item in (approval, plan)) and approval.get('change') is None
                 and not report.get('executable') and not report.get('applied')
                 and report['usage'].get('changes_applied') == 0)
    rows = _sources(report)
    ids = {key: i for i, key in enumerate(rows, 1)}
    refs = [ids.get(ref, 0) for ref in plan['refs']]
    proofs = _native_proofs(report)
    typed = _proposed(report, rows)
    claim, valid, choice, allowed = _selection(report, rows)
    supported = claim and valid and choice in allowed
    cited = bool(refs) and 0 not in refs
    checks = [
        (incident, 'A scoped failed attempt is required.'),
        (proofs, 'A native verification receipt is missing or stale.'),
        (typed, 'A verified repair with its supporting evidence is required.'),
        (read_only, 'Only unapplied, read-only plans may be reviewed.'),
        (cited, 'Every repair citation must resolve to a retrieved record.'),
        (valid and (not claim or supported), 'The model review did not establish a supported selection.'),
    ]
    missing = [reason for ok, reason in checks if not ok]
    eligible = not missing
    authorized = eligible and current and human
    digest = _native((incident, proofs, typed, read_only, claim, valid, current, human),
                     choice, allowed, refs, ids.values(), (supported, cited, eligible, authorized))
    return dict(formal=True, version=VERSION, eligible=eligible, authorized=authorized,
                has_claim=claim, advice_supported=supported, citations_bound=cited, missing=missing,
                proof_sha256=digest, package_sha256=package)


def _check(report, previous):
    try:
        return _evaluate(report, previous)
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError, IndexError,
            OverflowError, RecursionError) as error:
        raise ValueError('Studio review lacks valid evidence or a working native verifier.') from error


def check(report):
    """Call after completing the server-side report, before displaying it."""
    return _check(report, None)


def authorize(report, previous):
    """Recheck the same snapshot on the server after an explicit human decision."""
    if not isinstance(previous, dict) or previous != report.get('studio_gate'):
        raise ValueError('The original Studio verification receipt is required.')
    result = _check(report, previous)
    if not result['authorized'] or previous != dict(result, authorized=False):
        raise ValueError('This revision lacks verified support for approval.')
    return result
