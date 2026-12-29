"""Check the final hybrid report, including every evidence-withdrawal rerun.

Lean sees only two finite policy tables. The adapter, evidence interpretation
and replay simulator are outside these proofs.
"""
from functools import lru_cache
import os
from pathlib import Path
import shutil
import subprocess

from .data import require

PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'Hybrid12.lean'


def diagnosis(known, incident, conflict, strong, witnessed):
    return (not known or (incident and not conflict)) and (not strong or (known and witnessed))


def proposal(shown, config_confirmed, witnessed, complete, attached, passed, read_only):
    return read_only and (not shown or (config_confirmed and witnessed and complete
                                        and (not attached or passed)))


@lru_cache(maxsize=2)
def _tables(exe, toolstamp, proofstamp):
    raw = subprocess.run([exe, '-j1', '--run', str(PROOF)], cwd=PROOF.parent,
                         capture_output=True, stdin=subprocess.DEVNULL, timeout=60,
                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    lines = raw.stdout.decode('ascii').splitlines()
    require(not raw.returncode and not raw.stderr and len(lines) == 161
            and lines[0] == 'TW12 4.37.1', 'Lean hybrid check requires Lean 4.37.1')
    table = {}
    rows = iter(lines[1:])
    for tag, width, rule in [('D', 5, diagnosis), ('P', 7, proposal)]:
        for i in range(1 << width):
            bits = tuple(bool(i & (1 << j)) for j in range(width))
            answer = next(rows)
            require(answer == f'{tag} {i} {str(rule(*bits)).lower()}', 'Lean hybrid rule disagreement')
            table[tag, bits] = answer.endswith(' true')
    return lines[0].split()[1], table


def _ids(values):
    require(isinstance(values, list) and all(isinstance(k, str) and k.strip() for k in values),
            'Expected evidence references')
    return set(values)


def _facts(r):
    a = r['approval']
    require(isinstance(a, dict) and isinstance(r['missing'], list)
            and type(r['conflict']) is bool and isinstance(r['family'], str) and r['family'].strip()
            and r['confidence'] in ('high', 'medium', 'low')
            and r['cause_status'] in ('confirmed', 'likely', 'unresolved', 'none')
            and r['verdict'] in ('incident', 'false_alarm', 'insufficient_evidence'),
            'Invalid hybrid report')
    refs = _ids(r['witness_refs'])
    cited = _ids(r['citations'])
    by_id = {e['id']: e for e in r['evidence']}
    require(len(by_id) == len(r['evidence']), 'Ambiguous evidence ID')
    witnessed = (bool(refs) and refs <= cited and refs <= by_id.keys()
                 and all(by_id[k]['source'] == 'Execution record' for k in refs))
    change = a.get('change')
    if change is not None:
        require(isinstance(change, dict) and bool(_ids(change['refs']) & refs),
                'Unwitnessed proposal')
    replay = r.get('replay')
    passed = (isinstance(replay, dict) and replay.get('status') == 'verified'
              and isinstance(replay.get('best'), dict) and replay['best'].get('passed') is True)
    confirmed = r['cause_status'] == 'confirmed'
    strong = confirmed or r['confidence'] == 'high'
    d = (r['family'] != 'unknown', r['verdict'] == 'incident', r['conflict'], strong, witnessed)
    p = (change is not None, confirmed and r['family'] == 'config', witnessed, not r['missing'],
         replay is not None, passed, a.get('executable') is False and a.get('applied') is False)
    return d, p


def check(report, lean='auto'):
    """Reject unsafe output even with Lean off. Required mode never falls back."""
    require(lean in ('auto', 'required', 'off'), 'Unknown hybrid verification mode')
    try:
        d, p = _facts(report)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError('Incomplete hybrid report') from exc
    require(diagnosis(*d) and proposal(*p), 'Hybrid safety check failed')
    exe = shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean') if lean != 'off' else None
    require(exe or lean != 'required', 'Lean required for hybrid guard')
    version = None
    if exe:
        version, table = _tables(os.path.abspath(exe), os.stat(exe).st_mtime_ns, PROOF.stat().st_mtime_ns)
        require(table['D', d] and table['P', p], 'Lean rejected hybrid report')
    inputs = dict(zip(('known', 'incident', 'conflict', 'strong', 'witnessed'), d))
    inputs.update(zip(('shown', 'config_confirmed', 'witnessed', 'complete', 'attached', 'passed', 'read_only'), p))
    return dict(formal=bool(version), version=version, inputs=inputs)
