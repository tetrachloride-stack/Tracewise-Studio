"""Match successful observations to failures with explicit, run-scoped evidence.

A retry_of field names an earlier attempt_id, or the earlier trace_id if that
attempt has no attempt_id. A retry must have its own distinct identity. The
caller retains unresolved failures as evidence of impact.
"""
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
import os
import shutil
import subprocess
from threading import Lock

from .data import require
from .playbooks import failure
from .verify import VerificationError

PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'Recovery08.lean'
_LOCK = Lock()
INCONCLUSIVE = {'[masked]', '[untrusted text omitted]', '-', 'n/a', 'unknown',
                'none', 'null', 'unspecified', 'undefined'}
STABLE = ('service', 'operation', 'lifecycle_id', 'operation_id')
VOLATILE = ('attempt_id', 'trace_id')


def known(value):
    return (isinstance(value, str) and bool(value.strip()) and
            value.casefold() not in INCONCLUSIVE and '[masked]' not in value.casefold())


def policy(scoped, later, positive, compatible, prop, retry, identity, operation):
    return scoped and later and positive and compatible and (prop or retry or identity or operation)


@lru_cache(maxsize=2)
def _table(path, binary_stamp, source_stamp):
    try:
        proc = subprocess.run([path, '-j1', '--run', str(PROOF)], cwd=PROOF.parent,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except (OSError, subprocess.SubprocessError) as exc:
        raise VerificationError('Recovery proof failed or timed out') from exc
    lines = proc.stdout.decode('ascii', 'replace').splitlines()
    if proc.returncode or len(lines) != 257 or not lines[0].startswith('TWR8 '):
        raise VerificationError('Invalid Lean recovery table')
    table = {}
    for i, row in enumerate(lines[1:]):
        bits = tuple(bool(i & (1 << k)) for k in range(8))
        answer = policy(*bits)
        if row != f'{i} {str(answer).lower()}':
            raise VerificationError('Lean disagrees with Python on recovery')
        table[bits] = answer
    return lines[0].split()[1], table


def _load(mode):
    require(mode in ('required', 'off', 'auto'), 'Invalid recovery proof mode')
    exe = shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean') if mode != 'off' else None
    if not exe:
        if mode == 'required':
            raise VerificationError('Lean 4 required for recovery')
        return None, {}
    try:
        with _LOCK:
            return _table(os.path.abspath(exe), os.stat(exe).st_mtime_ns, PROOF.stat().st_mtime_ns)
    except OSError as exc:
        raise VerificationError('Recovery proof unavailable') from exc


def _attempt(event):
    return event.get('attempt_id', event.get('trace_id'))


def _retry_chain(ref, records, times, index):
    """Only unique backward links with strict ordering and matching context count."""
    ids = [ref]
    seen = set()
    stable = {}
    while True:
        current = records[ids[-1]]
        ident = _attempt(current)
        if not known(ident) or ident in seen:
            return ()
        seen.add(ident)
        for key in STABLE:
            if key in current:
                value = current[key]
                if not known(value) or stable.setdefault(key, value) != value:
                    return ()
        parent = current.get('retry_of')
        if parent is None:
            return tuple(ids[1:])
        if not known(parent) or len(ids) > 32:
            return ()
        options = index.get((current['run_id'], current['component'], parent), ())
        if len(options) != 1:
            return ()
        prev = options[0]
        if times[prev] >= times[ids[-1]] or not failure(records[prev]):
            return ()
        ids.append(prev)


def _facts(first, last, later, retry):
    scoped = (bool(first.get('run_id')) and first['run_id'] == last.get('run_id') and
              first['component'] == last['component'])
    positive = (last.get('kind') == 'success' or bool(last.get('_passed'))) and not failure(last)
    prop = first.get('_property')
    if prop or last.get('_property'):
        matched = bool(prop and known(prop[0]) and prop == last.get('_property') and last.get('_passed'))
        return scoped, later, positive, matched, matched, False, False, False
    # A generic operation success cannot establish that a setting was corrected.
    compatible = first.get('kind') != 'config'
    for key in STABLE + VOLATILE:
        a, b = first.get(key), last.get(key)
        if (key in first and not known(a)) or (key in last and not known(b)):
            compatible = False
        if retry and key in VOLATILE:
            continue
        if a is not None and b is not None and a != b:
            compatible = False
        if a is not None and b is None and key in ('operation_id', 'lifecycle_id', 'attempt_id', 'trace_id'):
            compatible = False
    if 'retry_of' in last and not retry:
        compatible = False
    identity = any(known(first.get(k)) and first[k] == last.get(k)
                   for k in ('operation_id', 'lifecycle_id', 'attempt_id', 'trace_id'))
    operation = known(first.get('operation')) and first['operation'] == last.get('operation')
    return scoped, later, positive, compatible, False, retry, identity, operation


def reconcile(records, times, target, mode):
    """Return active failures, successes, pending target warnings and a proof receipt."""
    version, table = _load(mode)
    good, issues, pending, matches = [], [], [], []
    index = defaultdict(list)
    for ref, event in records.items():
        ident = _attempt(event)
        if known(ident):
            index[(event.get('run_id'), event['component'], ident)].append(ref)
        if failure(event):
            issues.append(ref)
        elif event.get('kind') == 'success' or event.get('_passed'):
            good.append(ref)
        elif event['component'] == target and (event.get('_incomplete') or event.get('kind') == 'warning'):
            pending.append(ref)
    chains = {k: _retry_chain(k, records, times, index) for k in good if 'retry_of' in records[k]}
    active, warnings, uncertain = [], [], []
    compared = 0
    for ref in issues + pending:
        first = records[ref]
        later_success = False
        for success in good:
            if records[success]['component'] != first['component'] or times[success] <= times[ref]:
                continue
            later_success = True
            chain = chains.get(success, ())
            bits = _facts(first, records[success], True, ref in chain)
            compared += 1
            if not (table[bits] if version else policy(*bits)):
                continue
            reason = next(name for name, valid in zip(('property', 'retry', 'identity', 'operation'), bits[4:]) if valid)
            path = list(reversed(chain[:chain.index(ref)])) if reason == 'retry' else []
            matches.append(dict(failure=ref, success=success, via=path, basis=reason))
            break
        else:
            (warnings if ref in pending else active).append(ref)
            if later_success and first['component'] == target:
                uncertain.append(ref)
    target_active = [ref for ref in active if records[ref]['component'] == target]
    target_matches = [m for m in matches if records[m['failure']]['component'] == target]
    status = ('unresolved' if uncertain or warnings else 'failed' if target_active else
              'verified' if target_matches else 'unobserved')
    receipt = dict(status=status, active=target_active, unresolved=list(dict.fromkeys(uncertain + warnings)),
                   matches=matches, comparisons=compared, formal=bool(version), lean_version=version)
    return active, good, warnings, receipt
