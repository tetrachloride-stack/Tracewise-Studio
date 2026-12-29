"""Validate cross-observation model support and preserve human approval."""
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess

from . import guard15
from .data import instant, require
from .playbooks import BOOKS

SOURCE = Path(__file__).resolve().parents[1] / 'proof/Evidence16.lean'
FIELDS = ('prior', 'closed', 'distinct', 'bounded', 'used', 'corroborated', 'bound', 'read_only')

def permitted(bits):
    prior, closed, distinct, bounded, used, corroborated, bound, readonly = bits
    return prior and closed and distinct and bounded and readonly and (not used or corroborated and bound)

@lru_cache(maxsize=4)
def table(executable, digest, stamp):
    command = [executable, '-j1', '--run', str(SOURCE)]
    run = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=90)
    require(run.returncode == 0 and not run.stderr, 'Lean 1.6 verification failed')
    lines = run.stdout.decode('ascii').splitlines()
    require(len(lines) == 257 and lines[0] == 'TW16 4.37.1' and
            sha256(SOURCE.read_bytes()).hexdigest() == digest, 'Invalid Lean 1.6 table')
    checks = []
    for i, line in enumerate(lines[1:]):
        result = permitted(tuple(bool(i & (1 << j)) for j in range(8)))
        require(line == f'E {i} {str(result).lower()}', 'Lean and Python disagree')
        checks.append(result)
    return tuple(checks)

def facts(report):
    by_id = {e['id']: e for e in report['evidence'] if e['source'] == 'Execution record'}
    proposal = report['diagnosis16']['model_proposal']
    candidate_rows = report['diagnosis15']['candidates']
    votes = report['diagnosis15']['model_votes']
    approval = report['approval']
    readonly = approval['applied'] is False and approval['executable'] is False
    if proposal is None:
        return (True, True, True, True, bool(votes), False, False, readonly)
    family = proposal['family']
    model_refs, support = proposal['model_refs'], proposal['support_refs']
    require(family in (*BOOKS, 'unknown') and type(proposal['used']) is bool and
            type(model_refs) is list and type(support) is list and
            re.fullmatch('[0-9a-f]{64}', proposal['prompt_sha256']), 'Invalid model proposal')
    ids = model_refs + support
    closed = all(ref in by_id for ref in ids)
    bounded = closed and all(instant(by_id[ref]['at']) <= instant(report['at']) for ref in ids)
    distinct = (len(model_refs) == (0 if family == 'unknown' else 2) and
                len(set(model_refs)) == len(model_refs) and len(set(support)) == len(support) and
                len(support) <= 4)
    # Distinct execution observations, not a graph link or a duplicated row.
    corroborated = (
        closed and len({by_id[ref]['detail'] for ref in support}) >= 2 and
        bool(set(support).intersection(model_refs))
    )
    used = proposal['used'] or bool(votes)
    bound = (used and proposal['used'] and family in BOOKS and
             any(
                 r['family'] == family and r['component'] == proposal['component'] and
                 {'qwen'}.issubset(r['sources']) and set(support) <= set(r['refs'])
                 for r in candidate_rows
             ) and len(votes) == 1 and votes[0]['accepted'] and
             votes[0]['family'] == family and set(votes[0]['refs']) <= set(support))
    if not used:
        require(not support and proposal['component'] is None and not votes, 'Unexpected model support')
    return (True, closed, distinct, bounded, used, corroborated, bound, readonly)

def check(report, mode='required'):
    require(report['version'] == '1.6.0', 'Incorrect version for evidence policy')
    prior = guard15.check(dict(report, version='1.5.0'), mode)
    bits = facts(report)
    require(all(type(value) is bool for value in bits) and permitted(bits), 'Model evidence policy rejected report')
    row = sum(int(bit) << i for i, bit in enumerate(bits))
    digest = None
    if prior['formal']:
        executable = shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')
        require(executable, 'Lean is required for evidence check')
        stamp = os.stat(executable)
        digest = sha256(SOURCE.read_bytes()).hexdigest()
        require(table(executable, digest, (stamp.st_size, stamp.st_mtime_ns))[row], 'Lean policy rejected report')
    return dict(formal=prior['formal'], row=row, inputs=dict(zip(FIELDS, bits)), proof_sha256=digest)
