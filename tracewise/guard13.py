"""Finite eligibility guard for candidate upstream and provider attributions.

No log text enters the proof process. The guard cannot attest to the accuracy of
the evidence or the caller's extraction of the nine Boolean predicates.
"""
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess

from .data import require


PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'Attribution13.lean'
VERSION = '4.37.1'
FIELDS = ('incident', 'lineage', 'causal_link', 'ordered', 'upstream_failure',
          'conflict', 'provider_scope', 'provider_fault', 'direct_exclusion')
ROWS = 1 << len(FIELDS)


def _policy(bits):
    incident, lineage, link, ordered, failed, conflict, scope, fault, excluded = bits
    shared = incident and not conflict
    return (shared and lineage and link and ordered and failed,
            shared and scope and fault and not excluded)


def _parse(raw):
    """Reject partial, reordered or divergent output, including unused rows."""
    require(raw.returncode == 0 and not raw.stderr, 'Lean attribution checker failed')
    lines = raw.stdout.decode('ascii').splitlines()
    require(len(lines) == ROWS + 1 and lines[0] == f'TW13 {VERSION}',
            f'Attribution requires the complete Lean {VERSION} table')
    table = []
    for i, line in enumerate(lines[1:]):
        pair = _policy(tuple(bool(i & (1 << j)) for j in range(len(FIELDS))))
        require(line == f'A {i} {str(pair[0]).lower()} {str(pair[1]).lower()}',
                f'Lean attribution rule disagreement at row {i}')
        table.append(pair)
    return tuple(table)


@lru_cache(maxsize=2)
def _tables(exe, toolstamp, proof_hash):
    # Both the trusted tool installation and the source identity affect the cache.
    raw = subprocess.run([exe, '-j1', '--run', str(PROOF)], cwd=PROOF.parent,
                         stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    require(sha256(PROOF.read_bytes()).hexdigest() == proof_hash,
            'Attribution proof changed while checking')
    return _parse(raw)


def check(facts, lean='auto'):
    """Return both permissions. An installed but failing checker always fails closed."""
    require(lean in ('auto', 'off', 'required'), 'Unknown attribution verification mode')
    require(type(facts) is dict and len(facts) == len(FIELDS)
            and all(type(k) is str and k in FIELDS and type(v) is bool
                    for k, v in facts.items()), 'Expected exactly nine Boolean attribution facts')
    bits = tuple(facts[k] for k in FIELDS)
    row = sum(1 << j for j, b in enumerate(bits) if b)
    pair = _policy(bits)
    exe = None if lean == 'off' else shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')
    require(exe or lean != 'required', 'Lean required for attribution guard')
    proof_hash = None
    if exe:
        try:
            tool = os.stat(exe)
            proof_hash = sha256(PROOF.read_bytes()).hexdigest()
            table = _tables(os.path.abspath(exe), (tool.st_mtime_ns, tool.st_size), proof_hash)
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as e:
            raise ValueError('Lean attribution verification unavailable') from e
        require(table[row] == pair, 'Lean attribution check failed')
    return dict(allow_upstream=pair[0], allow_cloud=pair[1], inputs=dict(zip(FIELDS, bits)),
                formal=bool(exe), version=VERSION if exe else None, row=row,
                checked_rows=ROWS if exe else 0, proof_sha256=proof_hash)
