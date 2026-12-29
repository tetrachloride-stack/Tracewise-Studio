"""Check candidate provenance and the human review boundary before export.

Lean receives only a fixed program. The host interprets report data and checks
every row of the resulting table against a separate Python predicate.
"""
from functools import lru_cache
from hashlib import sha256
import math
import os
from pathlib import Path
import re
import shutil
import subprocess

from . import guard14
from .data import instant, require
from .playbooks import BOOKS


PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'Evidence15.lean'
VERSION = '4.37.1'
SOURCES = frozenset(('structured', 'parser13', 'parser14', 'semantic', 'graph',
                     'qwen', 'pointer', 'comparison'))
FIELDS = ('closed', 'cutoff_matches', 'calibration_valid', 'consistent', 'grounded',
          'independent', 'model_used', 'model_bound', 'attributed', 'winner_bound', 'read_only')
ROWS = 1 << len(FIELDS)


def _permit(bits):
    (closed, cutoff, calibration, consistent, grounded, independent,
     model_used, model_bound, attributed, winner_bound, read_only) = bits
    return (closed and cutoff and calibration and consistent and grounded
            and independent and read_only
            and (not model_used or model_bound)
            and (not attributed or winner_bound))


def _parse(raw):
    require(raw.returncode == 0 and not raw.stderr, 'Lean 1.5 evidence verifier failed')
    lines = raw.stdout.decode('ascii').splitlines()
    require(len(lines) == ROWS + 1 and lines[0] == f'TW15 {VERSION}',
            f'Expected complete 1.5 evidence table from Lean {VERSION}')
    result = []
    for i, line in enumerate(lines[1:]):
        bits = tuple(bool(i & (1 << j)) for j in range(len(FIELDS)))
        require(line == f'E {i} {str(_permit(bits)).lower()}',
                f'Lean 1.5 evidence disagreement at row {i}')
        result.append(line.endswith(' true'))
    return tuple(result)


@lru_cache(maxsize=2)
def _table(exe, toolstamp, digest):
    raw = subprocess.run([exe, '-j1', '--run', str(PROOF)], cwd=PROOF.parent,
                         stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    require(sha256(PROOF.read_bytes()).hexdigest() == digest,
            '1.5 evidence proof changed during verification')
    return _parse(raw)


def _finite(n):
    return type(n) in (int, float) and math.isfinite(n)


def _projection(rows, keys):
    return [tuple(row[key] for key in keys) for row in rows]


def _facts(r, prior):
    d = r['diagnosis15']
    ui = r['diagnosis14']
    by = {e['id']: e for e in r['evidence']}

    def execution(component, refs):
        # The display format is fixed by triage.diagnose. Graph and context
        # records may accompany a claim, but cannot satisfy this requirement.
        require(guard14._string(component), 'Missing evidence component')
        return {k for k in refs if by[k]['source'] == 'Execution record'
                and by[k]['detail'].startswith(component + ' · ')}

    for item in guard14._list(d['retrieval']):
        guard14._refs(item['refs'], by)
        require(guard14._string(item['purpose']), 'Missing retrieval purpose')
    grounded = True
    for item in guard14._list(d['symptoms']):
        refs = guard14._refs(item['refs'], by)
        grounded &= bool(execution(item['component'], refs))
    for item in guard14._list(ui.get('observations', [])):
        refs = guard14._refs([item['ref']], by)
        grounded &= bool(execution(item['component'], refs))
    for item in guard14._list(d.get('facts', [])) + guard14._list(d.get('observations', [])):
        ref = item['ref']
        refs = guard14._refs([ref], by)
        grounded &= bool(execution(item['component'], refs))
        observed = instant(item['observed_at'])
        require(observed == instant(by[ref]['at']) and
                (item.get('onset_at') is None or instant(item['onset_at']) <= observed),
                'Observation interval disagrees with evidence')

    calibration = d['calibration']
    p, digest = calibration['probability'], calibration['model_sha256']
    calibrated = (_finite(p) and 0 <= p <= 1 and type(digest) is str
                  and re.fullmatch('[0-9a-f]{64}', digest) is not None)

    candidates = guard14._list(d['candidates'])
    votes = guard14._list(d['model_votes'])
    # The previous guard checks normalization, unknown mass and the UI winner.
    # Bind those checks to the exact candidates and votes used for diagnosis.
    fields = ('family', 'component', 'refs', 'probability')
    vote_fields = ('family', 'refs', 'accepted')
    consistent = (_projection(candidates, fields) == _projection(ui['ranking'], fields)
                  and _projection(votes, vote_fields) == _projection(ui['qwen'], vote_fields)
                  and all(x.get('role') == y.get('role') for x, y in zip(votes, ui['qwen'])))

    independent = True
    model_claims = []
    winner_bound = False
    seen = set()
    for index, candidate in enumerate(candidates):
        family, component = candidate['family'], candidate['component']
        refs = guard14._refs(candidate['refs'], by)
        support = execution(component, refs)
        grounded &= bool(support)
        weight = candidate['probability']
        require(family in BOOKS and _finite(weight) and 0 <= weight <= 1
                and _finite(candidate['score']), 'Invalid candidate or score')
        require((family, component) not in seen, 'Repeated candidate')
        seen.add((family, component))
        if index:
            previous = candidates[index - 1]
            require(previous['score'] >= candidate['score'] and previous['probability'] >= weight,
                    'Out-of-order candidate ranking')
        sources = guard14._list(candidate['sources'])
        require(sources and all(type(s) is str and s in SOURCES for s in sources)
                and len(set(sources)) == len(sources), 'Invalid candidate sources')
        independent &= bool(set(sources) - {'qwen'})
        if 'qwen' in sources:
            model_claims.append((family, support))
        if index == 0:
            winner_bound = (family == r['family'] and component == r['component']
                            and not candidate.get('history_only', False)
                            and bool(support.intersection(r['citations'])))

    accepted = []
    for vote in votes:
        refs = guard14._refs(vote['refs'], by)
        family = vote['family']
        require(type(vote['accepted']) is bool and (family in BOOKS or family == 'unknown')
                and vote.get('role') in (None, 'cause', 'effect', 'context')
                and all(by[k]['source'] == 'Execution record' for k in refs),
                'Invalid model vote')
        if vote['accepted']:
            accepted.append((family, refs))
    if r.get('qwen') is not None:
        q = r['qwen']
        refs = guard14._refs(q['refs'], by, mandatory=False)
        require(refs == {k for vote in votes for k in vote['refs']}
                and all(vote.get('role') == q.get('role') for vote in votes),
                'Model summary does not match recorded votes')

    # Check both directions. A rejected vote cannot be reintroduced as a
    # source. An accepted vote cannot be attached to a different component.
    model_used = bool(accepted or model_claims)
    model_bound = (model_used
                   and all(any(f == g and refs <= support for g, support in model_claims)
                           for f, refs in accepted)
                   and all(any(f == g and refs <= support for f, refs in accepted)
                           for g, support in model_claims))

    # All reference lookups above are mandatory and raise on an unknown ID.
    return (prior['inputs']['closed'], d['cutoff'] == r['at'], calibrated, consistent,
            grounded, independent, model_used, model_bound, r['family'] != 'unknown',
            winner_bound, prior['inputs']['read_only'])


def check(r, lean='auto'):
    """Check a complete 1.5 report without modifying it or trusting old certificates."""
    require(lean in ('off', 'auto', 'required'), 'Unknown evidence verification mode')
    require(type(r) is dict and r.get('version') == '1.5.0', 'Expected a Tracewise 1.5 report')
    # The 1.4 checker activates its strict UI and probability checks by version.
    # Use a shallow copy so the caller's report and version remain untouched.
    prior = guard14.check(dict(r, version='1.4.0'), lean)
    try:
        bits = _facts(r, prior)
    except (KeyError, TypeError, AttributeError, IndexError, OverflowError) as exc:
        raise ValueError('Malformed 1.5 diagnosis') from exc
    require(all(type(b) is bool for b in bits) and _permit(bits),
            '1.5 evidence policy rejected report')
    row = sum(int(b) << j for j, b in enumerate(bits))
    exe = None if lean == 'off' else shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')
    require(bool(exe) == prior['formal'] and (exe or lean != 'required'),
            'Inconsistent Lean availability during 1.5 evidence check')
    digest = None
    if exe:
        try:
            st = os.stat(exe)
            digest = sha256(PROOF.read_bytes()).hexdigest()
            table = _table(os.path.abspath(exe), (st.st_mtime_ns, st.st_size), digest)
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
            raise ValueError('Lean 1.5 evidence verification unavailable') from exc
        require(table[row], 'Lean rejected the 1.5 report')
    return dict(formal=bool(exe), version=VERSION if exe else None, checked_rows=ROWS if exe else 0,
                inputs=dict(zip(FIELDS, bits)), row=row, digest=digest, proof_sha256=digest,
                prior=prior)
