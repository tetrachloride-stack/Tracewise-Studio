"""Bounded, side-effect-free counterfactuals for ordered shipment batches.

Only the fixed evaluator runs. No executable source, file path or arbitrary
expression can be specified by an incident. The report contains no raw rows.
"""
from fractions import Fraction
from functools import lru_cache
from itertools import permutations
import os
from pathlib import Path
import re
import shutil
import subprocess

PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'Replay11.lean'
FACTORS = ('input', 'filter', 'cap')
FLAGS = ('current_input', 'exact_ids', 'observed_ids', 'improves', 'controls', 'review_only')
IDENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}')
LIMIT = 5000


class EvidenceGap(ValueError):
    """Only static, non-sensitive messages may leave the input validator."""


def _require(ok, message):
    if not ok:
        raise EvidenceGap(message)


def _fields(x, required, optional=()):
    _require(type(x) is dict and set(required) <= x.keys() <= set(required) | set(optional),
             'Provide complete snapshots and supported fields only.')


def _ident(x):
    _require(type(x) is str and IDENT.fullmatch(x), 'Use bounded row keys and region labels.')
    return x


def _set(values, limit=LIMIT):
    _require(type(values) is list and len(values) <= limit, 'Provide a bounded list of identities.')
    result = frozenset(_ident(s) for s in values)
    _require(len(result) == len(values), 'Ambiguous repeated identity in a reference set.')
    return result


def _rows(records):
    _require(type(records) is list and len(records) <= LIMIT, 'Provide a bounded, ordered row snapshot.')
    result = []
    for row in records:
        _fields(row, ('id', 'region'))
        result.append((_ident(row['id']), _ident(row['region'])))
    _require(len({r[0] for r in result}) == len(result), 'Duplicate row identities cannot be replayed safely.')
    return tuple(result)


def _run(rows, allowed, cap):
    # Preserve producer order when imposing the cap. Compare membership by ID.
    return frozenset([k for k, region in rows if region in allowed][:cap])


def _snapshot(raw):
    _fields(raw, ('rows','allow','cap','observed'), ('observed_ids',))
    rows = _rows(raw['rows'])
    allowed = _set(raw['allow'], 256)
    cap = raw['cap']
    _require(type(cap) is int and 0 <= cap <= 10**9, 'Invalid row cap.')
    _require(type(raw['observed']) is int and 0 <= raw['observed'] <= LIMIT,
             'An observed output count is required for both periods.')
    output = _run(rows, allowed, cap)
    _require(len(output) == raw['observed'], 'The evaluator cannot reproduce an observed count.')
    if 'observed_ids' in raw:
        _require(output == _set(raw['observed_ids']), 'Observed and replayed output identities disagree.')
    return rows, allowed, cap


def _read(spec):
    _fields(spec, ('old','new','expected_ids'), ('controls',))
    old, new = _snapshot(spec['old']), _snapshot(spec['new'])
    pinned = all('observed_ids' in spec[x] for x in ('old', 'new'))
    target = _set(spec['expected_ids'])
    references = spec.get('controls', [])
    _require(type(references) is list and len(references) <= 8, 'Use at most eight control batches.')
    controls = []
    seen = {k for k,_ in old[0] + new[0]} | set(target)
    positive = negative = False
    for ref in references:
        _fields(ref, ('rows','expected_ids'))
        rows = _rows(ref['rows'])
        expected = _set(ref['expected_ids'])
        keys = {k for k,_ in rows}
        _require(keys and not seen.intersection(keys) and expected <= keys,
                 'Control rows must be independent, nonempty and cover their expected identities.')
        seen.update(keys)
        positive |= bool(expected)
        negative |= bool(keys - expected)
        controls.append((rows, expected))
    return old, new, pinned, target, controls, positive and negative


def _marginals(counts):
    # For each permutation, start with old versions. Substitute new versions
    # one at a time. A decline is a positive loss, a recovery a negative loss.
    result = [[], [], []]
    for order in permutations(range(3)):
        mask = 0
        for j in order:
            after = mask | (1 << j)
            result[j].append(counts[mask] - counts[after])
            mask = after
    return result


@lru_cache(maxsize=2)
def _formal(exe, binary_mtime, proof_mtime):
    proc = subprocess.run([exe, '-j1', '--run', str(PROOF)], cwd=PROOF.parent,
                          capture_output=True, stdin=subprocess.DEVNULL, timeout=90,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    lines = proc.stdout.decode('ascii').splitlines()
    if proc.returncode or proc.stderr or len(lines) != 73 or not lines[0].startswith('TR11 '):
        raise RuntimeError('Replay proof failed or returned malformed output.')
    basis = []
    for i in range(8):
        vector = tuple(int(j == i) for j in range(8))
        expected = tuple(map(sum, _marginals(vector)))
        row = tuple(map(int, lines[i+1].split()))
        if row != (i, *expected):
            raise RuntimeError('Lean disagrees with a Shapley coefficient.')
        basis.append(row[1:])
    checks = []
    for i in range(64):
        valid = all(bool(i & (1<<j)) for j in range(6))
        if lines[i+9] != f'{i} {str(valid).lower()}':
            raise RuntimeError('Lean disagrees with the trial acceptance policy.')
        checks.append(lines[i+9].endswith('true'))
    return lines[0].split()[1], tuple(basis), tuple(checks)


def _verify(mode, counts, numerators):
    if sum(numerators) != 6 * (counts[0] - counts[7]):
        raise RuntimeError('Loss accounting failed.')
    exe = shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean') if mode != 'off' else None
    if not exe:
        if mode == 'required':
            raise RuntimeError('Lean 4 is required for replay verification.')
        return dict(formal=False, version=None, conservation=True, mode='python'), None
    version, basis, table = _formal(os.path.abspath(exe), os.stat(exe).st_mtime_ns, PROOF.stat().st_mtime_ns)
    for j in range(3):
        if sum(coeff[j] * counts[i] for i, coeff in enumerate(basis)) != numerators[j]:
            raise RuntimeError('Lean and Python cross-check failed for the supplied replay.')
    return dict(formal=True, version=version, conservation=True, mode='basis_and_gate',
                basis_vectors=8, gate_patterns=64), table


def _names(mask):
    return [k for i,k in enumerate(FACTORS) if mask & (1<<i)]


def _evaluate(obs):
    old, new, pinned, target, controls, sensitive = obs
    # rows, filter and cap have independent selector bits. Index 7 is actual.
    combos = [tuple((new if mask & (1<<i) else old)[i] for i in range(3)) for mask in range(8)]
    outputs = [_run(*cfg) for cfg in combos]
    current = outputs[7]
    counts = list(map(len, outputs))
    cells = [dict(mask=i, count=n, current=_names(i), missing=len(target-outputs[i]),
                  unexpected=len(outputs[i]-target)) for i,n in enumerate(counts)]
    diffs = _marginals(counts)
    shares = []
    for name, samples in zip(FACTORS,diffs):
        amount = Fraction(sum(samples), 6)
        shares.append(dict(factor=name, loss=float(amount), exact=str(amount), numerator=sum(samples),
                           denominator=6, min=min(samples), max=max(samples),
                           order_sensitive=len(set(samples)) > 1, reverses=min(samples)<0<max(samples)))
    # Signed mixed differences in loss, relative to the all-old corner.
    surplus = {0:0}
    interactions = []
    for mask in range(1,8):
        s = counts[0] - counts[mask] - sum(v for k,v in surplus.items() if (k & mask) == k)
        surplus[mask] = s
        if mask.bit_count() >= 2:
            interactions.append(dict(factors=_names(mask), loss=s))
    return combos, outputs, current, counts, cells, shares, interactions


def _assess(obs, lean):
    old, new, pinned, target, controls, sensitive = obs
    combos, outputs, current, counts, cells, shares, interactions = _evaluate(obs)
    verification, table = _verify(lean, counts, [s['numerator'] for s in shares])
    changed = sum(1<<i for i in range(3) if old[i]!=new[i])
    missing = []
    if not pinned:
        missing.append('Supply both observed ID sets before proposing a correction.')
    if not sensitive:
        missing.append('Provide independent controls covering allowed and excluded rows.')

    def regress(cfg):
        return sum(_run(rows,cfg[1],cfg[2]) != goal for rows,goal in controls)

    healthy = regress(new) == 0
    if not healthy:
        missing.append('Current settings fail a control. Reconcile control drift before selecting a change.')
    trials = []
    for n in sorted(range(1,8), key=lambda x:(x.bit_count(),x)):
        if n & changed != n:
            continue
        mask = 7 ^ n
        output = outputs[mask]
        regressed = regress(combos[mask])
        exact = output == target
        improves = len(output ^ target) < len(current ^ target)
        bits = (bool(mask & 1), exact, pinned, improves, sensitive and healthy and not regressed, True)
        index = sum(int(v)<<i for i,v in enumerate(bits))
        passed = table[index] if table is not None else all(bits)
        trials.append(dict(mask=mask, restore=_names(n), count=len(output), recovered=len(output)-len(current),
                           recovered_keys=len((target-current)&output), lost_keys=len((current&target)-output),
                           missing=len(target-output),unexpected=len(output-target), matches_target=exact,
                           controls_failed=regressed, tests=dict(zip(FLAGS,bits)), passed=passed,
                           blockers=[name for name,value in zip(FLAGS,bits) if not value]))
    passing = [t for t in trials if t['passed']]
    minimum = min((len(t['restore']) for t in passing), default=None)
    smallest = [t for t in passing if len(t['restore'])==minimum]
    best = dict(smallest[0]) if len(smallest)==1 else None
    if len(smallest)>1:
        missing.append('Several equally small corrections passed. Request an operator decision.')
    loss = counts[0]-counts[7]
    summary = f'Observed {counts[0]} then {counts[7]} rows. The approved current output contains {len(target)}.'
    if best:
        units = 'control batch' if len(controls) == 1 else 'control batches'
        summary += (' Restoring '+ ' and '.join(best['restore']) + ' in simulation matches all approved IDs'
                    + f' and preserves {len(controls)} {units}. Review only.')
    elif target == current:
        summary += ' The current output already matches the approved IDs. No correction needed.'
    else:
        summary += ' No unique correction cleared all checks. Hold changes.'
    return dict(status='verified', summary=summary, scope='ordered_region_filter_then_cap',
                baseline=counts[0], current=counts[7], loss=loss, expected=len(target),
                observed_ids_verified=pinned, factors=list(FACTORS), changed=_names(changed),
                cells=cells, matrix=[[counts[4],counts[6]],[counts[5],counts[7]]],
                matrix_prior_cap=[[counts[0],counts[2]],[counts[1],counts[3]]],
                contributions=shares, contributors=[s['factor'] for s in shares if s['numerator']>0],
                interactions=interactions, trials=trials, best=best, controls=len(controls),
                verification=verification, missing=missing, applied=False, executable=False)


def replay(spec, lean='auto'):
    """Return a calibrated simulation or an explicit abstention. No external I/O apart from Lean."""
    if lean not in ('required','auto','off'):
        raise ValueError('Unsupported proof mode.')
    try:
        obs = _read(spec)
    except EvidenceGap as e:
        return dict(status='inconclusive', summary='Replay withheld. '+str(e), missing=[str(e)],
                    best=None, factors=[], cells=[], contributions=[], contributors=[], interactions=[],
                    trials=[], verification=dict(formal=False, version=None, conservation=False),
                    applied=False, executable=False)
    return _assess(obs, lean)


def demo_spec():
    """Two independently measured outputs, an approved target and an unaffected control."""
    def example(regions, allow, cap, observed):
        rows = [dict(id='row-'+str(i+1),region=v) for i,v in enumerate(regions)]
        return dict(rows=rows, allow=allow, cap=cap, observed=observed,
                    observed_ids=['row-'+str(i+1) for i in range(observed)])
    return dict(old=example(['East']*22+['West']*10,['East','West'],32,32),
                new=example(['East']*18+['West']*8+['Hold']*6,['East'],16,16),
                expected_ids=['row-'+str(i+1) for i in range(26)],
                controls=[dict(rows=[dict(id='negative',region='Hold'),dict(id='positive',region='East')],
                               expected_ids=['positive'])])
