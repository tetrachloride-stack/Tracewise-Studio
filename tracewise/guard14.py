"""Close report references and verify the final release policy on CPU.

The host interprets the report. Lean sees no incident text or file path from it.
The verification digest identifies the exact Lean-source bytes, not a claim
that a reported real-world fact is correct.
"""
from datetime import timedelta
from functools import lru_cache
from hashlib import sha256
import math
import os
from pathlib import Path
import re
import shutil
import subprocess

from . import gate, guard12, preview10, repair10
from .data import instant, require
from .playbooks import BOOKS


PROOF = Path(__file__).resolve().parents[1] / 'proof' / 'Evidence14.lean'
VERSION = '4.37.1'
FIELDS = ('closed', 'attributed', 'incident', 'confirmed', 'witnessed',
          'change', 'numeric_config', 'read_only', 'model_only', 'located',
          'location_grounded')
ROWS = 1 << len(FIELDS)


def _permit(bits):
    (closed, attributed, incident, confirmed, witnessed, change, numeric,
     read_only, model_only, located, grounded) = bits
    return (closed and read_only and not model_only
            and (not attributed or incident)
            and (not confirmed or (attributed and witnessed))
            and (not change or (confirmed and numeric))
            and (not located or grounded))


def _parse(raw):
    require(raw.returncode == 0 and not raw.stderr, 'Lean evidence verifier failed')
    lines = raw.stdout.decode('ascii').splitlines()
    require(len(lines) == ROWS+1 and lines[0] == 'TW14 '+VERSION, 'Unexpected Lean evidence table')
    result = []
    for i, line in enumerate(lines[1:]):
        expected = _permit(tuple(bool(i & (1 << j)) for j in range(len(FIELDS))))
        require(line == f'E {i} {str(expected).lower()}', 'Lean evidence policy disagreement')
        result.append(expected)
    return tuple(result)


@lru_cache(maxsize=2)
def _table(exe, toolstamp, digest):
    run = subprocess.run([exe, '-j1', '--run', str(PROOF)], cwd=PROOF.parent,
                         stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    require(sha256(PROOF.read_bytes()).hexdigest() == digest, 'Evidence proof changed during verification')
    return _parse(run)


def _string(s):
    return type(s) is str and bool(s.strip())


def _list(values):
    require(type(values) is list, 'Expected a list')
    return values


def _refs(values, by, mandatory=True):
    values = _list(values)
    require((not mandatory or bool(values)) and all(_string(k) and k in by for k in values),
            'Missing or unknown evidence reference')
    return set(values)


def _numeric(r, change, by, witness, cited):
    """Bind the proposed diff to its measured setting and exact snapshot.

    The upstream repair module has already validated the full source file. This
    step checks the retained preview without retrieving that file or applying it.
    """
    refs = _refs(change['refs'], by)
    unit = r['component']
    path = change['path']
    if (r['family'] != 'config' or r['confidence'] != 'high' or r['conflict'] or r['missing']
            or not refs <= cited or not repair10._path(path) or not path.endswith('.json')
            or not repair10._safe(unit)):
        return False
    snapshots = [by[k] for k in refs if by[k]['source'] == 'Runtime file snapshot']
    if len(snapshots) != 1:
        return False
    asset = snapshots[0]
    configs = []
    for key in refs & witness:
        parts = by[key]['detail'].split(' · ')
        if len(parts) >= 5 and parts[:2] == [unit, 'config']:
            configs.append((by[key], parts))
    if len(configs) != 1:
        return False
    event, parts = configs[0]
    key, wanted, current = (p.partition(' ')[2] for p in parts[2:5])
    if (parts[2:5] != ['setting '+key, 'expected '+wanted, 'actual '+current]
            or not repair10._safe(key) or wanted == current
            or not all(repair10._NUMBER.fullmatch(v) for v in (wanted, current))):
        return False
    repo, sep, saved = asset['detail'].partition(' / ')
    if (not sep or not repair10._path(repo)
            or not instant(r['at']) - timedelta(hours=2) <= instant(asset['at']) <= instant(event['at'])
            or saved != f'{path} · {unit} · {key} = {current}. Same run, before or at measurement.'):
        return False
    # Only a single-line JSON integer substitution, including identical spaces
    # around the number, is a supported preview. Other patch forms fail closed.
    diff = change['diff']
    if not _string(diff) or len(diff) > 2048:
        return False
    prefix = '--- a/'+path+'\n+++ b/'+path+'\n'
    if not diff.startswith(prefix):
        return False
    body = diff[len(prefix):]
    marker = '\n\\ No newline at end of file'
    if marker in body:
        if not body.endswith(marker+'\n') or body.count(marker) != 2 or marker+'\n+' not in body:
            return False
        body = body.replace(marker, '')
    lines = body.split('\n')
    if (len(lines) != 4 or lines[-1] or len(lines[1]) > 240
            or not re.fullmatch(r'@@ -([1-9][0-9]{0,5}) \+\1 @@', lines[0])):
        return False
    match = re.fullmatch(r'-([ \t]*(?:\{[ \t]*)?"' + re.escape(key) +
                         r'"[ \t]*:[ \t]*)' + current + r'([ \t]*(?:\}[ \t]*)?(?:,[ \t]*)?)', lines[1])
    return bool(match and lines[2] == '+' + match[1] + wanted + match[2])


def _facts(r):
    at = instant(r['at'])
    require(r['family'] == 'unknown' or r['family'] in BOOKS, 'Unknown cause label')
    by = {}
    for e in _list(r['evidence']):
        k = e['id']
        require(_string(k) and k not in by and _string(e['source']) and _string(e['detail'])
                and instant(e['at']) <= at, 'Invalid, duplicate or future evidence')
        by[k] = e
    cited = _refs(r['citations'], by)
    witness = _refs(r['witness_refs'], by, False)
    require(witness <= cited and all(by[k]['source'] == 'Execution record' for k in witness),
            'Witness must refer to a cited execution record')
    for name in ('trace', 'chain', 'hypotheses'):
        require(bool(_list(r[name])), 'Missing report section')
        for item in r[name]:
            _refs(item['refs'], by)
    for name in ('clear_refs', 'impact_refs'):
        _refs(r[name], by, False)
    for item in _list(r['dependency']['edges']) + _list(r.get('related', [])):
        _refs(item['refs'], by)
    if r.get('review_lead') is not None:
        _refs(r['review_lead']['refs'], by)
    for claim in _list(r.get('attribution_verification', {}).get('checks', [])):
        _refs(claim['refs'], by, False)
    extra = r['diagnosis14']
    require(type(extra) is dict and type(extra['model_only']) is bool, 'Missing model boundary')
    location = extra['location']
    require(location is None or _string(location), 'Invalid location')
    local_refs = _refs(extra['location_refs'], by, False)
    for entry in _list(extra['ranking']):
        _refs(entry['refs'], by)
        p = entry['probability']
        require(_string(entry['family']) and _string(entry['component']) and
                type(p) in (int, float) and 0 <= p <= 1 and math.isfinite(p),
                'Invalid candidate or probability')
    for entry in _list(extra['qwen']):
        _refs(entry['refs'], by)
    if r.get('version') == '1.4.0':
        def grounded(component, refs):
            return any(by[k]['source']=='Execution record' and
                       by[k]['detail'].startswith(component+' · ') for k in refs)
        require(bool(local_refs)==bool(location) and (not location or grounded(location, local_refs)),
                'Location does not match cited execution evidence')
        total=extra['unknown_probability']
        require(type(total) in (float,int) and 0<=total<=1, 'Invalid unresolved weight')
        for e in extra['ranking']:
            require(e['family'] in BOOKS and grounded(e['component'],e['refs']), 'Unsupported candidate')
            total+=e['probability']
        require(abs(total-1)<1e-7,'Weights do not sum to one')
        if r['family']!='unknown':
            require(extra['ranking'] and extra['ranking'][0]['component']==r['component'] and
                    extra['ranking'][0]['family']==r['family'] and
                    grounded(r['component'],cited.intersection(extra['ranking'][0]['refs'])), 'Unbound winner')
        for e in extra['qwen']:
            require(e['family'] in (*BOOKS,'unknown') and type(e['accepted']) is bool and
                    all(by[k]['source']=='Execution record' for k in e['refs']), 'Invalid model citation')
    a = r['approval']
    change = a.get('change')
    numeric = change is not None and _numeric(r, change, by, witness, cited)
    readonly = (a['applied'] is False and a['executable'] is False and
                r['trace'][-1]['action'] == 'Stop for human review')
    # Recompute the earlier policies from current report fields. Never trust
    # prior success markers supplied inside the report.
    gate.check(r, 'off')
    preview10.check(r, 'off')
    guard12.check(r, 'off')
    return (True, r['family'] != 'unknown', r['verdict'] == 'incident',
            r['cause_status'] == 'confirmed', bool(witness), change is not None,
            numeric, readonly, extra['model_only'], location is not None, bool(local_refs))


def check(report, lean='auto'):
    """Verify the final package, including model references, before export."""
    require(lean in ('required', 'auto', 'off'), 'Unknown evidence verification mode')
    try:
        bits = _facts(report)
    except (KeyError, TypeError, AttributeError, IndexError, OverflowError) as exc:
        raise ValueError('Malformed final report') from exc
    require(all(type(b) is bool for b in bits) and _permit(bits), 'Final evidence policy rejected report')
    row = sum(int(b) << n for n, b in enumerate(bits))
    exe = None if lean == 'off' else shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')
    require(exe or lean != 'required', 'Lean required for final evidence check')
    digest = None
    if exe:
        try:
            st = os.stat(exe)
            digest = sha256(PROOF.read_bytes()).hexdigest()
            table = _table(os.path.abspath(exe), (st.st_mtime_ns, st.st_size), digest)
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
            raise ValueError('Lean evidence verification unavailable') from exc
        require(table[row], 'Lean rejected the final report')
    return dict(formal=bool(exe), version=VERSION if exe else None, checked_rows=ROWS if exe else 0,
                inputs=dict(zip(FIELDS, bits)), row=row, digest=digest, proof_sha256=digest)
