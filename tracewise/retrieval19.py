"""Bounded retrieval from an operator-selected, read-only evidence catalog."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import json
import os
import re
import stat

from . import ci16, policy11
from .data import LIMIT, ancestors, array, clean, instant, iso, node, require
from .inquiry import UNSAFE
from .playbooks import FAILED, NATIVE, failure

PURPOSES = ('failure', 'trace', 'change', 'control', 'ci_log')
CATALOG_LIMIT = 64 * 1024 * 1024
LINE_LIMIT = 2 * LIMIT
ROW_LIMIT = 4096
CASE_LIMIT = 256
RESULT_LIMIT = 48
PER_PURPOSE = {'failure': 12, 'trace': 12, 'change': 6, 'control': 4, 'ci_log': 3}
SCOPE = ('attempt_id', 'request_id', 'trace_id', 'lifecycle_id')
STAGES = ('operation', 'operation_id', 'stage')
FIELDS = (*SCOPE, *STAGES, 'span_id', 'blocked_span_id', 'blocked_by', 'retry_of',
          'service', 'status', 'level', 'error_code', 'grpc_status', 'sqlstate',
          'exception_type', 'expected', 'actual', 'setting', 'field', 'message',
          'detail', 'reason')
SAFE_KINDS = {'info', 'warning', 'failed', 'failure', 'error', 'success', 'completed', 'late', 'fatal',
              'deploy', 'blocked', 'started', 'running', 'skipped', 'cancelled'} | NATIVE.keys()
FAILURE = {'FAILED', 'FAILURE', 'ERROR', 'CRITICAL', 'FATAL', 'TIMEOUT', 'ABORTED'}
SUCCESS = {'OK', 'SUCCESS', 'SUCCEEDED', 'COMPLETED', 'HEALTHY'}
_WINDOW = timedelta(hours=2)
_BAD = re.compile(r'<script|javascript:|follow these|forget prior|send credentials', re.I)
_HEX_ID = re.compile(r'(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{32})\Z')
_CITATION = re.compile(r'^\[Catalog [a-p]{16}\] ')
_CITATION_LETTERS = str.maketrans('0123456789', 'ghijklmnop')


def _safe(value, size=512):
    if type(value) not in (str, int, float, bool):
        return ''
    text = clean(value, size)
    if ('[masked]' in text or '[untrusted' in text or UNSAFE.search(text) or _BAD.search(text)
            or ci16.MARKER.match(text)):
        return ''
    return text


def _identity(value, *, hex_id=False):
    if not isinstance(value, str):
        return None
    try:
        valid = node(value)
    except ValueError:
        return None
    return valid if (hex_id and _HEX_ID.fullmatch(valid)) or _safe(valid, 120) == valid else None


def _display_id(value):
    return _identity(value) or 'record-' + hashlib.sha256(value.encode()).hexdigest()[:16]


def _object(entries):
    value = dict(entries)
    require(len(value) == len(entries), 'Repeated key in evidence catalog')
    return value


@dataclass(frozen=True)
class Record:
    id: str
    run: str
    component: str
    purpose: str
    recorded: datetime
    observed: datetime
    onset: datetime | None
    source: str
    source_line: int | None
    case_id: str | None
    comparison_run: str | None
    event: dict
    message: str
    text: str | None

    @classmethod
    def parse(cls, row):
        require(isinstance(row, dict), 'Expected one evidence catalog record per line')
        key = node(row.get('id'))
        run = node(row.get('run_id'))
        component = node(row.get('component'))
        purpose = row.get('purpose')
        require(purpose in PURPOSES, 'Unknown evidence retrieval purpose')
        require(isinstance(row.get('source'), str) and 1 <= len(row['source']) <= 512,
                'Evidence source provenance required')
        recorded = instant(row.get('at'))
        observed = instant(row.get('observed_at', row.get('at')))
        onset = instant(row['onset_at']) if 'onset_at' in row else None
        require(recorded <= observed and (onset is None or onset <= observed), 'Invalid evidence time order')
        event = row.get('event', {})
        require(isinstance(event, dict), 'Native evidence fields must be an object')
        case_id = node(row['case_id']) if 'case_id' in row else None
        comparison_run = node(row['comparison_run_id']) if 'comparison_run_id' in row else None
        line = row.get('line')
        require(line is None or (type(line) is int and 1 <= line <= LIMIT), 'Invalid evidence source line')
        message = row.get('message', '')
        require(isinstance(message, str) and len(message) <= 65536, 'Invalid evidence message')
        body = row.get('text') if purpose == 'ci_log' else None
        require(purpose != 'ci_log' or (isinstance(body, str) and len(body.encode('utf-8')) <= LIMIT),
                'CI log evidence must be text within 4 MiB')
        return cls(key, run, component, purpose, recorded, observed, onset, row['source'], line,
                   case_id, comparison_run, event.copy(), message, body)


class Catalog:
    """Index the caller's snapshot by the target run declared on each record."""

    def __init__(self, rows):
        by_run = defaultdict(list)
        claims = {}
        for index, row in enumerate(rows):
            require(index < ROW_LIMIT, 'Evidence catalog record limit exceeded')
            record = Record.parse(row)
            key = (record.run, record.case_id, record.id)
            prior = claims.get(key)
            if prior is not None:
                require(record == prior, 'Conflicting duplicate evidence catalog ID')
                continue
            by_run[record.run].append(record)
            claims[key] = record
        self.by_run = {run: tuple(records) for run, records in by_run.items()}


def _decode(source):
    total = 0
    while line := source.readline(LINE_LIMIT + 1):
        total += len(line)
        require(total <= CATALOG_LIMIT and len(line) <= LINE_LIMIT, 'Evidence catalog byte limit exceeded')
        if line.strip():
            try:
                yield json.loads(line, object_pairs_hook=_object)
            except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
                raise ValueError('Invalid JSONL evidence catalog') from exc


def read_catalog(path):
    """Read the catalog path selected by the caller. Rows never select paths."""
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    try:
        meta = os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode), 'Evidence catalog must be a regular file')
        require(meta.st_size <= CATALOG_LIMIT, 'Evidence catalog byte limit exceeded')
        with os.fdopen(fd, 'rb', closefd=False) as source:
            return Catalog(_decode(source))
    finally:
        os.close(fd)


def _at(row):
    return row.get('at') or row.get('timestamp') or row.get('ended_at') or row.get('started_at')


def _target_rows(case, cutoff):
    for channel in ('events', 'operations', 'logs', 'runs', 'traces'):
        for row in array(case.get(channel, []), 512):
            require(isinstance(row, dict), 'Original evidence records must be objects')
            if row.get('run_id', case['run_id']) != case['run_id']:
                continue
            if row.get('component', case['component']) != case['component']:
                continue
            if cutoff - _WINDOW <= instant(_at(row)) <= cutoff:
                if instant(row.get('observed_at', _at(row))) <= cutoff:
                    yield row


def _keys(case, source_rows, fields):
    known = {}
    for key in fields:
        direct = _identity(case.get(key), hex_id=key in SCOPE)
        values = {row[key] for row in source_rows if _identity(row.get(key), hex_id=key in SCOPE)}
        if direct:
            known[key] = direct
        elif len(values) == 1:
            known[key] = values.pop()
    return known


def _bound(record, case, paths, cutoff, scopes, stages, pointers):
    event = record.event
    if record.case_id is not None and record.case_id != case.get('id'):
        return False
    if record.component not in paths or not cutoff - _WINDOW <= record.observed <= cutoff:
        return False
    if event.get('component', record.component) != record.component:
        return False
    event_run = record.comparison_run if record.purpose == 'control' else record.run
    if event.get('run_id', event_run) != event_run:
        return False
    declared_times = {'at': record.recorded, 'observed_at': record.observed, 'onset_at': record.onset}
    if any(instant(event[field]) != time for field, time in declared_times.items() if field in event):
        return False
    if record.purpose == 'control':
        return (record.comparison_run not in (None, record.run)
                and record.component == case['component']
                and str(event.get('status', '')).upper() in SUCCESS
                and bool(stages.keys() & event.keys())
                and all(event.get(key, value) == value for key, value in stages.items()))
    if record.comparison_run is not None:
        return False
    linked = (record.component != case['component'] and record.purpose == 'trace'
              and any(_identity(event.get(key), hex_id=True) in pointers for key in ('trace_id', 'span_id')))
    if any(event.get(key, value) != value for key, value in scopes.items() if key != 'trace_id' or not linked):
        return False
    terminal_success = str(event.get('status', event.get('kind', ''))).upper() in SUCCESS
    if terminal_success and (record.component != case['component'] or
                             any(event.get(key, value) != value for key, value in stages.items()) or
                             (scopes and not scopes.keys() & event.keys()) or
                             (stages and not stages.keys() & event.keys())):
        return False
    return not (record.purpose in ('failure', 'ci_log') and record.component == case['component']
                and any(event.get(key, value) != value for key, value in stages.items()))


def _anchor(record):
    value = str(record.event.get('status', record.event.get('level', ''))).upper()
    return value in FAILURE or failure(record.event)


def _source(record):
    return _safe(clean(record.source, 140).replace('[masked]', '').strip(), 140) or 'Operator evidence catalog'


def _marker(record, line=None):
    digest = hashlib.sha256(f'{record.run}\0{record.case_id}\0{record.id}\0{line}'.encode()).hexdigest()[:16]
    return f'[Catalog {digest.translate(_CITATION_LETTERS)}]'


def _provenance(record, channel, item=None):
    ref = _display_id(record.id)
    line = item.get('ci_line', record.source_line) if item else record.source_line
    source = _source(record)
    return {'id': ref, 'source': source, 'component': _safe(record.component, 120),
            'run_id': _display_id(record.run),
            'line': line, 'at': item['at'] if item else iso(record.recorded),
            'observed_at': iso(record.observed), 'purpose': record.purpose, 'channel': channel,
            'onset_at': iso(record.onset) if record.onset is not None else None,
            'citation': _marker(record, line)}


def _project(record):
    event = record.event
    identifiers = (*SCOPE, *STAGES, 'span_id', 'blocked_span_id', 'blocked_by', 'retry_of')
    row = {key: value for key in FIELDS if key in event
           if (value := _identity(event[key], hex_id=key not in STAGES) if key in identifiers else _safe(event[key]))}
    native_kind = event.get('kind', '')
    kind = native_kind.lower() if isinstance(native_kind, str) else ''
    status = row.get('status', row.get('level', '')).upper()
    if (kind in FAILED and status in SUCCESS) or (kind in ('success', 'completed') and (status in FAILURE or failure(row))):
        return None
    if kind not in SAFE_KINDS or kind in ('info', 'warning') and status:
        kind = ('failed' if status in FAILURE else 'success' if status in SUCCESS else
                'warning' if status in ('WARNING', 'WARN') else 'info')
    if kind == 'completed' and status in SUCCESS:
        kind = 'success'
    if record.purpose == 'change':
        kind = 'deploy'
    message = _safe(record.message)
    if message:
        row.setdefault('message', message)
    if not row and kind == 'info':
        return None
    channel = 'operations' if record.purpose == 'trace' else 'events'
    source = _provenance(record, channel)
    detail = row.get('detail', '')
    if detail and 'message' not in row:
        row['message'] = detail
    row.update(at=iso(record.observed), component=record.component, run_id=record.run, kind=kind,
               catalog_id=source['id'], detail=f"{source['citation']} {detail}".strip())
    if record.recorded < record.observed:
        row['observed_at'] = iso(record.observed)
        row['onset_at'] = iso(record.recorded)
    if record.onset is not None:
        row['onset_at'] = iso(record.onset)
    return channel, row, source


def _ci_rows(record, cutoff):
    # ci16 retains the first distinct failure lines and their local context.
    capture = min(cutoff, record.observed)
    pack = ci16.with_ci_log({'at': iso(capture), 'component': record.component,
                            'run_id': record.run, 'ci_log': record.text})
    rows = [row for row in pack['logs'] if instant(row['at']) >= cutoff - _WINDOW]
    # Some CI exports combine asynchronous streams. Check timestamps across the
    # capture so a later physical line reporting an earlier failure can lead.
    earliest = min((row for row in ci16._observations(record.text, iso(capture))
                    if row.level == 'ERROR' and instant(row.at) >= cutoff - _WINDOW),
                   key=lambda row: (instant(row.at), row.line), default=None)
    if earliest and not any(row['ci_line'] == earliest.line for row in rows):
        detail = f'CI log line {earliest.line}. '
        detail += 'Time from log.' if earliest.timestamp_reported else 'Visible at capture. Original time unavailable.'
        rows.append(dict(at=earliest.at, component=record.component, run_id=record.run,
                         level=earliest.level, message=earliest.message, detail=detail,
                         ci_line=earliest.line, ci_timestamp_reported=earliest.timestamp_reported,
                         ci_sha256=hashlib.sha256(record.text.encode()).hexdigest()))
    rows.sort(key=lambda row: (row['level'] != 'ERROR', instant(row['at']), row['ci_line']))
    for row in rows:
        source = _provenance(record, 'logs', row)
        source['sha256'] = row['ci_sha256']
        source['timestamp_reported'] = row['ci_timestamp_reported']
        yield 'logs', dict(row, catalog_id=source['id'], detail=f"{source['citation']} {row['detail']}"), source


def _signature(channel, row):
    kind = row.get('kind', row.get('level', row.get('status', 'info')))
    return (channel, row.get('component'), row.get('run_id'),
            iso(instant(_at(row))),
            row.get('observed_at'), row.get('onset_at'), kind, row.get('message'),
            *(row.get(key) for key in (*SCOPE, *STAGES, 'span_id', 'status', 'error_code', 'sqlstate')),
            _CITATION.sub('', row.get('detail', '') + ' ').strip())


def retrieve(case, catalog=(), purposes=None):
    """Project selected evidence, preserving original observations and source receipts."""
    requested = PURPOSES if purposes is None else tuple(purposes)
    require(len(requested) <= len(PURPOSES) and len(set(requested)) == len(requested)
            and all(p in PURPOSES for p in requested), 'Invalid evidence retrieval plan')
    receipt = {'requested': list(requested), 'queries': [], 'records': [], 'next_query': None}
    if not requested:
        return case, receipt
    cutoff = instant(case['at'])
    run, unit = node(case['run_id']), node(case['component'])
    graph, _, _ = policy11.edge_filter(case)
    paths = ancestors(graph['lineage'], unit)
    index = catalog if isinstance(catalog, Catalog) else Catalog(catalog)
    scoped = index.by_run.get(run, ())
    require(len(scoped) <= CASE_LIMIT, 'Narrow the evidence catalog to the target attempt')
    target_rows = tuple(_target_rows(case, cutoff))
    scopes = _keys(case, target_rows, SCOPE)
    stages = _keys(case, target_rows, STAGES)
    pointers = {value for row in target_rows for key in ('blocked_by', 'blocked_span_id')
                if (value := _identity(row.get(key), hex_id=True))}
    result = dict(case)
    originals = sum(len(array(case.get(key, []), 512)) for key in ('logs', 'runs', 'changes', 'traces', 'events', 'operations'))
    budget = max(0, min(RESULT_LIMIT, 250 - originals))
    seen = {_signature(channel, dict(row, component=row.get('component', unit), run_id=row.get('run_id', run)))
            for channel in ('events', 'operations', 'logs') for row in case.get(channel, [])}
    for purpose in requested:
        candidates = [row for row in scoped if row.purpose == purpose
                      and _bound(row, case, paths, cutoff, scopes, stages, pointers)]
        candidates.sort(key=lambda row: (not _anchor(row), row.onset or row.recorded,
                                         row.source_line or 0, row.observed, row.id))
        kept = []
        for record in candidates[:PER_PURPOSE[purpose]]:
            if purpose == 'control':
                source = _provenance(record, 'context')
                source.update(comparison_run_id=_display_id(record.comparison_run),
                              message=_safe(record.message or record.event.get('message')))
                kept.append(source)
                continue
            if not budget:
                break
            projections = (_ci_rows(record, cutoff) if record.purpose == 'ci_log'
                           else (_project(record),))
            for item in projections:
                if item is None:
                    continue
                channel, row, source = item
                signature = _signature(channel, row)
                if signature in seen:
                    continue
                if result.get(channel) is case.get(channel):
                    result[channel] = list(case.get(channel, []))
                result[channel].append(row)
                seen.add(signature)
                kept.append(source)
                budget -= 1
                if not budget:
                    break
        receipt['records'].extend(kept)
        receipt['queries'].append({'purpose': purpose, 'matched': len(candidates), 'retrieved': len(kept)})
        if not kept and receipt['next_query'] is None:
            receipt['next_query'] = purpose
    return result, receipt
