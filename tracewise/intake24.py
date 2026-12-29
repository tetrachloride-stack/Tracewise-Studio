"""Adapt a supplied alert and source captures to the read-only evidence catalog."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re

from . import bigquery, pipeline20 as pipeline
from .connect19 import github_entries
from .data import clean, instant, iso, require, validate
from .otel import from_trace
from .retrieval19 import Record, _identity, _safe
from .scope_pipeline22 import _terminal
from .sources23 import MAX_RECORDS

INTAKE_SCHEMA = 'tracewise.intake.v1'
_IDENTIFIERS = ('attempt_id', 'operation_id', 'trace_id', 'span_id')
_ROW_FIELDS = ('id', 'run_id', 'component', 'purpose', 'at', 'observed_at', 'onset_at',
               'source', 'case_id', 'comparison_run_id', 'line', 'message', 'text', 'review')
_NATIVE_PROVIDERS = {'bigquery': 'bigquery_job', 'github': 'github_job', 'otlp': 'otlp_trace'}
_ALERT_FIELDS = ('title', 'metric', 'freshness', 'lineage')
_UNRESOLVED = 'Supply the native outcome and matching run, attempt and operation IDs.'
_OBSERVATION = 'Supply the source observation time separately from the recorded event time.'
_OPAQUE_ALIAS = re.compile(r'native-[a-p]{22}\Z')
_NATIVE_SLUG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}\Z', re.ASCII)
_ALIAS_LETTERS = str.maketrans('0123456789abcdef', 'abcdefghijklmnop')


def _mapping(value, name):
    require(isinstance(value, dict), f'Expected an object for {name}')
    return value


def _alias(prefix, *values):
    return prefix + sha256('\0'.join(values).encode('utf-8')).hexdigest()[:20]


def normalize_external_identity(value, *, native_hex=False):
    """Preserve safe IDs and pseudonymize redacted but shape-valid native keys.

    Reserve the generated alias namespace so a caller cannot plant an exact
    alias string and make it collide with another external identity.
    """
    result = _identity(value, hex_id=native_hex)
    if result is not None and not _OPAQUE_ALIAS.fullmatch(result):
        return result
    require(isinstance(value, str) and _NATIVE_SLUG.fullmatch(value)
            and '://' not in value and '//' not in value, 'Supply a safe, stable native identity')
    digest = sha256(('tracewise.native-id.v1\0' + value).encode()).hexdigest()[:22]
    return 'native-' + digest.translate(_ALIAS_LETTERS)


_identifier = normalize_external_identity


def _optional_selector(alert, target):
    selected = {}
    for key in ('run_id', *_IDENTIFIERS):
        a, b = alert.get(key), target.get(key)
        require(a is None or b is None or a == b, 'Conflicting alert and target identities')
        value = a if b is None else b
        if value is not None:
            selected[key] = _identifier(value, native_hex=key in ('run_id', 'attempt_id', 'trace_id', 'span_id'))
    return selected


def _row(item):
    """Preserve provider identifiers and event payloads in flat or nested exports."""
    raw = _mapping(item, 'native record')
    if 'event' in raw:
        event = deepcopy(_mapping(raw['event'], 'native event'))
    else:
        event = {key: deepcopy(value) for key, value in raw.items() if key not in _ROW_FIELDS}
    row = {key: deepcopy(raw[key]) for key in _ROW_FIELDS if key in raw}
    for key in ('run_id', 'component', 'at', 'observed_at', 'onset_at'):
        if key in event and key not in row:
            row[key] = event[key]
    row['id'] = _identifier(row.get('id'))
    row['run_id'] = _identifier(row.get('run_id'), native_hex=True)
    row['component'] = _identifier(row.get('component'))
    for key in ('case_id', 'comparison_run_id'):
        if key in row:
            row[key] = _identifier(row[key], native_hex=key == 'comparison_run_id')
    for key in ('run_id', 'component'):
        if key in event:
            event[key] = _identifier(event[key], native_hex=key == 'run_id')
    for key in _IDENTIFIERS:
        if key in raw and 'event' in raw:
            require(key not in event or event[key] == raw[key], 'Conflicting native record identity')
            event[key] = raw[key]
        if key in event:
            event[key] = _identifier(event[key], native_hex=key != 'operation_id')
    for field, identity in pipeline._POINTERS.items():
        if field in event:
            event[field] = _identifier(event[field], native_hex=identity != 'operation_id')
    status = event.get('status')
    if (isinstance(status, dict) and pipeline._enum(status.get('state')) in ('PENDING', 'RUNNING')
            and status.get('errorResult') is None and not pipeline._state(event)):
        # A poll can belong to the same execution as a later terminal.
        # Retain it as context instead of treating it as a competing outcome.
        event['provider_status'] = event.pop('status')
    if 'source' in row:
        require(isinstance(row['source'], str) and 1 <= len(row['source']) <= 512, 'Evidence provenance required')
        row['source'] = _safe(row['source'], 220) or 'Captured source record'
    row['event'] = event
    return row


def _observable_rows(captures, alert, excluded):
    admitted = {}
    count = 0
    cutoff = instant(alert['at'])
    for capture in captures:
        if capture['kind'] != 'records':
            continue
        rows = capture.get('records')
        require(isinstance(rows, list), 'A record export must contain an array of records')
        count += len(rows)
        require(count <= MAX_RECORDS, 'Supply at most 256 native records')
        for raw in rows:
            row = _row(raw)
            if row.get('observed_at') is None and capture.get('observed_at') is not None:
                row['observed_at'] = capture['observed_at']
            if row.get('observed_at') is None:
                excluded['missing_observation_time'] += 1
                continue
            record = Record.parse(row)
            if record.observed > cutoff:
                excluded['after_cutoff'] += 1
                continue
            if record.case_id not in (None, alert['id']) or record.comparison_run is not None:
                excluded['foreign_scope'] += 1
                continue
            for field, value in (('component', record.component), ('run_id', record.run)):
                require(record.event.get(field, value) == value, 'Native record and event identity disagree')
            prior = admitted.get(record.id)
            if prior is not None:
                require(prior == row, 'Conflicting records have the same evidence ID')
                excluded['duplicate'] += 1
                continue
            admitted[record.id] = row
    return list(admitted.values())


def _matches(row, selected):
    return all((row.get(key) if key == 'run_id' else row['event'].get(key)) == value
               for key, value in selected.items())


def _native_scope(row):
    event = row['event']
    if not ((event.get('attempt_id') and event.get('operation_id'))
            or (event.get('trace_id') and event.get('span_id'))):
        return None
    return {'run_id': row['run_id'], **{key: event[key] for key in _IDENTIFIERS if key in event}}


def _scope_key(selector):
    return tuple(selector.get(key, '') for key in ('run_id', *_IDENTIFIERS))


def _resolve_export(captures, alert, target, raw_alert, excluded):
    rows = _observable_rows(captures, alert, excluded)
    selected = _optional_selector(raw_alert, target)
    cutoff = instant(alert['at'])
    started = target.get('started_at')
    start = instant(started) if started is not None else cutoff - timedelta(hours=2)
    require(cutoff - timedelta(days=14) <= start <= cutoff, 'Invalid declared native attempt start')
    candidates = {}
    for row in rows:
        if row['component'] != alert['component'] or row['purpose'] not in ('failure', 'trace', 'control'):
            continue
        if not _matches(row, selected):
            continue
        record = Record.parse(row)
        terminal = pipeline._state(_terminal(record).event)
        if not terminal:
            continue
        if (record.onset or record.recorded) < start:
            excluded['outside_attempt_window'] += 1
            continue
        scope = _native_scope(row)
        if scope is None:
            excluded['unbound_terminal'] += 1
            continue
        candidates[_scope_key(scope)] = scope
    if len(candidates) != 1 or excluded['unbound_terminal']:
        if len(candidates) > 1:
            return {}, [], 'ambiguous', ['Several native executions match the alert. Supply the exact run and attempt or trace.']
        return {}, [], 'incomplete', [_UNRESOLVED]
    resolved = next(iter(candidates.values()))
    attempt = {key: resolved[key] for key in ('run_id', 'attempt_id', 'trace_id') if key in resolved}
    bound = [row for row in rows if _matches(row, attempt)]
    excluded['foreign_scope'] += len(rows) - len(bound)
    return resolved, bound, 'resolved', []


def _job_identity(target):
    project, job, location = (target.get(k) for k in ('project_id', 'job_id', 'location'))
    require(isinstance(job, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,1024}', job, re.ASCII),
            'Invalid BigQuery job ID')
    require(isinstance(project, str) and re.fullmatch(r'[a-z][a-z0-9-]{4,28}[a-z0-9]', project, re.ASCII),
            'Invalid BigQuery project ID')
    require(isinstance(location, str) and 1 <= len(location) <= 63 and
            re.fullmatch(r'(?i:us|eu|[a-z]{2,24}(?:-[a-z0-9]+){1,3}[0-9])', location, re.ASCII),
            'Invalid BigQuery location')
    return project, job, location


def _bigquery_projection(data, target, observed, alert):
    project, job, location = _job_identity(target)
    reference = _mapping(data.get('jobReference'), 'BigQuery job reference')
    require(reference.get('projectId') == project and reference.get('jobId') == job
            and isinstance(reference.get('location'), str)
            and reference['location'].casefold() == location.casefold(),
            'BigQuery job export does not match the alert target')
    legacy = bigquery.from_job(data)
    outcome = legacy['events'][0]
    recorded = instant(legacy['at'])
    require(recorded <= observed, 'BigQuery observation precedes the recorded job event')
    # Provider location is case-insensitive and captures can omit creationTime.
    # Bind the pseudonym to the job key, not to these incidental differences.
    key = _alias('bq-', project, location.casefold(), job)[:19]
    run = key + '-run'
    component = 'bigquery_job_' + key.removeprefix('bq-')
    scope = {'attempt_id': key + '-attempt', 'operation_id': key + '-job'}
    status, stats = _mapping(data.get('status', {}), 'BigQuery status'), data['statistics']
    row = None
    if status.get('state') == 'DONE' and stats.get('endTime') is not None:
        # JobStatus.errors can contain warnings even for a successful job.
        provider_status = {'state': 'DONE'}
        if status.get('errorResult') is not None:
            provider_status['errorResult'] = {
                key: outcome[key] for key in ('reason',) if key in outcome
            }
        row = {
            'id': key + '-outcome', 'case_id': alert['id'], 'run_id': run,
            'component': component, 'at': legacy['at'], 'observed_at': iso(observed),
            'source': 'Captured BigQuery jobs.get export', 'purpose': 'failure',
            'event': {**scope, 'operation': 'BigQuery job', 'status': provider_status,
                      'detail': outcome['detail']},
        }
    started = stats.get('startTime')
    if started is None:
        started = stats.get('creationTime')
    return {'run_id': run, **scope}, component, (
        bigquery._time(started) if started is not None else None
    ), [] if row is None else [row], []


def _github_projection(data, target, observed, alert):
    actual = data.get('id')
    wanted = target.get('job_id')
    require(type(actual) in (str, int) and len(str(actual)) <= 30 and str(actual).isascii()
            and str(actual).isdecimal() and type(wanted) in (str, int) and str(actual) == str(wanted),
            'GitHub Actions job export does not match the alert target')
    key = _alias('gh-', str(actual))
    scope = {'run_id': key + '-run', 'attempt_id': key + '-attempt', 'operation_id': key + '-job'}
    started = instant(data['started_at']) if data.get('started_at') else None
    completed = instant(data['completed_at']) if data.get('completed_at') else None
    require((started is None or started <= observed) and
            (completed is None or completed <= observed and (started is None or started <= completed)),
            'Inconsistent GitHub Actions observation or outcome time')
    rows = []
    if (completed is not None and data.get('status') == 'completed'
            and data.get('conclusion') in ('success', 'failure', 'timed_out')):
        require(isinstance(data.get('steps', []), list) and len(data.get('steps', [])) <= 200
                and all(isinstance(step, dict) for step in data.get('steps', [])),
                'Malformed GitHub job steps')
        projected = github_entries({**alert, 'run_id': scope['run_id'],
                                    'job_id': str(actual), 'at': iso(observed)}, data)
        # The existing adapter always puts the terminal job result after steps.
        for index, row in enumerate(projected):
            require(instant(row['at']) <= completed, 'A GitHub job cannot complete before its steps')
            row['observed_at'] = iso(observed)
            row['source'] = 'Captured GitHub Actions job'
            event = row['event']
            event.update({k: scope[k] for k in ('attempt_id', 'operation_id')})
            if index != len(projected) - 1:
                row['purpose'] = 'trace'
                event['conclusion'] = event.pop('status')
            rows.append(row)
    return scope, alert['component'], started, rows, []


def _trace_selector(target):
    trace_id = target.get('trace_id')
    span_id = target.get('root_span_id')
    require(isinstance(trace_id, str) and re.fullmatch(r'[a-fA-F0-9]{32}', trace_id)
            and any(c != '0' for c in trace_id) and isinstance(span_id, str)
            and re.fullmatch(r'[a-fA-F0-9]{16}', span_id) and any(c != '0' for c in span_id),
            'Select one OTLP trace and root span')
    return trace_id.lower(), span_id.lower()


def _otlp_projection(data, target, observed, alert):
    trace_id, span_id = _trace_selector(target)
    for key, expected in (('traceId', trace_id), ('rootSpanId', span_id)):
        if key in data:
            require(isinstance(data[key], str) and data[key].lower() == expected,
                    'OTLP export selection does not match the alert target')
    projected = from_trace({**data, 'traceId': trace_id, 'rootSpanId': span_id})
    ended = instant(projected['at'])
    require(ended <= observed, 'OTLP observation precedes the recorded span end')
    scope = {'run_id': projected['run_id'], 'trace_id': trace_id,
             'operation_id': _alias('otel-op-', trace_id, span_id), 'span_id': span_id}
    rows = []
    for item in projected['events'] + projected['operations']:
        native_span = item.get('trace_id', span_id)
        event = {**item, 'trace_id': trace_id, 'span_id': native_span,
                 'operation_id': _alias('otel-op-', trace_id, native_span)}
        if 'blocked_by' in event:
            event['blocked_span_id'] = event.pop('blocked_by')
        rows.append({'id': _alias('otel-receipt-', trace_id, native_span), 'case_id': alert['id'],
                     'run_id': scope['run_id'], 'component': item['component'],
                     'at': item['at'], 'observed_at': iso(observed), 'purpose': 'trace',
                     'source': 'Captured OpenTelemetry trace', 'event': event})
    return scope, projected['component'], None, rows, projected['lineage']


_PROJECTORS = {'bigquery': _bigquery_projection, 'github': _github_projection, 'otlp': _otlp_projection}


def _resolve_provider(provider, captures, alert, target, excluded):
    supplemental = _observable_rows(captures, alert, excluded)
    wanted = [item for item in captures if item['kind'] == _NATIVE_PROVIDERS[provider]]
    if len(wanted) > 1:
        return {}, [], 'ambiguous', ['Supply one authoritative native outcome capture for the selected resource.']
    if not wanted:
        return {}, [], 'incomplete', ['Retrieve the native outcome for the selected resource.']
    raw = wanted[0]
    if not raw.get('observed_at'):
        excluded['missing_observation_time'] += 1
        return {}, [], 'incomplete', [_OBSERVATION]
    observed = instant(raw['observed_at'])
    if observed > instant(alert['at']):
        excluded['after_cutoff'] += 1
        return {}, [], 'incomplete', ['Retrieve a native outcome that was actually observed by the decision cutoff.']
    scope, component, started, rows, edges = _PROJECTORS[provider](
        _mapping(raw.get('data'), 'native capture'), target, observed, alert)
    alert['component'] = component
    if started is not None and instant(alert['at']) - timedelta(days=14) <= started <= instant(alert['at']):
        scope['started_at'] = iso(started)
    if provider == 'otlp':
        # The OTLP adapter built these edges from native parentage.
        alert['lineage'] = edges
    matchers = {key: scope[key] for key in ('run_id', 'attempt_id', 'trace_id') if key in scope}
    bound = [row for row in supplemental if _matches(row, matchers)]
    excluded['foreign_scope'] += len(supplemental) - len(bound)
    if not rows:
        return scope, [], 'incomplete', ['Retrieve the completed native outcome and recorded end time.']
    combined = rows + bound
    require(len(combined) <= MAX_RECORDS and len({item['id'] for item in combined}) == len(combined),
            'Overlapping or oversize evidence capture')
    for row in combined:
        Record.parse(row)
    return scope, combined, 'resolved', []


def prepare_intake(document):
    """Return an evidence bundle from bounded, read-only captures.

    The alert's at field is the offline decision cutoff. Source clocks remain
    distinct and records with unknown collection time are excluded.
    """
    incoming = _mapping(document, 'intake')
    require(incoming.get('schema') == INTAKE_SCHEMA, 'Unsupported alert intake schema')
    original = _mapping(incoming.get('alert'), 'alert')
    target = _mapping(original.get('target', {}), 'alert target')
    provider = target.get('provider', 'export')
    require(provider in ('export', *_NATIVE_PROVIDERS), 'Unsupported alert source provider')
    alert = {'id': _identifier(original.get('id')), 'component': _identifier(original.get('component')),
             'at': iso(instant(original.get('at'))), 'lineage': []}
    for key in _ALERT_FIELDS:
        if key in original:
            alert[key] = deepcopy(original[key])
    require(isinstance(alert['lineage'], list) and len(alert['lineage']) <= 512,
            'Supply a bounded list of dependency edges')
    for edge in alert['lineage']:
        _mapping(edge, 'dependency edge')
        edge['from'] = _identifier(edge.get('from'))
        edge['to'] = _identifier(edge.get('to'))
    freshness = alert.get('freshness')
    if isinstance(freshness, dict) and isinstance(freshness.get('downstream'), list):
        # These optional labels are display values. Only alias a component
        # whose regular redaction would lose the join with the lineage graph.
        freshness['downstream'] = [
            _identifier(item) if isinstance(item, str) and _NATIVE_SLUG.fullmatch(item)
            and '://' not in item and '//' not in item else item
            for item in freshness['downstream']
        ]
    if 'signal_at' in original:
        signal = instant(original['signal_at'])
        require(signal <= instant(alert['at']), 'Alert signal cannot follow the decision cutoff')
        alert['signal_at'] = iso(signal)
    captures = incoming.get('sources', [])
    require(isinstance(captures, list) and len(captures) <= 32, 'Supply at most 32 read-only source captures')
    allowed = ('records',) if provider == 'export' else ('records', _NATIVE_PROVIDERS[provider])
    for item in captures:
        require(isinstance(item, dict) and item.get('kind') in allowed, 'Evidence type is unrelated to the alert provider')
    excluded = dict(missing_observation_time=0, after_cutoff=0, outside_attempt_window=0,
                    foreign_scope=0, duplicate=0, unbound_terminal=0)
    if provider == 'export':
        scope, records, status, missing = _resolve_export(captures, alert, target, original, excluded)
    else:
        if provider == 'bigquery':
            _job_identity(target)
        elif provider == 'otlp':
            _trace_selector(target)
        scope, records, status, missing = _resolve_provider(provider, captures, alert, target, excluded)
    declared_start = target.get('started_at')
    if declared_start is not None and scope:
        value = instant(declared_start)
        require((scope.get('attempt_id') or scope.get('trace_id')) and
                instant(alert['at']) - timedelta(days=14) <= value <= instant(alert['at']),
                'Invalid declared native attempt start')
        require('started_at' not in scope or instant(scope['started_at']) == value,
                'Declared attempt start disagrees with the native capture')
        scope['started_at'] = iso(value)
    alert['run_id'] = scope.pop('run_id', _alias('unbound-', alert['id'], alert['component']))
    if scope:
        alert['pipeline_scope'] = scope
    if status != 'resolved' and excluded['missing_observation_time']:
        missing.append(_OBSERVATION)
    if status != 'resolved' and excluded['after_cutoff']:
        missing.append('Retrieve a native outcome observed by the selected decision cutoff.')
    if status != 'resolved' and excluded['outside_attempt_window']:
        missing.append('Supply the native attempt start to review an older outcome.')
    validate(alert)
    raw_meta = _mapping(incoming.get('meta', {}), 'intake metadata')
    meta = {'kind': 'native-alert-intake', 'intake': {
        'schema': INTAKE_SCHEMA, 'status': status, 'provider': provider, 'excluded': excluded,
        'evidence_requests': list(dict.fromkeys(missing)), 'source_captures': len(captures),
        'records_admitted': len(records), 'read_only': True, 'decision_cutoff': alert['at'],
    }}
    if 'signal_at' in alert:
        meta['intake']['signal_at'] = alert['signal_at']
    for key in ('title', 'note'):
        if isinstance(raw_meta.get(key), str):
            meta[key] = clean(raw_meta[key], 190)
    return {'alert': alert, 'records': records, 'meta': meta}


def fetch_intake_bigquery(document, *, fetch=None, clock=None):
    """Read one explicitly named job using the existing fixed-host GET.

    The CLI must opt in. The actual capture time creates a new decision epoch
    and the original alert time is retained as signal_at. The fetch callback
    is an injected native Job reader for isolated tests.
    """
    request = deepcopy(_mapping(document, 'intake'))
    require(request.get('schema') == INTAKE_SCHEMA, 'Unsupported alert intake schema')
    alert = _mapping(request.get('alert'), 'alert')
    target = _mapping(alert.get('target'), 'BigQuery target')
    require(target.get('provider') == 'bigquery', 'Live intake currently supports BigQuery jobs only')
    captures = request.get('sources', [])
    require(isinstance(captures, list) and len(captures) < 32 and all(
        isinstance(capture, dict) and capture.get('kind') == 'records' for capture in captures),
        'Use one live job read or one captured BigQuery export')
    project, job, location = _job_identity(target)
    # Validate the envelope before making any live read.
    prepare_intake(request)
    native = (bigquery.fetch(project, job, location, raw=True) if fetch is None
              else fetch(project, job, location))
    captured = clock() if clock is not None else datetime.now(timezone.utc)
    require(isinstance(captured, datetime) and captured.utcoffset() is not None,
            'Live observation clock must have a UTC offset')
    alert.setdefault('signal_at', alert['at'])
    alert['at'] = iso(captured.astimezone(timezone.utc))
    request['sources'] = captures + [{'kind': 'bigquery_job', 'observed_at': alert['at'], 'data': native}]
    return prepare_intake(request)
