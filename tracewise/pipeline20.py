"""Resolve a directly observed pipeline fault on a matching blocked execution."""
from collections import defaultdict
from datetime import timedelta
from math import isfinite
import re

from .data import array, instant, iso, node
from .retrieval19 import CASE_LIMIT, Catalog, _display_id, _identity, _safe, _source


_TWO_HOURS = timedelta(hours=2)
_MAX_LIFETIME = timedelta(days=14)
_MAX_HOPS = 12
_FAILED = {'FAILED', 'FAILURE', 'ERROR', 'FATAL', 'BLOCKED', 'TIMEOUT', 'TIMED_OUT'}
_PASSED = {'OK', 'SUCCESS', 'SUCCEEDED', 'COMPLETED', 'HEALTHY'}
_CODES = {
    'UPSTREAMINPUTVOLUMEEXCEEDED': ('pipeline', 'input_volume_exceeded', 'The initiating operation exceeded its declared input volume limit.'),
    'PARTITIONNOTMATERIALIZED': ('pipeline', 'partition_not_materialized', 'The initiating operation confirmed that its required partition had not materialized.'),
    'PARTITIONREASSIGNMENTBLOCKED': ('pipeline', 'partition_reassignment_blocked', 'A recorded partition reassignment blocked the initiating operation.'),
    'EGRESSPOLICYDENIED': ('config', 'egress_policy_denied', 'The effective egress policy denied the initiating operation.'),
    'CONFIGCONTRACTMISMATCH': ('config', 'effective_setting_mismatch', 'A recorded effective setting violated the initiating operation’s contract.'),
    'LOCKNOTAVAILABLE': ('sql', 'lock_contention', 'A database lock blocked the initiating operation.'),
    'LOCKDEADLOCK': ('sql', 'lock_deadlock', 'The database terminated the initiating operation after a lock deadlock.'),
    'RECORDTOOLARGE': ('code', 'broker_record_too_large', 'The broker rejected the initiating operation because its record exceeded the size limit.'),
    'RECORDTOOLARGEEXCEPTION': ('code', 'broker_record_too_large', 'The broker rejected the initiating operation because its record exceeded the size limit.'),
    'PERMISSIONDENIED': ('access', 'permission_denied', 'The initiating operation was denied access.'),
    'UNAUTHENTICATED': ('access', 'authentication_failed', 'The initiating operation failed authentication.'),
    'SCHEMAMISMATCH': ('schema', 'schema_mismatch', 'A structured schema mismatch prevented the initiating operation.'),
    'PROVIDERQUOTAEXCEEDED': ('cloud', 'provider_quota_exceeded', 'The provider reported a quota limit on the initiating operation.'),
}
_IDENTIFIERS = ('attempt_id', 'trace_id', 'operation_id', 'span_id')
_POINTERS = {'blocked_span_id': 'span_id', 'blocked_by_operation_id': 'operation_id'}
_TIME_FIELDS = ('at', 'observed_at', 'onset_at')


def _enum(value):
    return str(value).strip().upper() if type(value) in (str, int) else ''


def _state(event):
    values = {_enum(event.get('status')), _enum(event.get('kind'))}
    success = bool(values & _PASSED) or any(re.fullmatch('2[0-9][0-9]', x) for x in values)
    failed = bool(values & _FAILED) or any(re.fullmatch('[45][0-9][0-9]', x) for x in values)
    if success and failed:
        return 'conflict'
    if failed:
        return 'failed'
    return 'success' if success else ''


def _scope(case, cutoff):
    raw = case.get('pipeline_scope', {})
    if not isinstance(raw, dict):
        raise ValueError('Invalid pipeline scope')
    scope = {}
    for field in _IDENTIFIERS:
        outer, inner = case.get(field), raw.get(field)
        value = inner if inner is not None else outer
        if value is None:
            continue
        if outer is not None and inner is not None and outer != inner:
            raise ValueError('Inconsistent pipeline scope')
        normalized = _identity(value, hex_id=field != 'operation_id')
        if normalized is None:
            raise ValueError('Invalid pipeline scope identity')
        scope[field] = normalized
    start = raw.get('started_at', case.get('attempt_started_at'))
    if start is not None:
        start = instant(start)
        if not (scope.get('attempt_id') or scope.get('trace_id')) or not cutoff - _MAX_LIFETIME <= start <= cutoff:
            raise ValueError('Invalid pipeline attempt interval')
    else:
        start = cutoff - _TWO_HOURS
    return scope, start


def _legacy_otel(record):
    # The existing OTLP adapter puts a child span ID in trace_id. The run
    # alias identifies the selected trace and the root may lack a span ID.
    return record.purpose == 'trace' and record.source == 'OpenTelemetry span export' and record.run.startswith('run_')


def _within(record, case, scope, start, cutoff):
    e = record.event
    if record.purpose not in ('failure', 'trace', 'change') or record.comparison_run is not None:
        return False
    if record.case_id is not None and record.case_id != case.get('id'):
        return False
    if not (start <= (record.onset or record.recorded) and start <= record.recorded <= record.observed <= cutoff):
        return False
    if e.get('component', record.component) != record.component or e.get('run_id', record.run) != record.run:
        return False
    try:
        if any(instant(e[field]) != value for field, value in zip(_TIME_FIELDS,
                (record.recorded, record.observed, record.onset)) if field in e):
            return False
    except ValueError:
        return False
    bound = {key: scope[key] for key in ('attempt_id', 'trace_id') if key in scope}
    return all(e.get(key) == value for key, value in bound.items()) if bound else _legacy_otel(record)


def _edge_bounds(case):
    valid = defaultdict(list)
    for edge in array(case.get('lineage', []), 512):
        if not isinstance(edge, dict):
            raise ValueError('Malformed pipeline dependency edge')
        lo = instant(edge['valid_from']) if edge.get('valid_from') else None
        hi = instant(edge['valid_until']) if edge.get('valid_until') else None
        if lo is not None and hi is not None and lo >= hi:
            raise ValueError('Invalid pipeline dependency interval')
        valid[node(edge.get('from')), node(edge.get('to'))].append((lo, hi))
    return valid


def _depth_link(child, previous, edges):
    when = child.onset or child.recorded
    before = previous.onset or previous.recorded
    if previous is child or before > when:
        return False
    for key in ('attempt_id', 'trace_id'):
        a, b = child.event.get(key), previous.event.get(key)
        if (a is not None or b is not None) and a != b:
            if key == 'trace_id' and _legacy_otel(child) and _legacy_otel(previous):
                continue
            return False
    if child.component == previous.component:
        return before < when
    return any((lo is None or lo <= when) and (hi is None or when < hi)
               for lo, hi in edges.get((previous.component, child.component), ()))


def _pointer_refs(row):
    e = row.event
    pointers = dict(_POINTERS)
    if _legacy_otel(row):
        pointers['blocked_by'] = 'trace_id'
    if 'blocked_by' in e and 'blocked_by' not in pointers:
        return None
    refs = []
    for field, key in pointers.items():
        if field not in e:
            continue
        value = _identity(e[field], hex_id=key != 'operation_id')
        if value is None:
            return None
        refs.append((key, value))
    return refs


def _fits_target(record, component, scope):
    if record.component != component or _is_change(record):
        return False
    if not scope and _legacy_otel(record) and 'trace_id' in record.event:
        return False
    return all(record.event.get(key) == scope[key] for key in ('operation_id', 'span_id') if key in scope)


def _terminal_index(rows):
    index = defaultdict(list)
    for row in rows:
        for key in ('operation_id', 'span_id', 'trace_id'):
            if key == 'trace_id' and not _legacy_otel(row):
                continue
            value = _identity(row.event.get(key), hex_id=key != 'operation_id')
            if value is not None:
                index[key, value].append(row)
    return index


def _finite(value):
    return type(value) in (int, float) and abs(value) < 1e18 and isfinite(value)


def _measured_overrun(event, kind, units):
    m = event.get('measurement')
    if not isinstance(m, dict) or m.get('kind') != kind or m.get('unit') not in units:
        return False
    value, limit = m.get('value'), m.get('limit')
    return _finite(value) and _finite(limit) and 0 < limit < value


def _root_fault(record):
    e = record.event
    code = re.sub(r'[_ -]', '', _enum(e.get('error_code')))
    if not code:
        exception = _enum(e.get('exception_type')).rsplit('.', 1)[-1]
        code = exception if exception == 'RECORDTOOLARGEEXCEPTION' else ''
    sql = {'55P03': 'LOCKNOTAVAILABLE', '40P01': 'LOCKDEADLOCK'}.get(_enum(e.get('sqlstate')))
    grpc = {'7': 'PERMISSIONDENIED', 'PERMISSION_DENIED': 'PERMISSIONDENIED', '16': 'UNAUTHENTICATED',
            'UNAUTHENTICATED': 'UNAUTHENTICATED'}.get(_enum(e.get('grpc_status')))
    http = {'401':'UNAUTHENTICATED','403':'PERMISSIONDENIED'}.get(_enum(e.get('status'))) if _legacy_otel(record) else None
    resolved = {key for key in (code, sql, grpc, http) if key}
    if len(resolved) != 1:
        return None
    key = resolved.pop()
    if key == 'UPSTREAMINPUTVOLUMEEXCEEDED' and not _measured_overrun(e, 'input_volume', ('rows', 'records', 'bytes')):
        return None
    # Resource exhaustion must be observed at the responsible resource. A
    # generic OOM emitted by its consumer does not establish this condition.
    if key in ('SHAREDSTORAGEFULL', 'RESOURCEBUDGETEXCEEDED'):
        if _measured_overrun(e, 'resource_usage', ('bytes', 'slots', 'instances')):
            return ('config', 'shared_storage_full' if key == 'SHAREDSTORAGEFULL' else 'resource_budget_exceeded',
                    'A measured resource usage exceeded the initiating operation’s declared budget.')
        return None
    return _CODES.get(key)


def _is_change(record):
    return record.purpose == 'change' or _enum(record.event.get('kind')) in ('DEPLOY', 'CHANGE', 'CONFIG_CHANGE')


def _intervention(rows, case, root, target, cutoff):
    if not _is_change(root):
        return ()
    e = root.event
    name = _identity(e.get('change_id'))
    input_id = _identity(target.event.get('test_input_id'))
    operation = _identity(target.event.get('operation'))
    before, after = e.get('before'), e.get('after')
    if not (name and input_id and operation and _identity(e.get('setting'))
            and type(before) in (str, int, bool) and type(after) is type(before) and before != after):
        return None
    found = []
    for row in rows:
        c = row.event
        if (row.purpose == 'control' and row.case_id in (None, case.get('id')) and row.component == target.component
                and row.comparison_run not in (None, row.run) and c.get('run_id') == row.comparison_run
                and c.get('component', row.component) == row.component
                and target.recorded < row.recorded <= row.observed <= cutoff
                and c.get('operation') == operation and c.get('test_input_id') == input_id
                and c.get('reverted_change_id') == name and c.get('isolated_change') is True
                and type(c.get('effective_value')) is type(before) and c['effective_value'] == before
                and _state(c) == 'success'):
            found.append(row)
    return tuple(found) if len(found) == 1 else None


def _fault_detail(record, summary):
    e = record.event
    cues = []
    for field, label in (('error_code','error code'), ('sqlstate','SQLSTATE'), ('exception_type','exception'),
                         ('grpc_status','gRPC status'), ('status','terminal status')):
        if value := _safe(e.get(field), 70):
            cues.append(f'{label} {value}')
    measurement = e.get('measurement')
    if isinstance(measurement, dict):
        kind, unit = _safe(measurement.get('kind'), 50), _safe(measurement.get('unit'), 20)
        if kind and unit and all(_finite(measurement.get(field)) for field in ('value','limit')):
            cues.append(f"{kind} {measurement['value']} {unit} against limit {measurement['limit']}")
    return f"{summary} Exported fields: {', '.join(cues)}." if cues else summary


def _witness(record, role, detail):
    return dict(record_id=_display_id(record.id), component=_display_id(record.component), at=iso(record.observed),
                onset_at=iso(record.onset) if record.onset else None, detail=_safe(detail) or 'Structured execution evidence.',
                source=_source(record), line=record.source_line, role=role)


def _ambiguity(row, index):
    for identity in ('operation_id', 'span_id'):
        value = _identity(row.event.get(identity), hex_id=identity == 'span_id')
        matches = index.get((identity, value), ())
        if any(x is not row and _state(x.event) in ('failed', 'success', 'conflict')
               for x in matches):
            return True
    return False


def assess(case, catalog):
    """Use only unambiguous same-attempt chains and typed initiating faults."""
    def no(reason):
        return {'candidates': [], 'reasons': [reason]}

    try:
        cutoff = instant(case['at'])
        scope, start = _scope(case, cutoff)
        target = node(case['component'])
        run = node(case['run_id'])
        edges = _edge_bounds(case)
    except (KeyError, ValueError):
        return no('The reported pipeline scope or attempt interval is invalid.')
    if not isinstance(catalog, Catalog):
        catalog = Catalog(catalog)
    run_records = catalog.by_run.get(run, ())
    if len(run_records) > CASE_LIMIT:
        return no('The selected pipeline run exceeds the bounded evidence snapshot.')
    rows = [row for row in run_records if _within(row, case, scope, start, cutoff)]
    terminals = [row for row in rows if _fits_target(row, target, scope) and _state(row.event)]
    if len(terminals) != 1 or _state(terminals[0].event) != 'failed':
        return no('A unique failed terminal for the affected attempt or trace is required.')
    index = _terminal_index(rows)
    path = terminals[:]
    while len(path) <= _MAX_HOPS:
        current = path[-1]
        if _ambiguity(current, index):
            return no('Execution records disagree or repeat a terminal operation identity.')
        pointers = _pointer_refs(current)
        if pointers is None:
            return no('A blocking pointer has an invalid or unsupported identity.')
        if not pointers:
            break
        matches = [index.get(pointer, ()) for pointer in pointers]
        if any(len(sources) != 1 for sources in matches) or any(sources[0] is not matches[0][0] for sources in matches):
            return no('A blocking pointer has no unique matching execution record.')
        previous = matches[0][0]
        if any(previous is row for row in path) or _state(previous.event) != 'failed' or not _depth_link(current, previous, edges):
            return no('The blocking path is cyclic, out of scope, unordered, or lacks an active dependency edge.')
        path.append(previous)
    if not 2 <= len(path) <= _MAX_HOPS:
        return no('A bounded blocking path from the initiating operation to the affected operation is required.')
    root = path[-1]
    initial = _root_fault(root)
    if initial is None:
        return no('The initiating operation has no supported typed fault and discriminating measurement.')
    proof = _intervention(run_records, case, root, terminals[0], cutoff)
    if proof is None:
        return no('The change has no matched successful isolated reversal on the same operation and test input.')
    family, mechanism, summary = initial
    witnesses = [_witness(root, 'initiating', _fault_detail(root, summary))]
    witnesses[0]['mechanism'] = mechanism
    for row in reversed(path[:-1]):
        witnesses.append(_witness(row, 'blocked', 'The recorded execution was blocked by the preceding operation.'))
    witnesses.extend(_witness(row, 'comparison', 'An isolated reversal succeeded on the same operation and test input.') for row in proof)
    return {'candidates': [dict(family=family, mechanism=mechanism, component=_display_id(root.component),
                                summary=summary, mode='pipeline_blocking_path', witnesses=witnesses,
                                scope={**{k: _display_id(v) for k, v in scope.items()}, 'run_id': _display_id(run),
                                       'started_at': iso(start), 'cutoff': iso(cutoff)})], 'reasons': []}
