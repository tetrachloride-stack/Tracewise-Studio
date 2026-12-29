"""Bounded, offline Studio intake. Uploaded strings never select paths or tools."""
import csv
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import math
import re

from .data import instant, iso
from .intake24 import INTAKE_SCHEMA, normalize_external_identity, prepare_intake
from .qwen14 import PRIVATE
from .remediation23 import PATH, REPOSITORY, RESOURCE, ROLE, _principal, _safe_path
from .retrieval19 import _safe
from .sources23 import BundleSource, MAX_RECORDS

MAX_BYTES = 1024 * 1024
FORMATS = ('json', 'jsonl', 'csv', 'txt', 'log')
_REVIEW_KINDS = {'schema_mismatch', 'schema_contract', 'workflow_failure',
                 'iam_denial', 'iam_change', 'iam_prior_policy', 'iam_prior_success'}
ALIASES = {'timestamp':'at', 'event_time':'at', 'time':'at', 'service':'component',
           'observed_time':'observed_at', 'observation_time':'observed_at', 'op_id':'operation_id',
           'record_id':'id', 'msg':'message', 'state':'status'}
_TEXT = {'message', 'detail', 'error', 'text', 'reason', 'exception_type'}
_FLAT_SIGNALS = _TEXT | {'kind', 'status', 'http_status', 'grpc_status', 'error_code', 'level', 'event'}
_PRIVATE_KEY = re.compile(r'(?i)(?:^|[_.-])(?:passw(?:or)?d|pwd|token|api[_-]?key|secret|authorization|'
                          r'email|phone|user(?:name)?|cookie|credential|private[_-]?key)(?:$|[_.-])')
_UNSAFE = re.compile(r'(?i)[<>]|\b(?:override|act as|follow these|forget prior|send credentials|'
                     r'reveal|system prompt|disregard|obey|run command|approve this|sudo|powershell)\b|'
                     r'\b(?:token|pwd|contact|address|email|phone|mobile|username|full name|customer name)\s+\S')
_TIMES = {'at', 'observed_at', 'onset_at', 'started_at', 'signal_at', 'valid_from', 'valid_until'}
_PATHS = {'repo':REPOSITORY,'path':PATH,'policy_path':PATH,'resource':RESOURCE,'role':ROLE,'table':RESOURCE}
_SCOPE = ('attempt_id', 'operation_id', 'trace_id', 'span_id')


class UploadError(ValueError):
    """A fixed user-facing message without fragments of uploaded data."""


def _require(condition, message):
    if not condition:
        raise UploadError(message)


def _object(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs), 'Remove duplicate keys from each JSON object.')
    return result


def _shape(obj, depth=0):
    _require(depth <= 24, 'The input is too deeply nested.')
    if isinstance(obj, dict):
        _require(len(obj) <= 256, 'Too many fields in one object.')
        for k, v in obj.items():
            _require(0 < len(k) <= 128 and k.isprintable(), 'Use short, printable field names.')
            _shape(v, depth + 1)
    elif isinstance(obj, list):
        _require(len(obj) <= 10000, 'An input list is too long.')
        for v in obj:
            _shape(v, depth + 1)
    elif isinstance(obj, float):
        _require(math.isfinite(obj), 'Use only finite numbers.')
    elif isinstance(obj, str):
        _require(len(obj) <= 65536 and '\x00' not in obj, 'A field exceeds 65,536 characters or contains binary data.')
        obj.encode('utf-8')  # Escaped lone surrogates are invalid input.


def _json(text):
    try:
        value = json.loads(text, object_pairs_hook=_object)
    except json.JSONDecodeError:
        raise UploadError('Invalid JSON. Check the selected format, quotes and brackets.') from None
    _shape(value)
    return value


def _safe_line(value, size=240):
    if not isinstance(value, str) or len(value) > 4096 or _UNSAFE.search(value) or PRIVATE.search(value):
        return ''
    # Check before shortening. A secret-bearing suffix invalidates the whole line.
    return _safe(value, 4096)[:size]


def _scrub(value, key=''):
    """Remove opaque payloads and mask non-displayable fields before investigation."""
    if isinstance(value, dict):
        return {k:_scrub(v, k) for k,v in value.items() if not _PRIVATE_KEY.search(k)}
    if isinstance(value, list):
        return [_scrub(v,key) for v in value]
    if not isinstance(value, str):
        return value
    if key in _TIMES:
        return iso(instant(value))
    if key in _PATHS:
        return _safe_path(_PATHS[key], value, prefix_slashes=key in ('resource','table')) or ''
    if key == 'prior_run_id' and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}',value):
        return _safe_line(value) or 'prior-' + sha256(value.encode()).hexdigest()[:14]
    if key == 'principal':
        # Match related policy records under the same service account alias.
        return _principal(value) or None
    if key in ('trace_id', 'span_id', 'blocked_span_id') and re.fullmatch(r'[0-9a-fA-F]{16}(?:[0-9a-fA-F]{16})?', value):
        return value
    text = _safe_line(value, 4096)
    if not text and value and key in ('id','case_id','run_id','component', *_SCOPE):
        # Keep opaque identities joinable without emitting their raw form.
        if _UNSAFE.search(value) or PRIVATE.search(value):
            raise UploadError('Use non-sensitive run, component and evidence identifiers.')
        return normalize_external_identity(value)
    return text


def _fields(row):
    _require(isinstance(row,dict), 'Supply one JSON object per execution record.')
    result = {}
    for name, value in row.items():
        key = name.strip().lower().replace('-', '_').replace(' ', '_')
        key = ALIASES.get(key,key)
        _require(key and key not in result, 'Remove blank or repeated columns and aliases.')
        result[key] = value
    return result


def _csv(text):
    reader = csv.reader(io.StringIO(text, newline=''), strict=True)
    header = next(reader, [])
    _require(1 <= len(header) <= 128 and len(header)==len(set(header)), 'Use a single CSV header with unique column names.')
    _fields(dict.fromkeys(header))
    records = []
    for cells in reader:
        if not cells:
            continue
        _require(len(cells)==len(header), 'Each CSV row must match the header. Quote messages containing commas.')
        records.append({k:v.strip() for k,v in zip(header, cells) if v.strip()})
        _require(len(records) <= MAX_RECORDS, 'Upload at most 256 records for one incident.')
    return records


def _lines(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    _require(0 < len(lines) <= MAX_RECORDS, 'Supply 1 to 256 non-empty log lines.')
    return lines


def _time(value):
    try:
        return instant(value)
    except ValueError:
        raise UploadError('Use ISO 8601 timestamps with a time zone, such as 2026-01-10T08:00:00Z.') from None


def _flat(rows, key, fmt, warnings):
    _require(isinstance(rows,list) and 0 < len(rows) <= MAX_RECORDS,
             'Supply 1 to 256 execution records for one incident.')
    times, records, preview, seen = [], [], [], set()
    scopes, components, cases, missing = set(), set(), set(), set()
    for index, raw in enumerate(rows,1):
        row = _fields(raw)
        _require(row.keys() & _FLAT_SIGNALS, 'Supply execution records with a status, error or message field.')
        original = row.pop('event', {})
        _require(isinstance(original, dict), 'Use an object for each nested event.')
        for k,v in original.items():
            _require(k not in row or row[k] == v, 'Resolve inconsistent event and record fields.')
            row[k] = v
        row = {k:v for k,v in row.items() if v not in ('',None)}
        for k in ('id','case_id','run_id','component',*_SCOPE):
            if type(row.get(k)) is int:
                row[k] = str(row[k])
            if k in row:
                _require(isinstance(row[k],str),'Use a string or integer for each record identifier.')
        _require('review' not in row or isinstance(row['review'],dict), 'Supply structured review facts in JSON.')
        body = next((row[k] for k in ('detail','message','error','text','reason','status') if isinstance(row.get(k),str)), '')
        if len(preview) < 8:
            preview.append(_safe_line(body,180) or '[withheld]')
        for field in ('at','observed_at'):
            if field in row:
                stamp = _time(row[field])
                row[field] = iso(stamp)
                times.append(stamp)
            else:
                missing.add(field)
        if 'at' in row and 'observed_at' in row:
            _require(_time(row['observed_at']) >= _time(row['at']), 'Observation time cannot precede event time.')
        for field in ('run_id','component'):
            if not row.get(field):
                missing.add(field)
        if row.get('component'):
            components.add(row['component'])
        if row.get('case_id'):
            cases.add(row['case_id'])
        if row.get('run_id'):
            scopes.add(row['run_id'])
        if not (row.get('trace_id') and row.get('span_id')):
            missing.update(k for k in ('attempt_id','operation_id') if not row.get(k))
        row.setdefault('id', f'upload-row-{index}')
        _require(row['id'] not in seen, 'Supply a distinct ID for every record.')
        seen.add(row['id'])
        row.setdefault('purpose', 'failure')
        row.setdefault('source', f'Uploaded {fmt.upper()} record {index}')
        if body and not row.get('detail'):
            row['detail'] = body
        records.append(row)
    _require(len(cases) <= 1, 'Split different incidents into separate files.')
    component = next(iter(components)) if len(components)==1 else 'unbound-upload'
    alert = dict(id=next(iter(cases),key),component=component,at=iso(max(times) if times else datetime.now(timezone.utc)))
    if not times:
        warnings.append('The decision cutoff is the local import time. No event time was supplied.')
    if missing:
        warnings.append('Add the missing fields to bind this evidence: '+', '.join(sorted(missing))+'.')
    if len(scopes)>1 or len(components)>1:
        warnings.append('Several runs or components were supplied. Select one target in an intake envelope.')
    # Incomplete flat records cannot prove a unique attempt. Keep descriptive
    # excerpts outside the evidence catalog, never synthesize binding fields.
    bound = not missing and len(scopes)==len(components)==1
    doc = dict(schema=INTAKE_SCHEMA,alert=alert,sources=[dict(kind='records',records=records if bound else [])])
    return doc, len(records), preview


def _envelope(document):
    if document.get('schema') == INTAKE_SCHEMA:
        _require('records' not in document, 'Use sources with the native alert intake format.')
        return {k:document[k] for k in ('schema','alert','sources') if k in document}
    _require('schema' not in document and 'alert' in document and 'records' in document and 'sources' not in document,
             'Supply a Tracewise intake, an alert with records, or a flat execution record.')
    alert = document['alert'].copy()
    target = dict(alert.get('target', {}))
    _require(target.get('provider','export') == 'export', 'Use a native intake envelope for provider captures.')
    for key, value in alert.get('pipeline_scope', {}).items():
        _require(key not in target or target[key] == value, 'Reconcile the target and pipeline scope.')
        target[key] = value
    target['provider'] = 'export'
    alert['target'] = target
    return dict(schema=INTAKE_SCHEMA,alert=alert,sources=[dict(kind='records',records=document['records'])])


def _normalize(doc):
    captures = doc.get('sources', [])
    _require(isinstance(captures,list), 'Supply sources as a list.')
    count, seen = 0, set()
    for cap in captures:
        _require(isinstance(cap,dict), 'Each source must be an object.')
        if cap.get('kind') != 'records':
            # Native provider projections are built by prepare_intake from the
            # captured payload only. Never use a live connector for uploads.
            count += 1
            continue
        rows = cap.get('records')
        _require(isinstance(rows,list),'Supply each collection of records as a list.')
        count += len(rows)
        _require(count <= MAX_RECORDS,'Upload at most 256 records for one incident.')
        for row in rows:
            _require(isinstance(row,dict),'Every record must be a JSON object.')
            if 'review' in row:
                fact=row['review']
                _require(isinstance(fact,dict) and fact.get('kind') in _REVIEW_KINDS and isinstance(fact.get('fields'),dict),
                         'Use a supported review kind with structured fields.')
                fields = fact['fields']
                event = row.get('event', row)
                _require(isinstance(event, dict), 'Use an object for the execution event.')
                if fact['kind'] in ('schema_mismatch', 'iam_denial'):
                    _require(fields.get('source_record_id',row.get('id')) == row.get('id'),
                             'The review must cite the record containing the failure.')
                if fact['kind'] == 'schema_mismatch':
                    for key in ('expected_type','actual_type','column','field','dataset'):
                        target = 'column' if key == 'field' else key
                        if key in event and target in fields:
                            a, b = event[key], fields[target]
                            if key in ('expected_type','actual_type') and isinstance(a,str) and isinstance(b,str):
                                a, b = a.upper(), b.upper()
                            _require(a == b, 'Reconcile the schema review with the recorded column and types.')
            rid = row.get('id')
            _require(isinstance(rid,str) and rid not in seen,'Supply a distinct ID for every record.')
            seen.add(rid)
    _require(count<=MAX_RECORDS,'Upload at most 256 records for one incident.')
    bundle = prepare_intake(doc)
    # The native adapter validates identities before they are displayed. Filter
    # arbitrary capture prose and structured fact text once more for this UI.
    bundle['records'] = [_scrub(row) for row in bundle['records']]
    bundle['alert'] = _scrub(bundle['alert'])
    BundleSource(bundle)
    return bundle, count


def parse_upload(text: str, fmt: str):
    """Return one normalized bundle and a bounded, display-only summary."""
    try:
        _require(isinstance(text,str) and fmt in FORMATS,'Choose a JSON, JSONL, CSV, LOG or TXT file.')
        _require(len(text) <= MAX_BYTES and len(text.encode('utf-8')) <= MAX_BYTES,'The upload limit is 1 MiB.')
        text=text.removeprefix('\ufeff')
        _require(text.strip() and '\x00' not in text,'Choose a non-empty UTF-8 text file.')
        key='upload-'+sha256(text.encode('utf-8')).hexdigest()[:14].translate(str.maketrans('0123456789','ghijklmnop'))
        warnings=[]
        if fmt=='json':
            obj=_json(text)
        elif fmt=='csv':
            obj=_csv(text)
        elif fmt=='jsonl':
            obj=[_json(line) for line in _lines(text)]
        else:
            obj=[{'message':line} for line in _lines(text)]
        if isinstance(obj,dict) and ('schema' in obj or 'alert' in obj):
            bundle,count=_normalize(_envelope(obj))
            preview=[]
            for record in bundle['records'][:8]:
                body = record.get('event',{}).get('detail') or record.get('message') or record.get('source')
                preview.append(_safe_line(body,180) or '[withheld]')
        else:
            if isinstance(obj,dict):
                obj=obj['records'] if set(obj)=={'records'} else [obj]
            if isinstance(obj,list) and obj and all(isinstance(r,dict) for r in obj):
                _require(len(obj) <= MAX_RECORDS,'Upload at most 256 records for one incident.')
                keys = [_fields(row).keys() for row in obj]
                if all({'at','value'} <= k and not k & {'status','attempt_id','run_id'} for k in keys):
                    from .upload_metric26 import from_points
                    return from_points(obj,fmt)
            doc,count,preview=_flat(obj,key,fmt,warnings)
            bundle,_=_normalize(doc)
        intake=bundle['meta']['intake']
        if intake['status']!='resolved':
            intake['evidence_requests']=list(dict.fromkeys([*warnings,*intake['evidence_requests']]))
        warnings.extend(intake['evidence_requests'])
        return bundle,dict(format=fmt, records=count, admitted=len(bundle['records']), status=intake['status'],
                           warnings=list(dict.fromkeys(warnings)),cutoff=bundle['alert']['at'],
                           component=bundle['alert']['component'],preview=preview)
    except UploadError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError, UnicodeError, OverflowError,
            IndexError, AttributeError, csv.Error):
        raise UploadError('Invalid incident data. Check field types, timestamps, identifiers and native record structure.') from None
