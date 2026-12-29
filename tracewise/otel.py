"""Project a bounded OTLP JSON trace export to one read-only investigation.

rootSpanId and optional traceId select the failed service in the export.
tracewise.blocked_by is custom instrumentation, never implied by parentage.
The case uses a trace-scoped run pseudonym and span IDs for internal lookups.
https://opentelemetry.io/docs/specs/otlp/
"""
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re

from .data import array, iso, require, validate


def _object(value):
    require(isinstance(value, dict), "Expected OTLP object")
    return value


def _id(value, width=16):
    require(isinstance(value, str) and len(value) == width and
            re.fullmatch("[0-9A-Fa-f]+", value) and int(value, 16), "Invalid trace or span ID")
    return value.lower()


def _number(value, maximum):
    require(type(value) in (int, str) and re.fullmatch("[0-9]{1,20}", str(value))
            and int(value) <= maximum, "Invalid OTLP numeric field")
    return int(value)


def _time(ns):
    return iso(datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ns // 1000))


def _alias(value):
    return sha256(value.encode("utf-8")).hexdigest()[:12]


def _attribute(obj, key, field):
    matches = [a for a in array(obj.get("attributes", []), 256) if _object(a).get("key") == key]
    require(len(matches) < 2, "Duplicate OTLP attribute")
    if not matches:
        return None
    value = _object(matches[0].get("value"))
    require(set(value) == {field}, "Invalid OTLP attribute type")
    return value[field]


def _failure(span):
    status = _number(_object(span.get("status", {})).get("code", 0), 2)
    http = _attribute(span, "http.response.status_code", "intValue")
    if http is None:
        http = _attribute(span, "http.status_code", "intValue")
    if http is not None:
        http = _number(http, 599)
        require(http >= 100, "Invalid HTTP status")
    return status == 2 or (http is not None and http >= 400), http


def from_trace(document: dict) -> dict:
    """Read an export without opening a collector or interpreting log text."""
    root = _id(_object(document).get("rootSpanId"))
    selected = _id(document["traceId"], 32) if "traceId" in document else None
    traces = defaultdict(dict)
    count = 0
    for index, resource in enumerate(array(document.get("resourceSpans"), 256)):
        meta = _object(_object(resource).get("resource", {}))
        service = _attribute(meta, "service.name", "stringValue")
        require(service is None or isinstance(service, str) and 0 < len(service) <= 512, "Invalid service")
        component = "service_" + _alias(service) if service else f"resource_{index + 1}"
        for scope in array(resource.get("scopeSpans", []), 256):
            for span in array(_object(scope).get("spans", []), 256):
                count += 1
                require(count <= 1024, "OTLP export exceeds span limit")
                tid = _id(_object(span).get("traceId"), 32)
                if selected and tid != selected:
                    continue
                sid = _id(span.get("spanId"))
                spans = traces[tid]
                require(sid not in spans and len(spans) < 256, "Duplicate span ID or oversize trace")
                parent = span.get("parentSpanId", "")
                end = _number(span.get("endTimeUnixNano"), 2**64-1)
                require(end and _number(span.get("startTimeUnixNano", 0), end) <= end, "Invalid span interval")
                spans[sid] = (span, component, _id(parent) if parent != "" else None, end)

    candidates = [tid for tid, values in traces.items() if root in values]
    require(len(candidates) == 1, "Select exactly one root span using rootSpanId and traceId")
    tid = candidates[0]
    spans = traces[tid]
    origin, target, _, cutoff = spans[root]
    require(_failure(origin)[0], "Select a failed service span")
    run = "run_" + _alias(tid)
    children = defaultdict(list)
    for sid, (_, _, parent, end) in spans.items():
        if parent and end <= cutoff:
            children[parent].append(sid)
    todo, seen, edges = deque([root]), {root}, set()
    while todo:
        sid = todo.popleft()
        for child in children[sid]:
            require(child not in seen, "Cyclic span ancestry")
            seen.add(child)
            todo.append(child)
            if spans[child][1] != spans[sid][1]:
                edges.add((spans[child][1], spans[sid][1]))

    # Keep all structural edges, but expose operation details only along
    # unambiguous failure pointers. A missing or later child breaks the chain.
    records = []
    sid = root
    while True:
        span, component, _, end = spans[sid]
        record = dict(component=component, at=_time(end), run_id=run, kind="failed")
        if sid != root:
            record["trace_id"] = sid
        records.append(record)
        pointer = _attribute(span, "tracewise.blocked_by", "stringValue")
        if pointer is None:
            _, http = _failure(span)
            if http and http >= 400:
                record.update(status=http, detail=f"OpenTelemetry HTTP status {http}.")
            break
        child = _id(pointer)
        if child not in children[sid] or spans[child][3] > end or not _failure(spans[child][0])[0]:
            break
        record["blocked_by"] = child
        sid = child
    return validate(dict(
        id="otel_" + _alias(tid + root), title="OpenTelemetry | Failed service span",
        at=_time(cutoff), component=target, run_id=run, events=records[:1], operations=records[1:],
        lineage=[{"from": child, "to": parent} for child, parent in sorted(edges)],
    ))
