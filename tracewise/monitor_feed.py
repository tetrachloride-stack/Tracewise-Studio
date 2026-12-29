"""Read closed hourly buckets directly. No alert table, writes or model calls.

Each component begins with exactly 192 declared healthy hours. The file path
checks every decision in one replay before investigation. The live stdin path
checks the complete dependency window for each new alert, then flushes it.
"""
from collections import deque
from datetime import timedelta
import json
from pathlib import Path
import sys

from . import monitor_lean, verify
from .compiler import CORE, read_plan
from .data import LIMIT, instant, iso, load, require, validate
from .engine import investigate, validate_refs
from .monitor import Monitor, execute, validate_row
from .reports import html

EVIDENCE = {"run_id", "batch", "events", "operations", "checks", "lineage"}
HEADER = {"component", "at", "metrics"}
OPTIONAL = {"age", "deadline"}


def _unpack(item):
    require(isinstance(item, dict) and HEADER <= item.keys() <= HEADER | EVIDENCE | OPTIONAL,
            "Expected an hourly observation with component, at and metrics")
    metrics = item["metrics"]
    require(isinstance(metrics, dict) and metrics.keys() <= set(CORE),
            "Use only the six telemetry fields inside metrics")
    require(isinstance(item["at"], str) and item["at"].endswith(("Z", "+00:00")),
            "Supply a UTC observation time")
    stamp = instant(item["at"])
    case = {k: item[k] for k in EVIDENCE if k in item}
    case.update(component=item["component"], at=iso(stamp))
    # An embedded batch inherits its enclosing observation's scope. Conflicting
    # metadata never silently changes the component, timestamp or run.
    if "batch" in case:
        batch = case["batch"]
        require(isinstance(batch, dict), "Invalid batch")
        batch = dict(batch)
        batch.setdefault("component", case["component"])
        if "run_id" in case:
            batch.setdefault("run_id", case["run_id"])
        require(batch["component"] == case["component"] and
                batch.get("run_id") == case.get("run_id") and
                instant(batch.get("at", case["at"])) == stamp, "Batch scope mismatch")
        case["batch"] = batch
    validate(case)
    for key in ("checks", "events", "operations"):
        items = case.get(key, [])
        require(isinstance(items, list) and len(items) <= (64 if key == "checks" else 314),
                "Invalid scoped evidence")
        for e in items:
            require(isinstance(e, dict) and instant(e.get("at", case["at"])) <= stamp and
                    e.get("run_id", case.get("run_id")) == case.get("run_id"),
                    "Scope or time mismatch in evidence")
    row = dict(metrics)
    row.update({k: item[k] for k in OPTIONAL if k in item})
    return stamp, case, validate_row(row)


def _keys(case, row, lean):
    b = case.get("batch")
    if b is None or not b["complete"]:
        return None
    expected, actual, manifest = (b.get(x) for x in ("expected", "actual", "manifest"))
    if expected is None or actual is None:
        return None
    require(manifest is None or set(expected) <= set(manifest), "Batch exceeds manifest")
    check = verify.check(expected, actual, mode=lean)
    if check["computed"]:
        row["bad_keys"] = sum(check[k] for k in ("missing", "unexpected", "duplicates"))
    return check


def _rolling(plan, frames):
    # For a live check, the earliest frames in this suffix have truncated
    # history. Reconstruct padded votes for those rows, then compare the
    # actual runtime decision on the current tick where history is complete.
    votes = [deque([2] * r.width, maxlen=r.width) for r in plan.rules]
    xs, ys = [], []
    for leaves, decisions in frames:
        xs.append(leaves)
        padded = []
        for r, h in zip(plan.rules, votes):
            h.append(execute(r.tokens, leaves))
            n = h.count(1)
            padded.append(1 if n >= r.need else 0 if n + h.count(2) < r.need else 2)
        ys.append(padded)
    ys[-1] = decisions
    return xs, ys


def _report(plan, case, row, result, keys, serial, certificate, settings):
    # A statistical lead does not establish a hard service bound. A caller
    # supplying age and deadline explicitly declares a freshness limit.
    fired = result["fired"]
    case.update(id=f"monitor-{serial}", title="Monitor | " + ", ".join(fired))
    if row.get("age") is not None and row.get("deadline") is not None:
        case["metric"] = dict(name="Publication age", value=row["age"], unit="min", max=row["deadline"])
    else:
        case["metric"] = dict(name="Triggered monitoring rules", value=len(fired), unit="rules")
    report = investigate(case, **settings)
    details = []
    for r in plan.rules:
        if r.name not in fired:
            continue
        inputs = {field: row.get(field) for field in r.inputs}
        details.append(dict(id=r.name, expression=r.source, need=r.need, width=r.width,
                            severity=r.severity, inputs=inputs))
        ref = f"M{len(details):02d}"
        status = "Lean replay matched" if certificate["formal"] else "Python only"
        metrics = ", ".join(f"{k} {v:.5g}" if v is not None else f"{k} unknown"
                            for k, v in inputs.items())
        text = (f'{plan.version} / {r.name} ({r.severity}). {r.need} of {r.width} hours. '
                f'Current inputs include {metrics}. {status}.')
        report["evidence"].append(dict(id=ref, at=case["at"], source="Compiled monitor", detail=text))
        report["citations"].append(ref)
    report["monitor"] = dict(policy=plan.version, fingerprint=plan.fingerprint, rules=details,
                             values=result["values"], leaves=result["leaves"],
                             decisions=result["decisions"], verification=certificate,
                             key_check=keys)
    validate_refs(report)
    return report


def process(plan, source, lean="auto", window_minutes=120, emit=None, confirm=False):
    """Process binary JSONL. Supply emit(report) for immediate streaming."""
    settings = dict(lean=lean, model="off", window_minutes=window_minutes)
    base = plan
    if confirm:
        from .confirmation import Confirmed, transform
        plan = transform(base)
    width = max(r.width for r in plan.rules)
    live = emit is not None
    states, starts = {}, []
    count = ticks = unknown = retained = 0
    while True:
        raw = source.readline(LIMIT + 1)
        if not raw:
            break
        stamp, case, row = _unpack(load(raw))
        component = case["component"]
        if component not in states:
            require(len(states) < 128, "Too many monitoring components")
            states[component] = dict(warm=[], last=None, active=False, contracts=set(), vm=None,
                                     frames=deque(maxlen=width) if live else [])
        s = states[component]
        if s["last"] is not None:
            require(stamp - s["last"] == timedelta(hours=1),
                    "Expected consecutive, strictly ordered hourly observations per component")
        s["last"] = stamp
        if s["vm"] is None:
            s["warm"].append(validate_row(row, training=True))
            if len(s["warm"]) == 192:
                s["vm"] = (Confirmed if confirm else Monitor)(base, s.pop("warm"))
            continue
        keys = _keys(case, row, lean)
        result = s["vm"].step(row)
        ticks += 1
        require(live or ticks <= 250_000, "Split long replays into separate monitoring files")
        unknown += result["decisions"].count(2)
        s["frames"].append((result["leaves"], result["decisions"]))
        fired = [r.name for r, d in zip(plan.rules, result["decisions"]) if d == 1]
        require(fired == result["fired"], "Decision and rule names disagree")
        # A newly violated explicit contract must surface even when a statistical
        # lead is already active. Aggregate statistical alerts stay deduplicated.
        contracts = {r.name for r in plan.rules if r.name in fired and
                     set(r.inputs).intersection({"bad_keys", "deadline"})}
        start = bool(fired) and (not s["active"] or bool(contracts - s["contracts"]))
        s["contracts"] = contracts
        s["active"] = bool(fired)
        if not start:
            continue
        count += 1
        args = (case, row, result, keys, count)
        if live:
            cert = monitor_lean.verify(plan.programs, [_rolling(plan, s["frames"])], mode=lean)
            emit(_report(plan, *args, cert, settings))
        else:
            retained += len(raw)
            require(retained <= 32 * LIMIT and count <= 4096, "Too many pending reports")
            starts.append(args)
    require(states and all(s["frames"] for s in states.values()),
            "Each component needs 192 healthy hourly rows followed by monitoring data")
    if live:
        return
    traces = [(list(xs), list(ys)) for xs, ys in (zip(*s["frames"]) for s in states.values())]
    cert = monitor_lean.verify(plan.programs, traces, mode=lean)
    return dict(policy=plan.version, fingerprint=plan.fingerprint, verification=cert,
                components=len(states), monitored_hours=ticks, unknown_decisions=unknown,
                alerts=count, reports=[_report(plan, *a, cert, settings) for a in starts])


def command(a):
    """Dispatch the compile and monitor CLI commands. Never overwrite a file."""
    out = Path(a.output) if a.output else None
    if out:
        require(not out.exists() and not out.is_symlink(), "Choose a new output file")
        require(out.suffix.lower() in ((".json",) if a.command == "compile" else (".html", ".json")),
                "Choose a JSON plan or a JSON or HTML monitoring report")
    path = a.args[0] if a.args else None
    if a.command == "compile":
        require(not (path and a.policy), "Supply a policy once")
        plan = read_plan(path or a.policy)
        if a.confirm_noisy:
            from .confirmation import transform
            plan = transform(plan)
        result = plan.describe()
    else:
        plan = read_plan(a.policy)
        if a.dashboard:
            from .monitor_view import watch
            return watch(a,plan,path)
        if path:
            with Path(path).open("rb") as f:
                result = process(plan, f, a.lean, a.window, confirm=a.confirm_noisy)
        elif out:
            result = process(plan, sys.stdin.buffer, a.lean, a.window, confirm=a.confirm_noisy)
        else:
            return process(plan, sys.stdin.buffer, a.lean, a.window, confirm=a.confirm_noisy,
                           emit=lambda r: print(json.dumps(r, allow_nan=False), flush=True))
    if out and out.suffix.lower() == ".html":
        if result["reports"]:
            from .monitor_view import enhance
            text = enhance(html(result["reports"]))
        else:
            text = (f'<!doctype html><meta charset="utf-8"><title>Tracewise monitor</title>'
                    f'<h1>No alert starts</h1><p>Observed {result["monitored_hours"]} component-hours. '
                    f'{result["unknown_decisions"]} decisions lacked sufficient evidence. '
                    f'Execution backend was {result["verification"]["backend"]}.</p>')
    else:
        text = json.dumps(result, indent=2, allow_nan=False)
    if out:
        with out.open("x", encoding="utf-8") as f:
            f.write(text)
        print(f"Saved {out.resolve()}")
    else:
        print(text)
