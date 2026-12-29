"""Bounded, read-only acquisition from the SQLite telemetry contract.

The reader neither imports the producer nor receives its fault selector. Server
requests supply a signal identifier only. An operator chooses the database at
startup. Each investigation reads a single transactionally consistent snapshot.
"""
from collections import deque
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
import re
import sqlite3
from time import perf_counter

from .data import LIMIT, clean, instant, load, node, require, validate
from .engine import investigate, kind_of, validate_refs

SAFE_ID = re.compile(r"[a-zA-Z0-9_.-]{1,80}")
MAX_NODES = 64
MAX_READS = 152


@contextmanager
def readonly(path):
    db = None
    try:
        db = sqlite3.connect(Path(path).resolve(strict=True).as_uri() + "?mode=ro",
                             uri=True, timeout=2, isolation_level=None)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        # Protect against unexpectedly large datasets and expensive views.
        budget = iter(range(3000))
        db.set_progress_handler(lambda: int(next(budget, None) is None), 1000)
        for table in ("signals", "dependencies", "evidence"):
            if db.execute("SELECT type FROM sqlite_master WHERE name=?", (table,)).fetchone() != ("table",):
                raise ValueError("Expected telemetry tables")
        yield db
    except sqlite3.Error as exc:
        raise ValueError("Cannot read the telemetry store within its query budget.") from exc
    finally:
        if db is not None:
            db.close()


def recent(path):
    """List discovery labels. Never return the raw alert body or a file path."""
    with readonly(path) as db:
        rows = db.execute("SELECT id, at FROM signals ORDER BY at DESC, id DESC LIMIT 28")
        out = []
        for key, stamp in rows:
            if isinstance(key, str) and SAFE_ID.fullmatch(key) and clean(key) == key:
                label = instant(stamp).strftime("%H:%M:%S UTC")
                out.append(dict(id=key, title=f"{label} | Signal {key[-6:]}"))
        return out


def acquire(path, signal, window_minutes=120, *, planner=None):
    require(isinstance(signal, str) and SAFE_ID.fullmatch(signal) and clean(signal) == signal,
            "Invalid signal identifier")
    require(1 <= window_minutes <= 10080, "Invalid observation window")
    log = []
    with readonly(path) as db:
        size = 0

        def read(tool, sql, params, cap):
            nonlocal size
            require(len(log) < MAX_READS, "Evidence read budget exceeded")
            result = []
            for row in db.execute(sql, params):
                size += sum(len(str(x).encode("utf-8")) for x in row)
                require(size <= LIMIT and len(result) < cap, "Evidence page exceeds budget")
                result.append(row)
            log.append(dict(tool=tool, rows=len(result)))
            return result

        rows = read("Open matching alert",
                    "SELECT run_id, component, at, body FROM signals WHERE id=? LIMIT 2", (signal,), 1)
        require(rows, "Unknown signal")
        run, target, end, raw = rows[0]
        alert = load(raw)
        require(isinstance(alert, dict) and (alert.get("id"), alert.get("run_id"),
                alert.get("component"), alert.get("at")) == (signal, run, target, end),
                "Alert identity mismatch")
        # An alert can carry a metric but cannot smuggle its own graph or diagnosis.
        case = validate({k: alert[k] for k in ("id", "run_id", "component", "at", "title", "metric")
                         if k in alert})
        at = instant(end)
        cutoff = at - timedelta(minutes=window_minutes)
        case.update(events=[], checks=[], operations=[], lineage=[])
        visited, pending = set(), deque([target])
        while pending:
            current = pending.popleft()
            if current in visited:
                continue
            require(len(visited) < MAX_NODES, "Dependency traversal budget exceeded")
            visited.add(current)
            links = read("Find upstream dependencies",
                         "SELECT upstream FROM dependencies WHERE run_id=? AND downstream=? "
                         "ORDER BY upstream LIMIT 65", (run, current), 64)
            for (parent,) in links:
                case["lineage"].append({"from": node(parent), "to": current})
                pending.append(parent)
        require(len(case["lineage"]) <= 512, "Too many links")

        def unpack(row):
            component, stamp, category, raw = row
            e = load(raw)
            require(isinstance(e, dict) and (e.get("component"), e.get("at"), e.get("run_id")) ==
                    (component, stamp, run), "Evidence identity mismatch")
            if component in visited and cutoff <= instant(stamp) <= at:
                return e

        for current in sorted(visited):
            rows = read("Read stage events and measurements",
                        "SELECT component, at, category, body FROM evidence WHERE run_id=? AND component=? "
                        "AND category IN ('events','checks','batch') ORDER BY at LIMIT 317",
                        (run, current), 316)
            for row in rows:
                e = unpack(row)
                if e is None:
                    continue
                if row[2] == "batch":
                    require("batch" not in case, "Ambiguous reporting scope")
                    case["batch"] = e
                else:
                    case[row[2]].append(e)

        # Only the alert target and structured blocking references may schedule lookups.
        # No command, file name, query or endpoint is interpreted from text.
        validate(case)
        def lookup(key):
            if key is None:
                hits = read("Read target execution index",
                            "SELECT component, at, category, body FROM evidence WHERE run_id=? AND component=? "
                            "AND category='operations' ORDER BY at LIMIT 65", (run, target), 64)
                rows = [item for row in hits if (item := unpack(row)) is not None]
                for item in rows:
                    node(item.get("trace_id"))
                return rows
            hits = read("Resolve blocking operation",
                        "SELECT component, at, category, body FROM evidence WHERE run_id=? "
                        "AND category='operations' AND json_extract(body,'$.trace_id')=? ORDER BY at LIMIT 257",
                        (run, key), 256)
            scoped = []
            for row in hits:
                e = unpack(row)
                if e is not None:
                    require(e.get("trace_id") == key, "Operation identity mismatch")
                    scoped.append(e)
            return scoped

        if planner is None:
            from .adaptive import Adaptive
            planner = Adaptive()
        planner.plan(case, lookup, cutoff)
        return validate(case), log


def diagnose(path, signal, *, logs=None, config=None, repo=None, budget=32, **settings):
    start = perf_counter()
    from .adaptive import Adaptive
    planner = Adaptive(logs, config, repo, budget)
    snapshot, reads = acquire(path, signal, settings.get("window_minutes", 120), planner=planner)
    report = investigate(snapshot, attribution_hold=planner.hold, **settings)
    planner.finish(report, reads)
    usage = report["usage"]
    usage["analysis_calls"] = usage["tool_calls"]
    usage["source_reads"] = len(reads)
    usage["tool_calls"] += len(reads)
    usage["elapsed_ms"] = round((perf_counter() - start) * 1000, 2)
    report["acquisition"] = {"source": "SQLite", "access": "read-only",
                             "consistent_snapshot": not any((logs,config,repo)), "sqlite_transaction": True, "reads": reads}
    validate_refs(report)
    return report
