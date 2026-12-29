"""Evidence-driven tool selection. File paths are operator inputs, never model outputs.

Scope comes exclusively from the telemetry store. Lookups can add observations,
but only the existing decision engine can publish a finding or invoke Lean.
"""
from collections import Counter
import math
import re
from pathlib import Path

from .data import LIMIT, ancestors, clean, instant, iso, load, node, require, validate
from .engine import kind_of, validate_refs
from .inquiry import UNSAFE, signature

KEY = re.compile(r"[a-zA-Z][\w.-]{0,79}", re.ASCII)
PRIVATE = re.compile(r"secret|password|token|credential|private|api.key|cookie|address|email|phone|user.name", re.I)
FIELDS = {"run_id", "component", "at", "kind", "trace_id", "blocked_by", "operation",
          "status", "setting", "detail", "actual", "expected"}
TOOLS = {
    "target_index": "Read target execution index",
    "lookup": "Resolve blocking operation",
    "logs": "Find a missing operation in service logs",
    "target": "Check target execution logs",
    "context": "Search for a matching failure record",
    "config": "Read effective configuration",
    "history": "Compare the deployed Git contract",
}
COST = {"target_index": 1, "lookup": 1, "logs": 2, "target": 2, "context": 2, "config": 2, "history": 5}


def scalar(x):
    return ((type(x) in (int, float) and abs(x) < 1e18 and math.isfinite(x))
            or type(x) is bool or (isinstance(x, str) and 0 < len(x) <= 512))


def equivalent(a, b):
    return (type(a) is bool) == (type(b) is bool) and a == b


def _read_page(path, case, cutoff, components):
    """Closed, append-only pages. Refuse a partial tail or ambiguous JSON."""
    path = Path(path)
    require(path.is_file(), "Expected an ordinary local telemetry file")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "Rotate the telemetry page")
    rows = []
    for i, line in enumerate(raw.splitlines()):
        require(i < 20000 and len(line) <= 65536, "Telemetry record budget exceeded")
        if not line.strip():
            continue
        item = load(line)
        require(isinstance(item, dict), "Invalid telemetry record")
        if item.get("run_id") != case["run_id"] or item.get("component") not in components:
            continue
        if cutoff <= instant(item.get("at")) <= instant(case["at"]):
            rows.append(item)
            require(len(rows) <= 1024, "Too many relevant telemetry records")
    return rows


def _event(row):
    event = {k: v for k, v in row.items() if k in FIELDS}
    # A literal message cannot create a scheduling pointer. Retain a cleaned
    # diagnostic for local classification. Never render arbitrary instructions.
    message = clean(event.get("detail"), 400)
    if UNSAFE.search(message) or re.search(r'\b(?:trace(?:_id)?|blocked_by)\s*[:=]', message, re.I):
        message = ""
    event["detail"] = message
    if event.get("kind","").lower()=="config" and event.get("setting"):
        # Retain only until the private provenance check below.
        event["detail"] = ""
    elif event.get("kind") in ("config", "schema", "quality"):
        a, b = event.get("expected"), event.get("actual")
        if scalar(a) and scalar(b) and not equivalent(a, b):
            event.update(expected="declared value", actual="different recorded value")
        else:
            event.pop("actual", None)
            event.pop("expected", None)
    else:
        event.pop("expected", None)
        event.pop("actual", None)
    validate({"at":event["at"], "component":event["component"], "events":[event]})
    return event


def _same_failure(a, b):
    """A mirrored generic failure may gain fields, never overwrite a contradiction."""
    if not a.get("trace_id") or a.get("trace_id") != b.get("trace_id"):
        return False
    if a["component"] != b["component"] or instant(a["at"]) != instant(b["at"]):
        return False
    if any(a.get(k) and b.get(k) and a[k] != b[k] for k in ("setting", "blocked_by", "operation")):
        return False
    ka, kb = kind_of(a), kind_of(b)
    if ka == kb and ka not in ("schema", "quality", "config"):
        sa, sb = signature(clean(a.get("detail"))), signature(clean(b.get("detail")))
        return not (sa and sb and not set(sa).intersection(sb))
    if a.get("setting") and kb != "failed":
        return False
    return ka == "failed" and kb not in ("success", "warning", "info", "deploy")


class Adaptive:
    def __init__(self, logs=None, config=None, repo=None, budget=32):
        require(type(budget) is int and 1 <= budget <= 64, "Adaptive budget must be 1 to 64")
        self.paths = {"logs": logs, "config": config, "history": repo}
        self.max_steps = budget
        self.pages = {}
        self.done = set()
        self.decisions = []
        self.gaps = []
        self.bindings = {}
        self.proof = []
        self.stop = ""
        self.git_calls = 0
        self.hold = False
        self.origin = set()
        self.claims = {}
        self.checked = set()

    def record(self, source, detail, at, status, action, options, reason, rows):
        rid = "S%02d" % (len(self.decisions) + 1)
        self.decisions.append(dict(id=rid, action=action, tool=TOOLS[action], source=source,
                                   detail=detail, at=at, status=status, reason=reason,
                                   alternatives=[TOOLS[x[1]] for x in options[1:]], rows=rows))
        return rid

    def plan(self, case, lookup, cutoff):
        graph = case["lineage"]
        target = case["component"]
        relevant = ancestors(graph, target)
        at = case["at"]
        stops = ("success", "warning", "info", "late", "other", "deploy")

        def page(source):
            if source not in self.pages:
                self.pages[source] = _read_page(self.paths[source], case, cutoff, relevant)
            return self.pages[source]

        def withhold_unpinned(rows):
            # A typed event is still a claim when a specific setting is named.
            # Its required/observed pair must agree with independent sources.
            for row in rows:
                if id(row) in self.checked or not row.get("setting") or (kind_of(row)!="config" and
                        (kind_of(row)!="failed" or not any(k in row for k in ("expected","actual")))):
                    continue
                self.claims[id(row)] = (row.pop("expected", None), row.pop("actual", None))
                row.update(kind="failed",detail="")
                row.pop("status",None)

        while True:
            withhold_unpinned(case["events"] + case["operations"])
            options = []
            def offer(priority, action, key, event, why):
                if (action, key) not in self.done:
                    options.append((priority - COST[action], action, key, event, why))

            current = [e for e in case["events"] if e["component"] == target
                       and kind_of(e) not in ("warning", "info", "deploy", "late", "other")]
            failures = [e for e in current if kind_of(e) not in stops]
            if not current and not case.get("batch",{}).get("complete"):
                offer(92, "target_index", target, None,
                      "No terminal event was published. Check the target's own indexed attempts for this run.")
            if not failures and self.paths["logs"] and not case.get("batch",{}).get("complete"):
                offer(80, "target", target, None,
                      "Check for a later failure or recovery before closing the alert." if current else
                      "The signal has no terminal target record. Look for execution evidence.")
            # Recompute the frontier after every action. Follow only explicitly
            # observed links. A new log row can open a new SQL query and vice versa.
            frontier = []
            for e in failures:
                recovered = any(kind_of(other) == "success" and instant(other["at"]) >= instant(e["at"])
                                and e.get("operation") == other.get("operation") and
                                (e.get("operation") or e.get("trace_id") == other.get("trace_id"))
                                for other in current)
                if not recovered:
                    frontier.append(e)
            frontier.sort(key=lambda x: instant(x["at"]), reverse=True)
            seen = set()
            for e in frontier:
                if id(e) in seen:
                    continue
                seen.add(id(e))
                tid = e.get("trace_id")
                if (self.paths["logs"] and tid and id(e) not in self.origin and kind_of(e) not in stops):
                    offer(96 if not e.get("blocked_by") else 70, "context", tid, e,
                          "Check this exact attempt in the service log for contradictory or more specific evidence.")
                if kind_of(e) != "failed":
                    continue
                link = e.get("blocked_by")
                slot = id(e)
                if link:
                    node(link)
                    found = [s for s in case["operations"] + case["events"] if s.get("trace_id") == link]
                    if ("lookup", link) not in self.done:
                        if sum(a == "lookup" for a, _ in self.done) < 12:
                            offer(100, "lookup", link, e, "The failed stage named a blocker. Check its indexed operation first.")
                        else:
                            self.hold = True
                            self.gaps.append("Split the trace into shorter verified segments to check the remaining links.")
                    elif self.paths["logs"] and not found:
                        offer(95, "logs", link, e, "The operation index did not resolve the pointer. Search the scoped service log.")
                    elif len(found) == 1:
                        hit = found[0]
                        if (instant(hit["at"]) <= instant(e["at"]) and
                                hit["component"] in ancestors(graph, e["component"])):
                            frontier.append(hit)
                    continue
                setting = e.get("setting")
                if isinstance(setting, str) and KEY.fullmatch(setting):
                    if not self.paths["config"]:
                        self.gaps.append("Supply the effective configuration for the failed operation.")
                    elif ("config", slot) not in self.done:
                        offer(90, "config", slot, e, "This failure names a setting. Check the value in effect when the operation ran.")
                    elif slot in self.bindings:
                        if self.paths["history"]:
                            offer(85, "history", slot, e, "The snapshot identifies a deployment. Test its contract at that exact revision.")
                        else:
                            self.gaps.append("Supply the local Git repository for the recorded configuration revision.")
                if self.paths["logs"] and not e.get("trace_id") and e["component"] == target and not setting:
                    offer(50, "target", target, e, "The target failure has no pointer. Look for a uniquely matching attempt.")

            if self.hold:
                self.stop = "An outstanding conflict or scope limit prevents a unique attribution."
                break
            if not options:
                self.stop = "No further supported read can distinguish the remaining hypotheses."
                break
            if len(self.decisions) >= self.max_steps:
                self.hold = True
                self.stop = "Reached the configured evidence budget."
                self.gaps.append("The evidence budget ended before all available checks ran.")
                break
            options.sort(key=lambda x: -x[0])
            _, action, key, e, why = options[0]
            self.done.add((action, key))
            source = {"target_index":"SQL index", "lookup":"SQL index", "config":"Runtime configuration", "history":"Git history"}.get(
                action, "Service log")
            def note(detail, rows=0, status="observed", stamp=None):
                return self.record(source, detail, stamp or at, status, action, options, why, rows)
            try:
                if action == "target_index":
                    rows = lookup(None)
                    case["events"].extend(rows)
                    note(f"Found {len(rows)} scoped target operations.", len(rows),
                         "observed" if rows else "empty")
                elif action == "lookup":
                    rows = lookup(key)
                    case["operations"].extend(rows)
                    note(f"The index returned {len(rows)} scoped operation records.", len(rows),
                         "observed" if rows else "empty")
                elif action in ("logs", "context", "target"):
                    data = page("logs")
                    if action == "target":
                        hits = [_event(r) for r in data if r["component"] == target]
                    else:
                        hits = [_event(r) for r in data if r.get("trace_id") == key]
                    require(len(hits) <= 64, "Large candidate set")
                    withhold_unpinned(hits)
                    self.origin.update(id(row) for row in hits)
                    if action == "logs":
                        case["operations"].extend(hits)
                    elif e is None:
                        case["events"].extend(hits)
                    elif len(hits) == 1 and (_same_failure(e, hits[0]) or
                            (action == "target" and instant(e["at"]) == instant(hits[0]["at"]) and
                             kind_of(hits[0]) == "failed" and hits[0].get("operation") == e.get("operation"))):
                        # Do not merge differing source times or executions.
                        if id(hits[0]) in self.claims:
                            incoming=self.claims[id(hits[0])]
                            if id(e) in self.claims and incoming!=self.claims[id(e)]:
                                self.hold=True
                                self.gaps.append("Reconcile different setting claims for the same execution.")
                            self.claims[id(e)]=incoming
                        e.update({k:v for k,v in hits[0].items() if v not in (None,"")})
                        self.origin.add(id(e))
                    elif action=="target" and hits and all(kind_of(z) in ("info","warning","deploy") for z in hits):
                        # Background context alone cannot prove causation.
                        case["events"].extend(hits)
                    elif hits:
                        self.hold = True
                        self.gaps.append("Resolve inconsistent observations for the failed operation.")
                    status = "conflict" if self.hold else ("observed" if hits else "empty")
                    if len(hits)==1:
                        kind = kind_of(hits[0])
                        message = f"Matched one {kind.replace('_',' ')} record in the current run."
                    else:
                        message = f"Found {len(hits)} matching log records in the incident window."
                    note(message, len(hits), status, hits[0]["at"] if len(hits)==1 else None)
                elif action == "config":
                    hits = [r for r in page("config") if r["component"] == e["component"]
                            and instant(r["at"]) <= instant(e["at"])]
                    latest = max((instant(r["at"]) for r in hits), default=None)
                    rows = [r for r in hits if instant(r["at"]) == latest]
                    setting = e["setting"]
                    if len(rows) != 1 or not isinstance(rows[0].get("values"), dict) or not scalar(
                            rows[0]["values"].get(setting)):
                        note("No unique effective value is available at the failure time.", len(rows), "incomplete")
                        self.gaps.append("Obtain a unique, timestamped configuration value for the failed component.")
                        continue
                    snap = rows[0]
                    label = "the named setting" if PRIVATE.search(setting) else clean(setting)
                    ref = note(f"The failed component recorded an effective value for {label}. Values are withheld.",
                               1, stamp=snap["at"])
                    self.bindings[key] = (snap, ref)
                elif action == "history":
                    from .history import inspect_history
                    snap, config_ref = self.bindings[key]
                    pinned = snap.get("revision")
                    if not isinstance(pinned, str) or not re.fullmatch(r"[a-fA-F0-9]{40}", pinned):
                        note("No full deployed revision was recorded.", status="incomplete")
                        self.gaps.append("Obtain the immutable deployed Git revision.")
                        continue
                    info = inspect_history(self.paths["history"], pinned, snap["at"], e["component"], e["setting"])
                    self.git_calls += info.get("calls", 0)
                    if info.get("status") != "ok" or not scalar(info.get("expected")):
                        note("The pinned contract could not be verified at the observation time.", status="unavailable")
                        self.gaps.append("Check out the referenced history locally and verify the deployed contract.")
                        continue
                    self.checked.add(id(e))
                    required, observed = info["expected"], snap["values"][e["setting"]]
                    claimed = self.claims.get(id(e), (None,None))
                    if any(value is not None and (not scalar(value) or not equivalent(value,truth))
                           for value,truth in zip(claimed,(required,observed))):
                        self.hold=True
                        note("The failure record conflicts with the snapshot or pinned contract.",1,"conflict")
                        self.gaps.append("Resolve the conflict between the configuration claim and the independently verified values.")
                        continue
                    match = equivalent(required, observed)
                    delta = {True:"The requirement changed from its first parent.",
                             False:"The first parent had the same requirement.",
                             None:"No comparable first parent was available."}[info.get("changed")]
                    state = "agrees with" if match else "differs from"
                    ref = note(f"The effective value {state} contracts.json at {pinned[:12]}. {delta}",
                               1, "matched" if match else "mismatch", info["committed_at"])
                    if not match:
                        e.update(kind="config", expected="the deployed contract", actual="a different runtime value",
                                 detail="The failed operation identifies this setting. The deployed and effective values differ.")
                        self.proof.extend([config_ref, ref])
                    else:
                        e["detail"] = ""
            except (OSError, ValueError, TypeError, RecursionError, OverflowError, KeyError):
                if action in ("lookup","target_index"):
                    raise
                if action in ("logs","context","target"):
                    self.hold = True
                note("The source was unavailable or failed validation. No value was inferred.", status="unavailable")
                self.gaps.append(f"Retrieve a complete, valid {source.lower()} for this run.")
            validate(case)
        return case

    def finish(self, report, reads):
        index = {x["id"]: x for x in self.decisions}
        actions = []
        for d in self.decisions:
            report["evidence"].append(dict(id=d["id"], source=d["source"],
                                           at=iso(instant(d["at"])), detail=d["detail"]))
            actions.append(dict(action=d["tool"], reason=d["reason"]+" "+d["detail"], refs=[d["id"]]))
            if d["action"] not in ("lookup","target_index"):
                reads.append(dict(tool=d["tool"], rows=d["rows"]))
            if d["status"] in ("matched","mismatch"):
                report["hypotheses"].append(dict(name="Effective setting violates its deployed contract",
                    status="refuted" if d["status"] == "matched" else "supported",
                    reason=d["detail"], refs=[d["id"]]))
        refs = []
        if report["cause_status"] in ("confirmed","likely") and not self.hold:
            refs = [d["id"] for d in self.decisions if d["action"] == "logs" and d["rows"] == 1
                    and d["status"] == "observed"]
        if report["cause_code"] == "config":
            refs.extend(self.proof)
        if refs:
            report["citations"] = list(dict.fromkeys(report["citations"] + refs))
            report["chain"][0]["refs"] = list(dict.fromkeys(report["chain"][0]["refs"] + refs))
        if refs:
            for item in report["graph"]["nodes"]:
                if item["id"] == report["component"]:
                    item["refs"] = list(dict.fromkeys(item["refs"] + refs))
        report["trace"][1:1] = actions
        report["missing"] = list(dict.fromkeys(report["missing"] + self.gaps))
        report["evidence"].sort(key=lambda x: instant(x["at"]))
        report["planner"] = dict(policy="evidence priority with bounded costs", budget=self.max_steps,
                                  decisions=list(index.values()), stop=self.stop, attribution_hold=self.hold,
                                  sources=dict(Counter(d["source"] for d in self.decisions)))
        report["usage"]["git_process_calls"] = self.git_calls
        validate_refs(report)
