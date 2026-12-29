"""Human review plans. No filesystem, repo, subprocess or network access.

Only an operator-provided JSON snapshot can supply a file and line. A verified
runtime comparison must predate the failure. Never infer a path from a log,
change a contract to match a bad runtime, or use past incidents as authority.
"""
from datetime import timedelta
import re

from .adaptive import PRIVATE
from .data import clean, instant, iso, load
from .inquiry import UNSAFE
from .playbooks import BOOKS


# Conditional actions, not assertions about what an engineer already observed.
# Additional tests and rollback checks complement the existing class playbooks.
_PLANS = {
    "pipeline": (
        "Identify the first incomplete interval after the last committed watermark. "
        "Propose replay of that interval only after confirming a single scheduler owner and idempotent writes.",
        "Compare the interval manifest to output keys, then confirm a second replay adds zero keys.",
        "Withdraw replay eligibility and use the saved watermark. Reconcile any downstream duplicates."),
    "schema": (
        "Compare the deployed producer and consumer contracts. Propose a compatibility mapping for the "
        "mismatched field only. Escalate a lossy conversion to the data owner.",
        "Replay old and new records in isolation. Compare required fields, null counts and decoded types.",
        "Restore the last compatible reader and contract pair. Preserve incompatible records for review."),
    "sql": (
        "Locate the failing statement in the deployed transformation. Propose a one-expression correction "
        "after matching its plan, input types and expected output grain.",
        "Dry-run against a read-only snapshot and compare row count, unique keys and totals by partition.",
        "Restore the prior query revision and retain the last reconciled result for consumers."),
    "cloud": (
        "Compare a same-region control job, quota headroom and service health. For provider degradation, "
        "escalate to the provider and wait. Require a confirmed local constraint before requesting a resource change.",
        "Compare success rate and latency against the control job under the original quota and region.",
        "Withdraw any temporary capacity request and verify the previous region and quota assignments."),
    "access": (
        "Verify the effective identity and the failed operation on the specific resource. "
        "If policy simulation confirms a missing permission, propose only that permission. "
        "If connectivity failed earlier, escalate the route or certificate instead.",
        "Confirm the intended caller succeeds in simulation and an unrelated caller is still denied.",
        "Reinstate the saved binding or route and verify that no extra access remains."),
    "config": (
        "Request the effective setting, the deployed contract and the matching runtime file. "
        "Review only the difference that explains the failure. Preserve the contract.",
        "Compare resolved values to the deployed contract and verify one isolated run against its output manifest.",
        "Restore the previous runtime artifact and keep incomplete output out of publication."),
    "api": (
        "Check provider status and acceptance records. Defer retries until the provider recovers. "
        "Propose a bounded retry only for requests with verified idempotency.",
        "Compare response codes, duplicate keys and queue age for a single test request and a control.",
        "Restore prior concurrency and retry limits. Reconcile accepted request IDs before any further replay."),
    "quality": (
        "Isolate the affected source partition for review. Propose correction from the authoritative source "
        "only for records that fail the declared constraint. Preserve the raw input.",
        "Reconcile keys, multiplicities and constraint violations on the same closed scope and a healthy partition.",
        "Withdraw the candidate output and repoint consumers to the last reconciled partition."),
    "code": (
        "Match the failing frame to the deployed artifact. Propose a regression test for the failing input "
        "and a minimal correction at that frame only once reproduced.",
        "Verify the new test fails on the deployed version, passes on the candidate and leaves adjacent cases unchanged.",
        "Restore the previous artifact and dependency lock. Verify version consistency across workers."),
}

_SENSITIVE = re.compile(
    r"credential|passwd|passcode|auth|secret|token|cookie|private|password|api.?key|signature|certificat|"
    r"address|phone|email|customer|user.?id|personal|birth|contact|mobile|account|owner|session|"
    r"(?:^|[_.-])(?:pin|key|pwd|otp|iban|ssn|acl|iam|uid|gid|id|role|permission|grant|name|ip)(?:[_.-]|$)", re.I)
_IDENT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,7})")


def _safe(value):
    return (isinstance(value, str) and _IDENT.fullmatch(value) and ".." not in value
            and not value.endswith(".") and clean(value) == value
            and not any(p.search(value) for p in (UNSAFE, PRIVATE, _SENSITIVE))
            and not UNSAFE.search(re.sub(r"[_.-]", " ", value)))


def _path(value):
    return (isinstance(value, str) and len(value) <= 180 and clean(value, 180) == value
            and all(_safe(part) for part in value.split("/")))


def _witnesses(report, snapshot):
    """Tie structured fields to the same execution records that backed the diagnosis."""
    cited = set(report["witness_refs"]) & set(report["citations"])
    rows = [e for e in report["evidence"] if e["id"] in cited and e["source"] == "Execution record"]
    candidates = {}
    for event in snapshot["events"]:
        if event["component"] != report["component"] or event.get("run_id") != snapshot["run_id"]:
            continue
        prefix = event["component"] + " · " + clean(event.get("kind", "info"))
        # Two same-kind events at the same instant could come from separate
        # attempts. A typed witness for one must never authorize the other.
        candidates.setdefault((event["at"], prefix), []).append(event)
    for (at, prefix), events in candidates.items():
        if len(events) != 1:
            continue
        event = events[0]
        if event.get("_verified_setting") is True:
            prefix += f" · setting {event['setting']} · expected {event['expected']} · actual {event['actual']}"
        elif "status" in event:
            prefix += " · status " + clean(event["status"])
        matches = [row for row in rows if row["at"] == at and (row["detail"] + " · ").startswith(prefix + " · ")]
        if len(matches) == 1:
            yield event, matches[0]["id"]


def _comparison(pairs, snapshot):
    """_verified_setting comes only from bridge.acquire. External '_' keys are discarded."""
    matched = [(e, ref) for e, ref in pairs if e.get("_verified_setting") is True and e["kind"] == "config"]
    if len(matched) != 1:
        return None
    e, ref = matched[0]
    key = e.get("setting")
    if not _safe(key) or not _safe(e["component"]):
        return None
    actual, expected = (str(e.get(name)) for name in ("actual", "expected"))
    if actual == expected or not (_NUMBER.fullmatch(actual) and _NUMBER.fullmatch(expected)):
        return None
    for other in snapshot["events"]:
        if other is e or other["component"] != e["component"] or other.get("setting") != key:
            continue
        if any(k in other and str(other[k]) != str(e[k]) for k in ("expected", "actual")):
            return None
    return e, ref, key, actual, expected


def _candidate(assets, snapshot, event):
    """A single bounded asset for the run and component, effective before observation."""
    if not isinstance(assets, list) or len(assets) > 32:
        return None
    same = [a for a in assets if isinstance(a, dict) and a.get("run_id") == snapshot["run_id"]
            and a.get("component") == event["component"]]
    if len(same) != 1:
        return None
    asset = same[0]
    when = instant(asset.get("at"))
    if not instant(snapshot["at"]) - timedelta(hours=2) <= when <= instant(event["at"]) <= instant(snapshot["at"]):
        return None
    path, repository = asset.get("path"), asset.get("repository")
    if not (_path(path) and _path(repository) and path.endswith(".json")):
        return None
    text = asset.get("content")
    if not isinstance(text, str) or len(text) > 65536 or UNSAFE.search(text):
        return None
    return repository, path, text, iso(when)


def _preview(text, path, unit, key, old, new):
    """Render just one numeric property. Never expose unchanged lines or JSON siblings."""
    doc = load(text)
    if not isinstance(doc, dict):
        return None
    choices = [x for x in (doc, doc.get(unit)) if isinstance(x, dict) and key in x]
    if len(choices) != 1 or type(choices[0][key]) is not int or choices[0][key] != int(old):
        return None
    pattern = re.compile(r'([ \t]*\{?[ \t]*"' + re.escape(key) + r'"[ \t]*:[ \t]*)'
                         + old + r'([ \t]*\}?[ \t]*,?[ \t]*)')
    lines = text.replace("\r\n", "\n").split("\n")
    matches = [(i, pattern.fullmatch(line)) for i, line in enumerate(lines) if len(line) < 240]
    matches = [(i, m) for i, m in matches if m]
    if len(matches) != 1:
        return None
    i, m = matches[0]
    before = lines[i]
    lines[i] = m.group(1) + new + m.group(2)
    choices[0][key] = int(new)
    if load("\n".join(lines)) != doc:
        return None
    # Preserve the final-newline indicator for single-line JSON snapshots too.
    marker = "\n\\ No newline at end of file" if i == len(lines) - 1 else ""
    return (f"--- a/{path}\n+++ b/{path}\n@@ -{i+1} +{i+1} @@\n"
            f"-{before}{marker}\n+{lines[i]}{marker}\n")


def _attach(report, snapshot, assets, comparison):
    event, ref, key, old, new = comparison
    approval = report["approval"]
    unit = event["component"]
    approval["proposal"] = (f"Review the runtime override for {unit}.{key}. The observed value is {old} "
                            f"and the declared value is {new}. Verify the runtime file before proposing an edit.")
    if not assets:
        return
    report["usage"]["tool_calls"] += 1
    try:
        candidate = _candidate(assets, snapshot, event)
        if candidate:
            repository, path, text, stamp = candidate
            diff = _preview(text, path, unit, key, old, new)
            if diff:
                new_ref = "ASSET1"
                if any(e["id"] == new_ref for e in report["evidence"]):
                    raise ValueError("Duplicate asset reference")
                report["evidence"].append(dict(id=new_ref, source="Runtime file snapshot", at=stamp,
                    detail=f"{repository} / {path} · {unit} · {key} = {old}. Same run, before or at measurement."))
                report["evidence"].sort(key=lambda e: instant(e["at"]))
                refs = [ref, new_ref] + [e["id"] for e in report["evidence"] if e["source"] == "Git history"
                                        and f" · {unit} / {key} · ok · " in e["detail"]]
                report["citations"] = list(dict.fromkeys(report["citations"] + refs))
                approval.update(change=dict(path=path, diff=diff, refs=refs,
                    rationale=f"The supplied runtime file in {repository} agrees with the measured {old}. "
                              f"The declared {key} is {new}. Only this property would change."),
                    proposal=f"Proposed only. In {repository} / {path}, change {unit} setting {key} from {old} to {new}.",
                    validation=[f"Resolve {key} for {unit} in isolation and verify it equals {new}. "
                                "Confirm the closed output matches the intended keys and counts."] + approval["validation"],
                    rollback=[f"Restore the saved {path} snapshot with {key} = {old} if the trial regresses. "
                              "Keep publication paused until the contract is met."])
                return
    except (ValueError, TypeError, RecursionError, OverflowError):
        pass
    report["warnings"].append("File preview withheld. Supply one safe matching runtime JSON snapshot with an isolated numeric property.")


def enrich(report, snapshot, assets=None):
    """Attach conditional, unapplied advice before the final human-review stop."""
    a = report["approval"]
    if a["executable"] is not False or a["applied"] is not False:
        raise ValueError("Only unapplied, non-executable review plans are supported")
    if "change" in a:
        return report
    a["change"] = None
    family = report["family"]
    if report["verdict"] != "incident" or family not in _PLANS:
        return report
    book = BOOKS[family]
    if (report["cause_status"] != "confirmed" or report["confidence"] != "high"
            or report["conflict"] or not report["witness_refs"] or report["clear_refs"]):
        a.update(proposal="Hold changes until the initiating operation is verified. " + book.seek,
                 risks=["Acting on a provisional attribution can extend the incident."],
                 validation=[book.seek, "Confirm the blocking operation and check for a later successful retry."],
                 rollback=["No change proposed. Preserve the original state."])
        return report
    pairs = list(_witnesses(report, snapshot))
    plan, validation, rollback = _PLANS[family]
    if family == "api" and any(str(e.get("status")) == "429" for e, _ in pairs):
        plan = ("Honor Retry-After if present and lower concurrent requests within the documented provider limit. "
                "Withhold replay until acceptance and idempotency have been verified.")
    location = report["component"] if _safe(report["component"]) else "the affected service"
    target = report["target"] if _safe(report["target"]) else "the monitored target"
    a.update(proposal=f"Review for {location}. {plan}", risks=[book.risk],
             validation=[validation, f"Recheck the original signal at {target} and each exposed consumer."],
             rollback=[rollback])
    if family == "config" and not report["missing"]:
        comparison = _comparison(pairs, snapshot)
        if comparison:
            _attach(report, snapshot, assets, comparison)
    refs = a["change"]["refs"] if a["change"] else report["witness_refs"]
    step = dict(action="Prepare human review", reason="Match the witnessed failure to a scoped remedy. No changes applied.",
                refs=list(refs))
    trace = report["trace"]
    index = len(trace) - 1 if trace and trace[-1]["action"] == "Stop for human review" else len(trace)
    trace.insert(index, step)
    return report
