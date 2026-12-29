"""Evidence-gated recommendations for human review."""
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
from hashlib import sha256

from .data import clean, instant
from .inquiry import UNSAFE
from .playbooks import BOOKS
from .retrieval19 import _display_id
from .verify22 import VERSION as LEAN_VERSION

PROOF = Path(__file__).resolve().parents[1] / "proof" / "Remediation23.lean"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}")
PERMISSION = re.compile(r"[a-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*){2,5}")
SERVICE_ACCOUNT = re.compile(r"(?:serviceAccount:)?[a-z][a-z0-9-]{2,62}@[a-z0-9-]{2,63}\.iam\.gserviceaccount\.com")
RESOURCE = re.compile(r"(?://[a-z][a-z0-9.-]{1,63}\.googleapis\.com/)?projects/[a-zA-Z0-9_.-]+(?:/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+){0,6}")
ROLE = re.compile(r"(?:(?:projects|organizations)/[A-Za-z0-9_.-]+/)?roles/[A-Za-z0-9_.-]+")
BROAD_ROLES = {"roles/owner", "roles/editor", "roles/viewer"}
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
PATH = re.compile(r"[A-Za-z0-9_./-]{1,200}")
REVISION = re.compile(r"[a-zA-Z0-9_.:-]{1,80}")
TYPE_NAMES = {
    "ARRAY", "BIGINT", "BOOL", "BOOLEAN", "BYTES", "CHAR", "DATE", "DATETIME",
    "DECIMAL", "DOUBLE", "FLOAT", "FLOAT64", "INT", "INT64", "INTEGER", "JSON",
    "NUMERIC", "RECORD", "STRING", "STRUCT", "TEXT", "TIME", "TIMESTAMP", "UUID",
    "VARCHAR",
}


def _safe_match(pattern, value, limit=200):
    if isinstance(value, str) and len(value) <= limit and pattern.fullmatch(value):
        if clean(value, limit) == value and not UNSAFE.search(value):
            return value
    return None


def _principal(value):
    if isinstance(value, str) and SERVICE_ACCOUNT.fullmatch(value):
        identifier = value.removeprefix("serviceAccount:")
        return "service-account-" + sha256(identifier.encode()).hexdigest()[:12]
    return _safe_match(NAME, value)


def _type(value):
    if isinstance(value, str) and value.upper() in TYPE_NAMES:
        return value.upper()
    return None


def _safe_path(pattern, value, prefix_slashes=False):
    if not isinstance(value, str) or len(value) > 200 or not pattern.fullmatch(value):
        return None
    parts = (value.removeprefix("//") if prefix_slashes else value).split("/")
    if all(part not in ("", ".", "..") and _safe_match(ID, part, 120) for part in parts):
        return value
    return None


def _target(fields):
    repo = _safe_path(REPOSITORY, fields.get("repo"))
    path = _safe_path(PATH, fields.get("path"))
    if not repo or not path:
        return None
    if PurePosixPath(path).suffix not in (".tf", ".json", ".yaml", ".yml", ".sql", ".py", ".hcl", ".toml"):
        return None
    return {"repository": repo, "path": path}


def _fact_scope(fact, report):
    attempt = _safe_match(ID, fact.get("attempt_id"))
    operation = _safe_match(ID, fact.get("operation_id"))
    return {
        "run_id": report["run_id"],
        "attempt_id": attempt,
        "operation_id": operation,
        "component": fact["component"],
    }


def _scoped(report, facts):
    """Trust only records available by the report cutoff, from its run."""
    if not isinstance(facts, list) or len(facts) > 256:
        raise ValueError("Expected up to 256 retrieved facts")
    seen = set()
    cutoff = instant(report["at"])
    out = []
    for fact in facts:
        if not isinstance(fact, dict):
            continue
        fid = _safe_match(ID, fact.get("id"))
        if not fid or not isinstance(fact.get("fields"), dict):
            continue
        if fid in seen:
            raise ValueError("Repeated remediation evidence identifier")
        seen.add(fid)
        if fact.get("run_id") != report.get("run_id") or not _safe_match(ID, fact.get("component")):
            continue
        if not _safe_match(ID, fact.get("operation_id")) or not _safe_match(ID, fact.get("attempt_id")):
            continue
        try:
            if instant(fact["at"]) <= instant(fact.get("observed_at", fact["at"])) <= cutoff:
                out.append(fact)
        except (KeyError, ValueError):
            continue
    return out


def _root_facts(report, facts):
    trace = report.get("causal20") or {}
    witnesses = trace.get("witnesses") or ()
    if not witnesses or report.get("verdict") != "incident" or report.get("conflict"):
        return []
    head = witnesses[0]
    source = head.get("record_id")
    scope = trace.get("scope") or {}
    wanted = []
    for fact in facts:
        fields = fact["fields"]
        raw_source = _safe_match(ID, fields.get("source_record_id", fact["id"]))
        if not raw_source or _display_id(raw_source) != source:
            continue
        if _display_id(fact["component"]) != head.get("component"):
            continue
        if scope.get("attempt_id") and _display_id(fact["attempt_id"]) != scope["attempt_id"]:
            continue
        if trace.get("mode") == "pipeline_direct" and scope.get("operation_id"):
            if _display_id(fact["operation_id"]) != scope["operation_id"]:
                continue
        if instant(fact.get("observed_at", fact["at"])) != instant(head["at"]):
            continue
        wanted.append(fact)
    return wanted


def _result(status, kind, scope, target, proposal, risks, impact, validation, rollback, refs, **extras):
    return {
        "kind": kind, "status": status, "applied": False, "executable": False,
        "scope": scope, "target": target, "proposal": proposal,
        "risks": risks, "impact": impact, "validation": validation, "rollback": rollback,
        "refs": list(dict.fromkeys(refs)), **extras,
    }


def _identity(fields):
    return tuple(fields.get(key) for key in ("principal", "permission", "resource"))


def _iam(report, denial, facts):
    fields = denial["fields"]
    if fields.get("granted") is not False:
        return None
    principal = _principal(fields.get("principal"))
    permission = _safe_match(PERMISSION, fields.get("permission"))
    resource = _safe_path(RESOURCE, fields.get("resource"), prefix_slashes=True)
    if not permission or not resource:
        return None
    scope = _fact_scope(denial, report)
    if not principal:
        return _result(
            "investigate", "iam_principal_required", scope,
            {"permission": permission, "resource": resource},
            f"Retrieve the executing principal from the IAM audit event for {permission} on {resource}. "
            "Compare its applicable policy before proposing a binding change.",
            ["Changing access without identifying the executing principal risks granting access to the wrong identity."],
            [f"The captured denial affects the operation on {resource}."],
            ["Retrieve the principal, permission decision and policy revision for this failed attempt."],
            ["Leave the current IAM bindings in place during review."],
            [denial["id"]],
        )
    target = {"principal": principal, "permission": permission, "resource": resource}
    changes = [
        change for change in facts if change.get("kind") == "iam_change"
        and all(change[key] == denial[key] for key in ("component", "attempt_id", "operation_id"))
        and _identity(fields) == _identity(change["fields"])
    ]
    latest_time = max((instant(change["at"]) for change in changes), default=None)
    latest = [change for change in changes if instant(change["at"]) == latest_time]
    if len(latest) == 1 and latest_time < instant(denial["at"]):
        change, = latest
        change_fields = change["fields"]
        location = _target(change_fields)
        revision = _safe_match(REVISION, change_fields.get("revision"))
        raw_role = change_fields.get("role")
        role = _safe_path(ROLE, raw_role)
        valid_role = raw_role is None or (role is not None and role not in BROAD_ROLES)
        if (change_fields.get("before") == "granted" and change_fields.get("after") == "denied"
                and location and revision and valid_role):
            target.update(location, revision=revision)
            recorded_role = ""
            if role:
                target["recorded_role"] = role
                recorded_role = f" The recorded role is {role}."
            return _result(
                "proposed", "iam_restore_prior_binding", scope, target,
                f"Review restoration of the recorded resource-scoped binding for {principal} on {resource}. "
                f"The denied check names {permission}.{recorded_role} "
                f"Use the binding in {location['repository']}/{location['path']} at {revision}.",
                ["The binding can include more than the denied permission. Verify its full scope and confirm that the recorded access remains approved."],
                [f"The failed operation regains the recorded permission on {resource}. The downstream refresh can be validated separately."],
                ["Verify the existing binding and its change history in the cited config.",
                 f"Confirm that the same service account can perform {permission} on the same resource.",
                 "Have the operator replay the affected run and verify fresh output and downstream checks."],
                ["Revert the reviewed binding diff if the replay fails or scope expands. Preserve the incident evidence."],
                [denial["id"], change["id"]],
            )
    return _result(
        "investigate", "iam_binding_review", scope, target,
        f"Ask the IAM owner to verify why {permission} was denied for {principal} on {resource}. "
        "Compare the current binding with the last known successful run before selecting a change.",
        ["Changing access before confirming the prior binding can expose resources outside this operation."],
        [f"The denial affects the recorded operation on {resource}."],
        ["Retrieve the exact binding revision, scope, and permission decision for the principal and resource."],
        ["Keep the current binding during this evidence review."],
        [denial["id"], *(change["id"] for change in latest)],
    )


def _schema(report, mismatch):
    fields = mismatch["fields"]
    expected = _type(fields.get("expected_type"))
    actual = _type(fields.get("actual_type"))
    dataset = _safe_match(NAME, fields.get("dataset"))
    column = _safe_match(NAME, fields.get("column"))
    if not all((expected, actual, dataset, column)) or expected == actual:
        return None
    scope = _fact_scope(mismatch, report)
    target = {"dataset": dataset, "column": column, "expected_type": expected, "actual_type": actual}
    location = _target(fields)
    revision = _safe_match(REVISION, fields.get("contract_revision"))
    if location and revision:
        target.update(location, revision=revision)
        return _result(
            "proposed", "schema_restore_contract", scope, target,
            f"Review the producer mapping for {dataset}.{column} in {location['repository']}/{location['path']} "
            f"against contract {revision}. Restore {expected} output for this column after confirming compatibility with consumers.",
            ["Converting incompatible source values can change semantics or introduce nulls. Compare representative rows with the contract."],
            [f"The affected contract requires {expected} for {dataset}.{column}. This run supplied {actual}."],
            ["Validate a sample against the current contract and reconcile any rejected rows.",
             "Run the transformation in a safe review environment and verify the tested downstream consumer."],
            ["Revert the reviewed mapping diff and retain the previous producer version if validation fails."],
            [mismatch["id"]],
        )
    return _result(
        "investigate", "schema_contract_review", scope, target,
        f"Compare the producer mapping for {dataset}.{column} with the registered contract. "
        f"The run supplied {actual} while the check expected {expected}. Retrieve the exact version and file before proposing a patch.",
        ["Changing the consumer contract can break other consumers."],
        [f"The mismatch affects {dataset}.{column}."],
        ["Retrieve the contract revision, producer mapping, and a representative rejected row."],
        ["Preserve the current schema while reviewing evidence."],
        [mismatch["id"]],
    )


def _fallback(report, facts):
    incident = report.get("verdict") == "incident"
    scope = {"run_id": report.get("run_id"), "component": report.get("component")}
    if report.get("verdict") == "false_alarm":
        return _result(
            "observe", "successful_attempt", scope, {"component": report.get("component")},
            "Review the successful run and record its completion against the original signal.",
            [], [], ["Confirm that the selected run completed and the output remains within its freshness target."],
            [], [],
        )
    selected = report.get("investigation23_scope") or {}
    trace = report.get("causal20") or {}
    diagnostic_refs = {
        item.get("record_id")
        for item in (trace.get("witnesses") or []) + (trace.get("observations") or [])
    }
    failures = []
    for fact in facts:
        if fact.get("kind") != "workflow_failure" or fact["fields"].get("state") != "FAILED":
            continue
        if selected.get("attempt_id") and fact["attempt_id"] != selected["attempt_id"]:
            continue
        if (fact["id"] in diagnostic_refs
                or (selected.get("attempt_id") == fact["attempt_id"]
                    and selected.get("operation_id") == fact["operation_id"])):
            failures.append(fact)
    if incident and len(failures) == 1:
        failure, = failures
        job = _safe_match(ID, failure["fields"].get("job_id")) or failure["operation_id"]
        return _result(
            "investigate", "upstream_failure", _fact_scope(failure, report),
            {"job_id": job},
            f"Retrieve the terminal error log and exit reason for upstream job {job} in this attempt. "
            "Use those records to distinguish an application failure from a platform or permission failure.",
            ["Retrying an unknown failure could duplicate work."],
            [f"Upstream job {job} reached a failed terminal state."],
            ["Match the terminal error to the same job and attempt before selecting a fix."],
            ["Hold retries while the initiating fault is being established."],
            [failure["id"]],
        )
    book = BOOKS.get(report.get("family"))
    source_ids = {row["id"] for row in report.get("sources23", [])}
    refs = list(dict.fromkeys(
        row["record_id"] for row in trace.get("witnesses", [])
        if row.get("record_id") in source_ids
    ))
    if incident and trace.get("mechanism") and book and refs:
        impact = (report.get("workflow23") or {}).get("impact") or {}
        return _result(
            "investigate", "mechanism_guidance", scope, {"component": report.get("component")},
            f"{book.seek} {book.proposal}",
            [book.risk],
            [impact["reason"]] if impact.get("reason") else [],
            [book.validate],
            [book.rollback],
            refs,
        )
    return _result(
        "investigate", "missing_evidence", scope, {},
        "Retrieve the recorded failed operation, its attempt identifier, and the terminal diagnostic before proposing a change.",
        ["An unverified change could hide the fault."], [],
        ["Check the failed operation against the selected run and the available evidence cutoff."],
        ["Preserve the current configuration."], [],
    )


def _verify(plan, incident, bound, corroborated, lean):
    if lean not in ("required", "auto", "off"):
        raise ValueError("Expected required, auto or off for Lean")
    read_only = plan["executable"] is False
    unapplied = plan["applied"] is False
    proposed = plan["status"] == "proposed"
    if not (read_only and unapplied and (not proposed or (incident and bound and corroborated))):
        raise ValueError("Remediation did not satisfy the read-only evidence policy")
    exe = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean") if lean != "off" else None
    if exe is None and lean == "required":
        raise ValueError(f"Lean {LEAN_VERSION} is required for remediation verification")
    if exe is None:
        return {"formal": False, "policy": "tracewise-remediation-2.3", "version": None}
    flags = (proposed, incident, bound, corroborated, read_only, unapplied)
    proof_before = sha256(PROOF.read_bytes()).hexdigest()
    result = subprocess.run(
        [exe, "-j1", "--run", str(PROOF)],
        input=" ".join(str(int(flag)) for flag in flags)+"\n",
        encoding="utf-8", capture_output=True, timeout=20, check=False,
    )
    expected = f"TW23-REMEDIATION {LEAN_VERSION}\npass"
    if (result.returncode != 0 or result.stdout.strip() != expected
            or sha256(PROOF.read_bytes()).hexdigest() != proof_before):
        raise ValueError("Lean did not accept the remediation policy")
    return {
        "formal": True, "policy": "tracewise-remediation-2.3", "version": LEAN_VERSION,
        "proof_sha256": proof_before,
    }


def build(report, facts, lean="required"):
    """Produce a review-only proposal after validating scope and typed evidence."""
    scoped = _scoped(report, facts)
    trace = report.get("causal20") or {}
    mechanism = trace.get("mechanism")
    bound = False
    corroborated = False
    plan = None
    matched = _root_facts(report, scoped)
    if len(matched) == 1:
        root, = matched
        if mechanism == "permission_denied" and root.get("kind") == "iam_denial":
            plan = _iam(report, root, scoped)
        elif mechanism == "schema_mismatch" and root.get("kind") == "schema_mismatch":
            plan = _schema(report, root)
        if plan and plan["status"] == "proposed":
            bound = root["id"] in plan["refs"]
            corroborated = bool(plan["target"].get("revision")) and (
                plan["kind"] == "schema_restore_contract" or len(plan["refs"]) == 2
            )
    if plan is None:
        plan = _fallback(report, scoped)
    plan["verification"] = _verify(plan, report.get("verdict") == "incident", bound, corroborated, lean)
    return plan
