"""Compare bounded IAM advice against one retained evidence snapshot."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess

from .data import instant
from .remediation23 import ID, REVISION, _identity, _root_facts, _safe_match, _scoped
from .verify22 import VERSION

PROOF = Path(__file__).resolve().parents[1] / "proof" / "RepairComparison24.lean"
CANDIDATES = {"hold": "h", "restore_exact": "e", "broaden": "b"}
REQUIREMENTS = {
    "scope_matched": "Match the denied principal, permission and resource to a recorded binding change.",
    "prior_policy": "Retrieve the prior approved policy and its complete role inventory for this exact resource.",
    "prior_success": "Retrieve a successful earlier execution by the same principal on the same operation and resource.",
    "audit_removal": "Verify the unique removal of the same binding before this failure.",
    "current_denied": "Retrieve the failed attempt's exact permission-denial receipt.",
    "least_privilege": "Verify that the retained role adds only the denied permission at the affected resource.",
    "read_only": "Use advice that has no executable action.",
    "unapplied": "Review only unapplied advice.",
}


def _distinct_before(scoped, root, change, kind, validate):
    identity = _identity(root["fields"])
    scope = ("component", "run_id", "attempt_id", "operation_id")
    matches = [
        fact for fact in scoped if fact["kind"] == kind
        and all(fact[key] == root[key] for key in scope)
        and _identity(fact["fields"]) == identity
        and instant(fact["at"]) < instant(change["at"])
    ]
    if len(matches) == 1 and validate(matches[0]["fields"]):
        return matches[0]
    return None


def _evaluate(inputs, lean, *, current=True, human=False, candidates=CANDIDATES):
    executable = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean") if lean != "off" else None
    eligible = all(inputs[name] for name in REQUIREMENTS)
    expected = {
        key: [key == "restore_exact" and eligible, key == "restore_exact" and eligible and current and human]
        for key in candidates
    }
    if executable is None:
        if lean == "required":
            raise ValueError(f"Lean {VERSION} is required for repair comparison")
        return {"formal": False, "version": None, "results": expected}
    proof_hash = sha256(PROOF.read_bytes()).hexdigest()
    bits = " ".join(str(int(value)) for value in (*(inputs[key] for key in REQUIREMENTS), current, human))
    rows = "".join(f"{CANDIDATES[key]} {bits}\n" for key in candidates)
    try:
        process = subprocess.run(
            [executable, "-j1", "--run", str(PROOF)], input=rows, encoding="utf-8",
            capture_output=True, timeout=45, check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError("Lean repair comparison timed out") from error
    lines = process.stdout.splitlines()
    answers = ["".join(str(int(bit)) for bit in expected[key]) for key in candidates]
    if (process.returncode or lines != [f"TW24-REPAIR {VERSION}", *answers]
            or sha256(PROOF.read_bytes()).hexdigest() != proof_hash):
        raise ValueError("Lean did not accept the repair-comparison policy")
    return {"formal": True, "version": VERSION, "proof_sha256": proof_hash, "results": expected}


def compare(root, plan, scoped, lean):
    """Independently evaluate whether the recorded binding is safe to recommend."""
    previous = plan["kind"] == "iam_restore_prior_binding" and plan["status"] == "proposed"
    change = next((row for row in scoped if previous and row["id"] == plan["refs"][1]), None)
    policy = success = None
    if change:
        role = plan["target"].get("recorded_role")
        revision = _safe_match(REVISION, change["fields"].get("prior_revision"))
        policy = _distinct_before(
            scoped, root, change, "iam_prior_policy",
            lambda fields: bool(role and revision) and fields.get("role") == role
            and fields.get("policy_revision") == revision and fields.get("approved") is True
            and fields.get("scope") == "resource" and fields.get("inventory_complete") is True,
        )
        success = _distinct_before(
            scoped, root, change, "iam_prior_success",
            lambda fields: isinstance(fields.get("prior_run_id"), str)
            and ID.fullmatch(fields["prior_run_id"]) is not None
            and fields["prior_run_id"] != root["run_id"] and fields.get("granted") is True
            and fields.get("operation_outcome") == "SUCCEEDED",
        )
    least_privilege = bool(policy and policy["fields"].get("role_permissions") == [root["fields"].get("permission")])
    inputs = {
        "scope_matched": bool(change),
        "prior_policy": bool(policy),
        "prior_success": bool(success),
        "audit_removal": bool(change),
        "current_denied": root["fields"].get("granted") is False and bool(plan["target"].get("principal")),
        "least_privilege": least_privilege,
        "read_only": plan["executable"] is False,
        "unapplied": plan["applied"] is False,
    }
    receipt = _evaluate(inputs, lean)
    recommended = receipt["formal"] and receipt["results"]["restore_exact"][0]
    permissions = [plan["target"]["permission"]] if least_privilege else None
    refs = list(dict.fromkeys([*plan["refs"], *[row["id"] for row in (policy, success) if row]]))
    target = plan["target"].get("resource")
    return {
        "policy": "tracewise-iam-repair-comparison-2.4",
        "selected": "restore_exact" if recommended else "hold",
        "target": target,
        "inputs": inputs,
        "verification": receipt,
        "missing": ([description for key, description in REQUIREMENTS.items() if not inputs[key]]
                    + ([] if receipt["formal"] else ["Run the Lean repair check before approving."])),
        "withdrawable_ref": policy["id"] if policy else None,
        "refs": refs,
        "candidates": [
            {"id": "hold", "label": "Hold the change", "status": "available", "eligible": False,
             "expected": "The current denial continues unless the policy changes separately.",
             "access_delta": "No permission changes.", "risk": "The affected output can remain stale.",
             "validation": "Collect the missing receipts or have the owner confirm current policy.",
             "rollback": "None required. The current policy remains in place."},
            {"id": "restore_exact", "label": "Restore the recorded binding",
             "status": "eligible" if recommended else "blocked", "eligible": recommended,
             "expected": ("The specific permission check is expected to pass. Job completion and downstream recovery require validation."
                          if recommended else "Recovery is unverified until the binding evidence and access delta are confirmed."),
             "access_delta": (f"Adds {permissions[0]} at {target}." if permissions
                              else "The permission delta could not be established."),
             "risk": "The owner must confirm the authorization is still in force for this identity and resource.",
             "validation": "Verify the permission for the same principal, then check the affected run, fresh output and downstream SLA.",
             "rollback": "Have the owner revert the exact binding diff, then check that the prior policy is restored."},
            {"id": "broaden", "label": "Grant a project-wide role", "status": "rejected", "eligible": False,
             "expected": "May remove the denial. Job recovery is unverified.",
             "access_delta": "Would reach resources outside the affected target.",
             "risk": "Expands privilege beyond the evidence-backed change.",
             "validation": "No validation can justify this wider scope from the supplied receipts.",
             "rollback": "Keep the project policy unchanged."},
        ],
        "recovery_basis": "counterfactual_permission_check",
    }


def authorize(comparison):
    """Check the human event against the current, immutable package in Lean."""
    if comparison.get("selected") != "restore_exact" or not comparison["verification"]["formal"]:
        raise ValueError("Repair review is unavailable")
    result = _evaluate(comparison["inputs"], "required", current=True, human=True, candidates=("restore_exact",))
    if result["results"]["restore_exact"] != [True, True]:
        raise ValueError("The repair policy blocked approval")
    return result



def attach(report, facts, plan, lean):
    """Add the comparison to typed IAM cases and downgrade unsupported advice."""
    if (report.get("causal20") or {}).get("mechanism") != "permission_denied":
        return
    scoped = _scoped(report, facts)
    matches = _root_facts(report, scoped)
    if (len(matches) != 1 or matches[0]["kind"] != "iam_denial"
            or not plan["target"].get("principal") or not plan["target"].get("resource")):
        return
    comparison = compare(matches[0], plan, scoped, lean)
    plan["comparison"] = comparison
    plan["refs"] = comparison["refs"]
    if plan["status"] == "proposed" and comparison["selected"] != "restore_exact":
        plan.update(
            status="investigate", kind="iam_restore_evidence_required",
            proposal="Hold the policy change while the exact binding is checked.",
            risks=["Restoring the binding could reopen access that is no longer authorized."],
            impact=["The denied operation remains blocked until the access issue is resolved."],
            validation=comparison["missing"],
            rollback=["Keep the current IAM policy in place."],
        )
