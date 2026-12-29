import copy
import shutil
import subprocess
import unittest

from tracewise.remediation23 import PROOF, build


START = "2027-01-02T05:00:00Z"
DENIED = "2027-01-02T05:01:00Z"
CUTOFF = "2027-01-02T05:02:00Z"


def fixture():
    root = {
        "id": "denied-1", "run_id": "run-1", "attempt_id": "attempt-1",
        "operation_id": "job-1", "component": "writer", "kind": "iam_denial",
        "at": DENIED,
        "fields": {
            "principal": "collector@project-uno.iam.gserviceaccount.com",
            "permission": "bigquery.tables.updateData",
            "resource": "projects/project-uno/datasets/feeds/tables/sales",
            "granted": False,
        },
    }
    change = {
        **root, "id": "change-1", "kind": "iam_change", "at": START,
        "fields": {
            **root["fields"], "before": "granted", "after": "denied",
            "repo": "owner/platform", "path": "infra/iam.tf", "revision": "ee5a72",
            "role": "projects/project-uno/roles/feedWriter",
        },
    }
    report = {
        "verdict": "incident", "run_id": "run-1", "at": CUTOFF, "component": "writer",
        "causal20": {
            "mechanism": "permission_denied", "mode": "pipeline_direct",
            "scope": {"attempt_id": "attempt-1", "operation_id": "job-1"},
            "witnesses": [{"record_id": "denied-1", "at": DENIED, "component": "writer"}],
        },
    }
    return report, root, change


class Remediation23Tests(unittest.TestCase):
    def test_exact_iam_restore_is_non_executable_and_masks_service_account(self):
        report, root, change = fixture()
        plan = build(report, [root, change], lean="off")
        self.assertEqual(plan["status"], "proposed")
        self.assertEqual(plan["kind"], "iam_restore_prior_binding")
        self.assertEqual(plan["refs"], ["denied-1", "change-1"])
        self.assertEqual(plan["target"]["path"], "infra/iam.tf")
        self.assertEqual(plan["target"]["recorded_role"], change["fields"]["role"])
        self.assertIn("resource-scoped binding", plan["proposal"])
        self.assertNotIn("gserviceaccount", str(plan))
        self.assertFalse(plan["applied"])
        self.assertFalse(plan["executable"])

    def test_broad_project_role_requires_iam_review(self):
        report, root, change = fixture()
        change["fields"]["role"] = "roles/owner"
        self.assertEqual(build(report, [root, change], lean="off")["kind"], "iam_binding_review")

    def test_corroboration_cannot_cross_scope_or_use_future_facts(self):
        for key, value in (
            ("operation_id", "job-sibling"), ("attempt_id", "attempt-sibling"),
            ("run_id", "run-sibling"), ("component", "unrelated"),
            ("observed_at", "2027-01-02T05:03:00Z"),
        ):
            with self.subTest(key=key):
                report, root, change = fixture()
                change[key] = value
                plan = build(report, [root, change], lean="off")
                self.assertEqual(plan["kind"], "iam_binding_review")
                self.assertEqual(plan["refs"], ["denied-1"])

    def test_root_attribution_is_required(self):
        report, root, change = fixture()
        report["causal20"]["witnesses"][0]["record_id"] = "some-other-error"
        plan = build(report, [root, change], lean="off")
        self.assertEqual(plan["status"], "investigate")
        self.assertEqual(plan["kind"], "missing_evidence")

    def test_contradictory_config_should_prevent_restoration_proposal(self):
        report, root, change = fixture()
        restored = copy.deepcopy(change)
        restored.update(id="change-2", at="2027-01-02T05:00:30Z")
        restored["fields"].update(before="denied", after="granted")
        plan = build(report, [root, change, restored], lean="off")
        self.assertEqual(plan["kind"], "iam_binding_review")
        self.assertEqual(plan["refs"], ["denied-1", "change-2"])

    def test_binding_change_after_denial_requires_current_state_review(self):
        report, root, change = fixture()
        restored = copy.deepcopy(change)
        restored.update(id="change-2", at="2027-01-02T05:01:30Z")
        restored["fields"].update(before="denied", after="granted")
        plan = build(report, [root, change, restored], lean="off")
        self.assertEqual(plan["kind"], "iam_binding_review")
        self.assertEqual(plan["refs"], ["denied-1", "change-2"])

    def test_schema_fix_requires_target_and_version(self):
        report, root, _ = fixture()
        report["causal20"]["mechanism"] = "schema_mismatch"
        root["kind"] = "schema_mismatch"
        root["fields"] = {
            "dataset": "feeds.sales", "column": "customer_type",
            "expected_type": "STRING", "actual_type": "INT64",
            "repo": "owner/data", "path": "contracts/sales.yaml",
            "contract_revision": "ca7f10",
        }
        plan = build(report, [root], lean="off")
        self.assertEqual(plan["kind"], "schema_restore_contract")
        self.assertIn("feeds.sales.customer_type", plan["proposal"])
        root["fields"].pop("contract_revision")
        stale = build(report, [root], lean="off")
        self.assertEqual(stale["status"], "investigate")

    def test_rejected_or_missing_approval_and_specific_upstream_request(self):
        report, root, _ = fixture()
        root.update(kind="workflow_failure")
        root["fields"] = {"job_id": "carry-snapshot", "state": "FAILED"}
        trace = report["causal20"]
        trace.update(mechanism=None, observations=trace["witnesses"], witnesses=[])
        plan = build(report, [root], lean="off")
        self.assertEqual(plan["status"], "investigate")
        self.assertEqual(plan["kind"], "upstream_failure")
        self.assertIn("carry-snapshot", plan["proposal"])

    @unittest.skipUnless(shutil.which("lean"), "Lean unavailable")
    def test_lean_accepts_grounded_plan_and_rejects_tampered_policy_rows(self):
        report, root, change = fixture()
        plan = build(report, [root, change], lean="required")
        self.assertTrue(plan["verification"]["formal"])
        for row in ("1 1 1 0 1 1", "1 1 1 1 0 1", "0 0 0 0 1 0"):
            check = subprocess.run(
                [shutil.which("lean"), "-j1", "--run", str(PROOF)],
                input=row+"\n", text=True, capture_output=True, check=True,
            )
            self.assertEqual(check.stdout.splitlines()[-1], "reject")


if __name__ == "__main__":
    unittest.main()
