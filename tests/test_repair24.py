"""Test the comparison's evidence binding and approval decision."""
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import unittest

from run23 import investigate_package, prepare
from tracewise.desk23 import review_ready
from tracewise.repair24 import REQUIREMENTS, _evaluate, authorize


BUNDLE = Path(__file__).resolve().parents[1] / "demo_intake24/pipeline-permission/bundle.json"
HAS_LEAN = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean") is not None


def case():
    return json.loads(BUNDLE.read_bytes())


def analyze(bundle, lean="off"):
    return investigate_package(prepare(bundle), lean=lean)


def receipts(bundle):
    return bundle["sources"][0]["records"]


class RepairComparisonTests(unittest.TestCase):
    def test_retained_receipts_support_one_scoped_option_without_opening_unverified_approval(self):
        report = analyze(case())
        comparison = report["remediation"]["comparison"]
        self.assertEqual(report["causal20"]["mechanism"], "permission_denied")
        self.assertTrue(all(comparison["inputs"].values()))
        self.assertFalse(comparison["verification"]["formal"])
        self.assertEqual(comparison["selected"], "hold")
        self.assertFalse(review_ready(report))

    def test_withdrawing_a_receipt_keeps_the_causal_finding(self):
        for removed, requirement in (("eta-prior-policy", "prior_policy"),
                                     ("eta-prior-success", "prior_success"),
                                     ("eta-policy-change", "audit_removal")):
            with self.subTest(removed=removed):
                bundle = case()
                receipts(bundle)[:] = [row for row in receipts(bundle) if row["id"] != removed]
                report = analyze(bundle)
                comparison = report["remediation"]["comparison"]
                self.assertFalse(comparison["inputs"][requirement])
                self.assertEqual(comparison["selected"], "hold")
                self.assertEqual(report["causal20"]["mechanism"], "permission_denied")
                self.assertNotIn(removed, comparison["refs"])
                self.assertFalse(review_ready(report))

    def test_late_wrong_resource_expanded_or_conflicting_policy_fails_closed(self):
        for defect in ("late", "wrong_resource", "expanded_role", "conflict", "different_revision"):
            with self.subTest(defect=defect):
                bundle = case()
                policy = next(row for row in receipts(bundle) if row["id"] == "eta-prior-policy")
                fields = policy["review"]["fields"]
                if defect == "late":
                    policy["observed_at"] = "2026-12-28T09:58:00Z"
                elif defect == "wrong_resource":
                    fields["resource"] = "projects/dispatch-demo/datasets/unrelated"
                elif defect == "expanded_role":
                    fields["role_permissions"].append("bigquery.tables.delete")
                elif defect == "different_revision":
                    fields["policy_revision"] = "different-policy"
                else:
                    other = deepcopy(policy)
                    other["id"] = "eta-policy-conflict"
                    other["review"]["fields"]["approved"] = False
                    receipts(bundle).append(other)
                report = analyze(bundle)
                comparison = report["remediation"]["comparison"]
                self.assertFalse(comparison["verification"]["results"]["restore_exact"][0])
                self.assertFalse(review_ready(report))

    @unittest.skipUnless(HAS_LEAN, "Lean unavailable")
    def test_kernel_and_engineer_event_allow_only_exact_current_review(self):
        report = analyze(case(), "required")
        comparison = report["remediation"]["comparison"]
        self.assertTrue(review_ready(report))
        self.assertEqual(comparison["verification"]["results"], {
            "hold": [False, False], "restore_exact": [True, False], "broaden": [False, False],
        })
        self.assertEqual(authorize(comparison)["results"]["restore_exact"], [True, True])
        stale = _evaluate(dict.fromkeys(REQUIREMENTS, True), "required", current=False, human=True)
        self.assertEqual(stale["results"]["restore_exact"], [True, False])
        modified = case()
        receipts(modified)[:] = [row for row in receipts(modified) if row["id"] != "eta-prior-policy"]
        withdrawn = analyze(modified, "required")
        receipt = withdrawn["remediation"]["comparison"]["verification"]
        self.assertTrue(receipt["formal"])
        self.assertEqual(receipt["results"]["restore_exact"], [False, False])
        self.assertFalse(review_ready(withdrawn))

