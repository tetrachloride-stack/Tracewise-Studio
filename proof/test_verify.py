"""Run from the project root with python proof/test_verify.py --require-lean."""
from __future__ import annotations

import itertools
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tracewise import verify

LEAN = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean")
CASES = [
    ([], [], ("match", 0, 0, 0)),
    (None, ["a"], ("unknown", 0, 0, 0)),
    (["a"], None, ("unknown", 0, 0, 0)),
    (["a", "b"], [], ("mismatch", 2, 0, 0)),
    ([], ["a", "b", "a"], ("mismatch", 0, 2, 1)),
    (["a", "b", "c"], ["b", "b", "c"], ("mismatch", 1, 0, 1)),
    (["a", "b", "c"], ["c", "b", "a"], ("match", 0, 0, 0)),
    (["a", "b"], ["a", "x", "x", "y", "y", "y"], ("mismatch", 1, 2, 3)),
]


def metrics(report):
    return tuple(report[k] for k in ("status", "missing", "unexpected", "duplicates"))


class BridgeTests(unittest.TestCase):
    def test_examples(self):
        for expected, actual, answer in CASES:
            result = verify.check(expected, actual, "off")
            self.assertEqual(metrics(result), answer)
            self.assertEqual(result["computed"], answer[0] != "unknown")
            self.assertFalse(result["formal"])

    def test_exhaustive_small_keys(self):
        # Includes replacement, omission, repetition and empty snapshots.
        keys = ["a", "b", "c"]
        for n in range(4):
            for truth in itertools.combinations(keys, n):
                for m in range(5):
                    for rows in itertools.product(keys, repeat=m):
                        report = verify.check(list(truth), list(rows), "off")
                        missing = sum(k in truth and k not in rows for k in keys)
                        unexpected = sum(k not in truth and k in rows for k in keys)
                        duplicates = sum(max(0, rows.count(k)-1) for k in keys)
                        status = "match" if sorted(truth) == sorted(rows) else "mismatch"
                        self.assertEqual(metrics(report), (status, missing, unexpected, duplicates))

    def test_private_ids(self):
        private_key = "private@example.com | #eval 99\nLean"
        self.assertEqual(verify._encode([private_key], ["é", private_key, "é"]), "1 2 1 0 1")
        self.assertNotIn(private_key, str(verify.check([private_key], [], "off")))

    def test_invalid_data(self):
        for source, rows in [(["a", "a"], []), (["  "], []), ([], [99]), ([], "abc")]:
            with self.assertRaises(ValueError):
                verify.check(source, rows, "off")
        with self.assertRaises(ValueError):
            verify.check([], [], "unsafe")

    def test_missing_executable(self):
        with patch.object(verify.shutil, "which", return_value=None):
            self.assertEqual(verify.check([], [])["backend"], "python")
            with self.assertRaises(verify.VerificationError):
                verify.check([], [], "required")

    def test_reject_disagreement(self):
        with patch.object(verify.shutil, "which", return_value=sys.executable), \
             patch.object(verify, "_cached", return_value=("4", ("match", 0, 0, 0))):
            for mode in ("required", "auto"):
                with self.assertRaises(verify.VerificationError):
                    verify.check(["a"], [], mode)

    def test_malformed_reply(self):
        with patch.object(verify.subprocess, "run",
                          return_value=subprocess.CompletedProcess([], 0, b"ok 1 2 3")):
            with self.assertRaises(verify.VerificationError):
                verify._invoke("mock", "1 1 0")


@unittest.skipUnless(LEAN, "Local Lean 4 executable unavailable")
class KernelTests(unittest.TestCase):
    def test_axioms(self):
        declarations = ["counts_exact", "match_iff_exact", "ambiguity_forces_abstention",
                        "incomplete_abstains"]
        source = verify._SOURCE.read_text("utf-8") + "\n"
        source += "\n".join("#print axioms Tracewise." + n for n in declarations)
        result = subprocess.run([LEAN, "--stdin"], input=source.encode(), capture_output=True,
                                timeout=30, cwd=verify._SOURCE.parent)
        output = result.stdout.decode("utf-8")
        self.assertEqual(result.returncode, 0, output)
        for name in declarations:
            self.assertIn("Tracewise." + name, output)
        self.assertNotIn("sorryAx", output)
        self.assertNotIn("ofReduceBool", output)

    def test_lean_vs_python(self):
        for expected, actual, answer in CASES:
            result = verify.check(expected, actual, "required")
            self.assertEqual(metrics(result), answer)
            self.assertTrue(result["formal"])
            self.assertEqual(result["backend"], "lean4")

    def test_invalid_domain_rejected(self):
        for line in ("2 1 0", "2 2 0 2", "0 0 0", "3 4 bad", "0 500001"):
            with self.assertRaises(verify.VerificationError):
                verify._invoke(LEAN, line)

    def test_seeded_replays(self):
        rng = random.Random(73)
        truth = [str(i) for i in range(1000)]
        for trial in range(6):
            rows = rng.sample(truth, 850) + rng.choices(truth[:150], k=150)
            if trial:
                rows.extend(["outside"] * trial)
            rng.shuffle(rows)
            evidence = verify.check(truth, rows, "required")
            self.assertEqual(metrics(evidence), metrics(verify.check(truth, rows, "off")))
            self.assertEqual(evidence["status"], "mismatch")


if __name__ == "__main__":
    if "--require-lean" in sys.argv:
        sys.argv.remove("--require-lean")
        if not LEAN:
            raise SystemExit("Lean 4 is required. Set TRACEWISE_LEAN or PATH.")
    unittest.main(verbosity=2)
