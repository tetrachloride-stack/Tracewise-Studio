import itertools
import os
import random
import shutil
import unittest

from tracewise.verify22 import choose, verify


def hypothesis(identifier, score, admissible=True):
    return {"id": identifier, "score": score, "admissible": admissible}


class SemanticPolicyTests(unittest.TestCase):
    def test_margin_and_tie(self):
        self.assertIsNone(choose([hypothesis("a", 6), hypothesis("b", 5)], True))
        self.assertIsNone(choose([hypothesis("a", 10), hypothesis("b", 10)], True))
        self.assertEqual(choose([hypothesis("a", 6), hypothesis("b", 4)], True), "a")

    def test_admissibility_and_outcome(self):
        hypotheses = [hypothesis("a", 6), hypothesis("b", 30, False)]
        self.assertEqual(choose(hypotheses, True), "a")
        self.assertIsNone(choose(hypotheses, False))
        self.assertIsNone(choose([hypothesis("a", 5)], True))
        self.assertIsNone(choose([hypothesis("b", 100, False)], True))
        self.assertIsNone(choose([], True))

    def test_tampering_and_duplicate_ids(self):
        hypotheses = [hypothesis("a", 6), hypothesis("b", 4)]
        for selected in (None, "b", "injected"):
            with self.assertRaises(ValueError):
                verify(hypotheses, selected, incident=True, lean="off")
        with self.assertRaises(ValueError):
            verify(hypotheses, "a", incident=True, lean="off", read_only=False)
        with self.assertRaises(ValueError):
            choose(hypotheses + [hypothesis("a", 8)], True)
        with self.assertRaises(ValueError):
            choose([hypothesis("a", True)], True)

    def test_order_and_opaque_ids(self):
        hypotheses = [
            hypothesis("unusual id\n2 8 1", 8),
            hypothesis("b", 6),
            hypothesis("c", 18, False),
        ]
        for rows in itertools.permutations(hypotheses):
            self.assertEqual(choose(rows, True), hypotheses[0]["id"])

    @unittest.skipUnless(shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean"), "Lean unavailable")
    def test_lean_checks_actual_rows_including_abstentions(self):
        rng = random.Random(22)
        for _ in range(150):
            rows = [
                hypothesis(str(index), rng.randint(-9, 22), bool(rng.getrandbits(1)))
                for index in range(rng.randint(0, 9))
            ]
            incident = bool(rng.getrandbits(1))
            winner = choose(rows, incident)
            report = verify(rows, winner, incident=incident)
            self.assertTrue(report["formal"])
            self.assertEqual(report["selected"], winner)
            self.assertEqual(report["hypotheses_checked"], len(rows))
