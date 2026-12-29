"""Tests for the optional bounded lead queue and existing v09 scoring."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

from tracewise.leads24 import main, queue_scores, queue_votes


class ReviewLeadTest(unittest.TestCase):
    def test_rank_by_support_with_exact_budget(self):
        result = queue_votes([False, True, True, False, False, False],
                             [False, False, False, False, True, False],
                             seconds=60, budget=1, gap_seconds=180)
        self.assertEqual(result['candidate_groups'], 2)
        self.assertEqual(result['omitted_for_budget'], 1)
        self.assertEqual(len(result['leads']), 1)
        lead, = result['leads']
        self.assertEqual((lead['arm'], lead['first_index'], lead['last_index']),
                         ('forecast', 1, 2))
        self.assertFalse(lead['confirmed'])
        self.assertFalse(lead['executable'])
        self.assertEqual(lead['first_elapsed_seconds'], 60)

    def test_confirmation_interrupts_group_and_is_never_emitted(self):
        lead_groups = queue_votes([0, 0, 1, 0, 0, 0], [1, 1, 0, 0, 1, 0],
                                  seconds=60, budget=10, gap_seconds=300)
        self.assertEqual([(lead['arm'], lead['first_index'], lead['last_index'])
                          for lead in lead_groups['leads']],
                         [('statistical', 0, 1), ('statistical', 4, 4)])

    def test_zero_budget_still_records_omitted_groups(self):
        result = queue_votes([0, 1, 0], [0, 0, 1], seconds=300, budget=0)
        self.assertEqual(result['candidate_groups'], 2)
        self.assertEqual(result['omitted_for_budget'], 2)
        self.assertEqual(result['leads'], [])

    def test_scores_preserve_shipped_two_of_three_persistence(self):
        result = queue_scores([0, 3, 3, 0, 0], [0, 0, 0, 0, 0],
                              seconds=60, budget=3, gap_seconds=120)
        lead, = result['leads']
        self.assertEqual((lead['first_index'], lead['last_index'], lead['supporting_votes']),
                         (2, 3, 2))

    def test_rejects_invalid_caps_cadences_lengths_and_nonfinite_values(self):
        for forecast, second, seconds, budget in (
                ([0, 1], [1], 60, 1), ([0, 1], [0, 1], 0, 1),
                ([0, 1], [0, 1], 60, 101), ([float('nan')], [0], 60, 1)):
            with self.subTest(forecast=forecast, second=second, cadence=seconds, budget=budget):
                with self.assertRaises(ValueError):
                    queue_votes(forecast, second, seconds=seconds, budget=budget)

    def test_cli_accepts_a_native_vote_index_ledger(self):
        with TemporaryDirectory() as root:
            source, output = (Path(root) / name for name in ('votes.json', 'leads.json'))
            source.write_text(json.dumps({'observations': 3, 'forecast_votes': [],
                                          'statistical_votes': [1]}))
            main([str(source), '--seconds', '300', '--budget', '1', '--out', str(output)])
            result = json.loads(output.read_text())
        self.assertEqual(result['leads'][0]['arm'], 'statistical')
        self.assertEqual(result['leads'][0]['first_elapsed_seconds'], 300)


if __name__ == '__main__':
    unittest.main()
