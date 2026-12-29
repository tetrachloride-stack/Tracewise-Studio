"""Exercise the native gate separately from Dory. Model decisions here are test inputs."""
from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
import os
import shutil
import subprocess
import unittest
from unittest.mock import patch

from run23 import ROOT, investigate_package, prepare
from tracewise.dory_review25 import options, _prompt
from tracewise.investigation25 import explain
from tracewise.studio_gate25 import PROOF, VERSION, _selection, _sources, authorize, check

LEAN = shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')


def incident(lean):
    path = ROOT / 'demo_intake24' / 'pipeline-permission' / 'bundle.json'
    package = investigate_package(prepare(json.loads(path.read_bytes())), lean=lean)
    package['investigation25'] = explain(package)
    return package


def _fixture_selection(package, index=0, ref=None):
    """Construct the expected transport metadata for a unit-test selection."""
    menu, rows = options(package)
    candidates = {k: v[0] for k, v in menu.items()}
    records = {k: row['id'] for k, row in rows.items()}
    choice = next(k for k, v in candidates.items() if v == index)
    ref = ref or package['investigation25']['hypotheses'][index]['refs'][0]
    receipt = next(k for k, v in records.items() if v == ref)
    package['usage']['inference_calls'] = 1
    package['dory_review'] = dict(status='selected', index=index, record_id=ref,
                                  candidates=candidates, records=records,
                                  selection=dict(choice=choice, receipt=receipt),
                                  prompt_sha256=sha256(json.dumps(_prompt(menu, rows), sort_keys=True).encode()).hexdigest())


class GateBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = incident('off')

    def test_unknown_malformed_and_unavailable_answers(self):
        package = deepcopy(self.package)
        rows = _sources(package)
        for status in ('unavailable', 'withheld', 'invalid', 'selected'):
            with self.subTest(status=status):
                package['dory_review'] = {'status': status}
                self.assertFalse(_selection(package, rows)[1])
        for status in ('skipped', 'abstained'):
            package['dory_review'] = {'status': status}
            self.assertTrue(_selection(package, rows)[1])
            package['dory_review']['index'] = 0
            self.assertFalse(_selection(package, rows)[1])

    def test_checked_candidate_and_prompt(self):
        package = deepcopy(self.package)
        _fixture_selection(package)
        rows = _sources(package)
        self.assertEqual(_selection(package, rows), (True, True, 1, [1]))
        for key, bad in (('index', True), ('index', -1), ('index', 120),
                         ('record_id', 'forged'), ('prompt_sha256', ''), ('records', {}),
                         ('candidates', {}), ('selection', {'choice': 'X', 'receipt': 'R1'})):
            with self.subTest(key=key):
                forged = deepcopy(package)
                forged['dory_review'][key] = bad
                self.assertFalse(_selection(forged, rows)[1])
        package['usage']['inference_calls'] = 0
        self.assertFalse(_selection(package, rows)[1])

    def test_no_native_fallback(self):
        with patch.dict(os.environ, TRACEWISE_LEAN='/unavailable/missing-lean'):
            with self.assertRaisesRegex(ValueError, 'Lean 4.37.1'):
                check(self.package)

    def test_wrong_version_and_nonzero_exit_block(self):
        with patch('tracewise.studio_gate25.shutil.which', return_value='lean'):
            for code, out in ((0, 'TW25-STUDIO 4.15.0\n0100\n'), (1, f'TW25-STUDIO {VERSION}\n0100\n')):
                run = subprocess.CompletedProcess([], code, out, '')
                with patch('tracewise.studio_gate25.subprocess.run', return_value=run):
                    with self.assertRaises(ValueError):
                        check(self.package)


@unittest.skipUnless(LEAN, 'Run with the pinned Lean executable for native tests.')
class StudioGateLean(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = incident('required')
        _fixture_selection(cls.package)

    def test_every_policy_combination(self):
        lines, expected = [], [f'TW25-STUDIO {VERSION}']
        bits = lambda flags: ''.join(str(int(x)) for x in flags)
        for flags in product((False, True), repeat=8):
            incident_flag, proofs, plan, ro, claim, valid, current, human = flags
            for choice, ids, cited in ((1, '1,2', True), (9, '1,2', True),
                                       (1, '1,3', False), (1, '-', False)):
                lines.append(f'{bits(flags)} {choice} 1 {ids} 1,2')
                support = claim and valid and choice == 1
                ready = incident_flag and proofs and plan and ro and cited and valid and (not claim or support)
                expected.append(bits([support, cited, ready, ready and current and human]))
        run = subprocess.run([LEAN, '-j1', '--run', str(PROOF)], text=True,
                             input='\n'.join(lines) + '\n', capture_output=True, check=True, timeout=45)
        self.assertEqual(run.stdout.splitlines(), expected)

    def test_only_same_revision_allows_human_review(self):
        package = deepcopy(self.package)
        package['studio_gate'] = receipt = check(package)
        self.assertTrue(receipt['formal'] and receipt['eligible'] and receipt['advice_supported'])
        self.assertFalse(receipt['authorized'])
        self.assertTrue(authorize(package, deepcopy(receipt))['authorized'])
        package['remediation']['proposal'] = 'Changed after review'
        with self.assertRaises(ValueError):
            authorize(package, receipt)

    def test_model_must_pick_supported_hypothesis_and_matching_record(self):
        for index, ref in ((1, None), (0, 'eta-prior-policy')):
            package = deepcopy(self.package)
            _fixture_selection(package, index, ref)
            gate = check(package)
            self.assertTrue(gate['formal'] and gate['has_claim'])
            self.assertFalse(gate['eligible'] or gate['advice_supported'])

    def test_disappearing_record_and_stale_native_receipt(self):
        package = deepcopy(self.package)
        del package['sources23'][-1]
        gate = check(package)
        self.assertFalse(gate['eligible'] or gate['citations_bound'])
        package = deepcopy(self.package)
        package['evidence_verification']['ranking']['proof_sha256'] = 'stale'
        self.assertFalse(check(package)['eligible'])


if __name__ == '__main__':
    unittest.main()
