import unittest
from unittest.mock import Mock

from test_dory_evidence import mocked_reviewer, scoped_report
from tracewise.advisory23 import review
from tracewise.dory_evidence import cause_gate
from tracewise.causal_policy24 import CAUSE_ROLES


class DoryAbstentionTests(unittest.TestCase):
    def test_a_literal_quote_without_causal_support_is_context_only(self):
        examples = (
            'The dispatch commit was declined with reason unavailable.',
            'Presented epoch 81 was superseded by active epoch 88 after the rejection.',
            'Presented fencing token 5 and active leader epoch 9 were logged for review.',
            'The storage journal denied the request after the authority rotated.',
            'The incident timeline says the cleanup later invalidated a cached value.',
            'For the unrelated mirror, the missing input caused a commit failure.',
            'The ticket notes there was no evidence of disk full during the write.',
        )
        self.assertNotIn('diagnostic_lead', CAUSE_ROLES)
        for text in examples:
            with self.subTest(text=text):
                self.assertIsNotNone(cause_gate(text))
                reviewer=mocked_reviewer()
                result=reviewer.propose([{'id':'R1','text':text}])
                self.assertEqual(result['decision'],'abstain')
                reviewer._request.assert_not_called()

    def test_an_explicit_rejection_reason_remains_eligible(self):
        retained = (
            'The commit was rejected because the presented epoch was older.',
            'Refusal reason: the controller revoked the generation attached to the write lease.',
            'The journal named the loss of the write lease as the reason for rejecting the append.',
            'Commit declined: the submitted leader term 21 was superseded by active term 25.',
            'NoSuchKey: the configuration object for this load is missing.',
            'The release overloaded the queue, causing writes to fail with an exhausted capacity limit.',
        )
        for text in retained:
            with self.subTest(text=text):
                self.assertIsNone(cause_gate(text, text))

    def test_incompatible_or_conflicting_authority_vetoes_an_explicit_claim(self):
        cause='Commit denied because the presented authority value was older.'
        for tail in (
            'Presented fencing token 5 with active writer generation 9.',
            'Presented epoch 12 and active epoch 15 were logged, while the final field assigns active epoch 10.',
        ):
            with self.subTest(tail=tail):
                self.assertEqual(cause_gate(cause,cause+' '+tail),'conflicting_authority')

    def test_host_rechecks_cause_when_a_model_adapter_bypasses_its_schema(self):
        report=scoped_report()
        note='A maintenance note was attached after the deployment.'
        item=report['workflow23']['causal_evidence'][0]
        item['excerpt']+=' '+note
        report['sources23'][0]['detail']+=' '+note
        reviewer=Mock()
        reviewer.propose.return_value={
            'decision':'propose','receipt':'R2','quote':note,'context_quote':'',
            'mechanism_basis':'receipt_spans','failure':None,
        }
        result=review(report,reviewer)
        self.assertEqual(result['status'],'abstained')
        self.assertNotIn('mechanism',result)

