"""Independent model review boundaries. These use synthetic response objects, never usage evidence."""
from copy import deepcopy
import json
import unittest

from tracewise.dory_review25 import _prompt, _validate, options, review
from tracewise.dory_reasoner import MODEL_ALIAS


class ModelReview(unittest.TestCase):
    def setUp(self):
        self.report = dict(
            investigation25=dict(
                hypotheses=[dict(title='Upstream denial', refs=['e1'], status='supported'),
                            dict(title='Argument error', refs=['e1'], status='weakened')],
                timeline=[dict(refs=['e1']),dict(refs=['e3'])]),
            sources23=[dict(id='e1',at='2026-09-12T06:00:00Z',kind='failure',detail='Writer was denied permission.'),
                       dict(id='e2',at='2026-09-12T05:57:00Z',kind='trace',detail='Unbound record.'),
                       dict(id='e3',at='2026-09-12T05:58:00Z',kind='trace',detail='password=never-share')],
            verdict='incident', workflow23={'diagnosis':'permission_denied'},
            evidence_verification={'formal':True},usage={})
        self.menu,self.rows = options(self.report)

    def answer(self,content):
        return dict(model=MODEL_ALIAS,object='chat.completion',usage=dict(prompt_tokens=127,completion_tokens=7,total_tokens=134),
                    choices=[dict(finish_reason='stop',message=dict(role='assistant',content=content))])

    def test_input_hides_verdict_and_filters_unbound_records(self):
        source = _prompt(self.menu,self.rows)['messages'][1]['content']
        self.assertEqual(set(self.rows),{'R1'})
        self.assertEqual(json.loads(source)['hypotheses']['H1'],'Argument error')
        for term in ('supported','weakened','Unbound','never-share','permission_denied'):
            self.assertNotIn(term,source)

    def test_exact_pair_maps_to_evidence(self):
        got=_validate(self.answer('{"choice":"H2","receipt":"R1"}'),127,self.menu,self.rows)
        self.assertEqual((got['index'],got['record_id']),(0,'e1'))

    def test_refuses_outside_id_duplicate_keys_and_text(self):
        for bad in ('{"choice":"H3","receipt":"R1"}','{"choice":"H2","receipt":"R1","receipt":"R2"}',
                    '{"choice":"H2","receipt":"R9"}','{"choice":"NONE","receipt":"R1"}',
                    '{"choice":"H2","receipt":"R1","action":"run"}'):
            with self.assertRaises((ValueError,KeyError)):
                _validate(self.answer(bad),127,self.menu,self.rows)

    def test_abstain_and_no_forged_meter(self):
        data=self.answer('{"choice":"NONE","receipt":"NONE"}')
        self.assertEqual(_validate(data,127,self.menu,self.rows)['status'],'abstained')
        for k,v in [('model','other'),('usage',dict(prompt_tokens=127,completion_tokens=7,total_tokens=133))]:
            with self.assertRaises(ValueError):
                _validate(dict(data,**{k:v}),127,self.menu,self.rows)
        invalid=deepcopy(data)
        invalid['choices'][0]['message']['tool_calls']=['exec']
        with self.assertRaises(ValueError):
            _validate(invalid,127,self.menu,self.rows)

    def test_no_model_on_healthy_or_inconclusive_signals(self):
        for verdict in ('false_alarm','unknown'):
            r=review(dict(self.report,verdict=verdict),object())
            self.assertEqual('skipped',r['status'])

    def test_rejects_starting_on_existing_model_receipt(self):
        with self.assertRaises(ValueError):
            review(dict(self.report,usage=dict(inference_calls=1)),object())
