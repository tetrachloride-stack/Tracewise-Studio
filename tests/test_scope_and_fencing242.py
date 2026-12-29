"""Regression checks for native scope triage and writer fencing evidence."""
from copy import deepcopy
from itertools import product
import os
import shutil
import unittest

from run23 import investigate_package, prepare
from tracewise.desk23 import review_ready
from tracewise.outcome23 import check


WHEN = '2027-01-02T10:20:00Z'
SEEN = '2027-01-02T10:25:00Z'
AFTER = '2027-01-02T10:55:00Z'
HAS_LEAN = bool(shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean'))


def native_case(**event_fields):
    return {
        'schema':'tracewise.intake.v1',
        'alert':{
            'id':'check-publication', 'at':'2027-01-02T10:45:00Z', 'component':'index-committer',
            'target':{'provider':'export','run_id':'publish-early','attempt_id':'trial-one',
                      'operation_id':'commit-index','started_at':'2027-01-02T10:10:00Z'},
            'metric':{'name':'Write delay','unit':'seconds','value':28,'max':10},
        },
        'sources':[{'kind':'records','records':[{
            'id':'commit-observation','at':WHEN,'observed_at':SEEN,'component':'index-committer',
            'source':'Native terminal export','case_id':'check-publication','run_id':'publish-early','purpose':'failure',
            'event':{'status':'FAILED','attempt_id':'trial-one','operation_id':'commit-index',
                     'operation':'commit index',**event_fields},
        }]}],
    }


def run(bundle, mode='off'):
    return investigate_package(prepare(bundle),lean=mode)


def records(bundle):
    return bundle['sources'][0]['records']


class NativeOutcome242Tests(unittest.TestCase):
    def test_a_breached_signal_survives_unscoped_execution(self):
        for problem in ('absent','clockless','late','competing_attempts'):
            with self.subTest(problem=problem):
                b=native_case(error_code='ECONNREFUSED')
                if problem=='absent':
                    records(b).clear()
                elif problem=='clockless':
                    records(b)[0].pop('observed_at')
                elif problem=='late':
                    records(b)[0]['observed_at']=AFTER
                else:
                    b['alert']['target'].pop('attempt_id')
                    second=deepcopy(records(b)[0])
                    second['id']='another-terminal'
                    second['event'].update(status='SUCCESS',attempt_id='trial-two')
                    second['event'].pop('error_code')
                    records(b).append(second)
                r=run(b)
                workflow=r['workflow23']
                self.assertEqual(r['verdict'],'insufficient_evidence')
                self.assertTrue(workflow['monitor_signal']['breach'])
                self.assertFalse(workflow['outcome_policy']['scope_resolved'])
                self.assertEqual(workflow['outcome_policy']['terminal_conflict'],problem=='competing_attempts')
                self.assertIsNone(r['causal20']['mechanism'])
                self.assertFalse(r['impact_refs'])
                self.assertTrue(r['missing'])
                self.assertFalse(review_ready(r))

    def test_real_failure_and_scoped_success_are_independent_of_alarm_threshold(self):
        b=native_case()
        b['alert']['metric']['value']=1
        r=run(b)
        self.assertEqual(r['verdict'],'incident')
        self.assertIsNone(r['causal20']['mechanism'])
        self.assertFalse(r['workflow23']['monitor_signal']['breach'])

        b=native_case(status='SUCCESS')
        self.assertEqual(run(b)['verdict'],'false_alarm')
        b['alert']['freshness']={'lag_minutes':22,'sla_minutes':15,'downstream':['dispatch-board']}
        r=run(b)
        self.assertEqual(r['verdict'],'incident')
        self.assertEqual(r['domain'],'Freshness breach')
        self.assertIn('completed',r['cause'])
        self.assertFalse(r['clear_refs'])
        self.assertFalse(review_ready(r))

    @unittest.skipUnless(HAS_LEAN,'Lean unavailable')
    def test_source_bound_truth_table_agrees_with_lean(self):
        for scope,conflict,failed,success,breached in product((False,True),repeat=5):
            r=check(scope_resolved=scope,conflict=conflict,failed=failed,success=success,
                    breached=breached,lean='required')
            expected='insufficient_evidence'
            if scope and not conflict and failed!=success:
                expected='incident' if failed or breached else 'false_alarm'
            self.assertEqual(r['verdict'],expected)
            self.assertTrue(r['formal'])


class Fencing242Tests(unittest.TestCase):
    def test_typed_and_narrated_terminal_pairs_resolve_same_mechanism(self):
        for event in (
            {'error_code':'PRODUCER_FENCED','presented_epoch':9,'current_epoch':12},
            {'fence_status':'REJECTED_STALE_GENERATION','submitted_generation':100,'active_generation':103},
            {'detail':'The journal fenced the commit. Active generation 12, the writer submitted generation 11.'},
            {'error_code':'STORE_COMMIT_DECLINED',
             'detail':'The write was refused when producer generation 11 was below active producer generation 16.'},
            {'error_code':'INDEX_UPDATE_REFUSED',
             'detail':'The coordinator rejected the commit from a superseded publisher. Submitted term 8, current term 10.'},
        ):
            with self.subTest(event=event):
                r=run(native_case(**event))
                self.assertEqual(r['verdict'],'incident')
                self.assertEqual(r['causal20']['mechanism'],'stale_writer_fencing')
                self.assertEqual(r['causal20']['witnesses'][0]['record_id'],'commit-observation')
                self.assertFalse(review_ready(r))

    def test_opaque_equal_reversed_hypothetical_or_conflicting_do_not_name_fencing(self):
        for event in (
            {'error_code':'WRITER_FENCED'},
            {'error_code':'WRITER_FENCED','presented_epoch':12,'current_epoch':12},
            {'error_code':'WRITER_FENCED','presented_epoch':13,'current_epoch':12},
            {'error_code':'LEASE_EXPIRED','presented_epoch':9,'current_epoch':12},
            {'detail':'Warning: if the writer is fenced, check the current epoch 12 and the presented epoch 11.'},
            {'error_code':'SERVICE_RESPONSE_FAILURE','presented_epoch':6,'current_epoch':10,
             'detail':'A checksum comparison failed during the write.'},
            {'error_code':'WRITER_FENCED','presented_epoch':9,'active_epoch':10,
             'detail':'The writer was not fenced.'},
            {'error_code':'WRITER_FENCED','presented_epoch':9,'current_epoch':12,'sqlstate':'40001'},
            {'error_code':'WRITER_FENCED','presented_epoch':9,'current_epoch':12,
             'detail':'The current writer epoch is 12 while the writer held epoch 10.'},
        ):
            with self.subTest(event=event):
                r=run(native_case(**event))
                self.assertEqual(r['verdict'],'incident')
                self.assertIsNone(r['causal20']['mechanism'])
                self.assertFalse(review_ready(r))

    def test_wrong_attempt_late_and_success_cannot_name_fencing(self):
        for problem in ('wrong_attempt','late','success'):
            with self.subTest(problem=problem):
                b=native_case(error_code='PRODUCER_FENCED',writer_epoch=9,active_epoch=10)
                if problem=='wrong_attempt':
                    records(b)[0]['event']['attempt_id']='trial-other'
                elif problem=='late':
                    records(b)[0]['observed_at']=AFTER
                else:
                    records(b)[0]['event']['status']='SUCCESS'
                r=run(b)
                self.assertIsNone(r['causal20']['mechanism'])
                self.assertFalse(review_ready(r))

