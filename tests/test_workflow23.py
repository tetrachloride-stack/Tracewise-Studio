"""Rehearsal regressions for the proposal and evidence boundary."""
import json
from pathlib import Path
import unittest

from tracewise.workflow23 import investigate

ROOT=Path(__file__).resolve().parents[1]


def demo():
    return json.loads((ROOT/'demo23/gcp-permission/bundle.json').read_bytes())


class Workflow23Tests(unittest.TestCase):
    def check(self,bundle,focus=None):
        r=investigate(bundle,lean='off',focus=focus)
        self.assertFalse(r['approval']['applied'])
        self.assertFalse(r['remediation']['applied'])
        self.assertFalse(r['remediation']['executable'])
        return r

    def test_follow_dependency_and_hold_without_complete_repair_evidence(self):
        r=self.check(demo())
        self.assertEqual(r['workflow23']['chain'],['eta-write-denied','eta-sla-breach'])
        self.assertEqual(r['causal20']['mechanism'],'permission_denied')
        self.assertEqual(r['remediation']['status'],'investigate')
        self.assertEqual(r['remediation']['comparison']['selected'],'hold')
        self.assertEqual(r['remediation']['target']['permission'],'bigquery.tables.updateData')
        self.assertEqual(r['remediation']['target']['path'],'infra/dispatch/eta_table_iam.tf')
        self.assertEqual(set(r['remediation']['refs']),{'eta-write-denied','eta-policy-change'})
        self.assertEqual(r['usage']['tool_calls'],4)
        self.assertTrue(r['workflow23']['impact']['breach'])

    def test_missing_config_and_wrong_attempt_are_evidence_requests(self):
        b=demo()
        b['records'].pop()
        r=self.check(b)
        self.assertEqual(r['remediation']['kind'],'iam_binding_review')
        self.assertTrue(r['missing'])
        r=self.check(b,focus=r['missing'][0])
        self.assertEqual(r['workflow23']['steps'][-1]['tool'],'recheck_scoped_sources')
        wrong=demo()
        wrong['records'][-1]['event']['attempt_id']='separate-attempt'
        r=self.check(wrong)
        self.assertEqual(r['remediation']['status'],'investigate')
        self.assertNotIn('eta-policy-change',{x['id'] for x in r['sources23']})

    def test_late_or_mismatched_pointer_withholds_proposal(self):
        late=demo()
        late['records'][1]['observed_at']='2026-12-28T09:10:00Z'
        r=self.check(late)
        self.assertIsNone(r['causal20']['mechanism'])
        self.assertEqual(r['remediation']['status'],'investigate')
        self.assertNotIn('eta-write-denied',{x['id'] for x in r['sources23']})

    def test_downstream_and_prior_permission_are_required(self):
        b=demo()
        b['alert']['lineage']=[]
        r=self.check(b)
        self.assertEqual(r['remediation']['status'],'investigate')
        self.assertIsNone(r['causal20']['mechanism'])
        other=demo()
        other['records'][-1]['review']['fields']['permission']='bigquery.tables.get'
        r=self.check(other)
        self.assertEqual(r['remediation']['status'],'investigate')

    def test_observed_failed_job_is_not_a_poll_failure(self):
        fallback=demo()
        record=fallback['records'][1]
        record['event'].pop('grpc_status')
        record['event']['detail']='Waiter observed the tracked job FAILED. Get the failed task log.'
        record['event']['error_code']='PERMISSION_DENIED'
        record['review']={'kind':'workflow_failure','fields':{
            'job_id':'warehouse-job-a','state':'FAILED'}}
        fallback['records'].pop()
        r=self.check(fallback)
        self.assertEqual(r['verdict'],'incident')
        self.assertIsNone(r['causal20']['mechanism'])
        self.assertIn('warehouse-job-a',r['remediation']['proposal'])
        self.assertEqual(r['remediation']['status'],'investigate')

    def test_workflow_followup_metadata_does_not_erase_typed_diagnostic(self):
        b=demo()
        source=b['records'][1]
        source['event']['exception_type']='DatabaseError'
        source['review']={'kind':'workflow_failure','fields':{'state':'FAILED'}}
        b['records'].pop()
        r=self.check(b)
        self.assertEqual(r['causal20']['mechanism'],'permission_denied')
        self.assertEqual(r['remediation']['status'],'investigate')

    def test_successful_target_clears_signal(self):
        healthy=demo()
        outcome=healthy['records'][0]
        outcome['event'].pop('blocked_by_operation_id')
        outcome['event']['status']='SUCCESS'
        outcome['event'].pop('detail')
        breached=self.check(healthy)
        self.assertEqual(breached['verdict'],'incident')
        self.assertTrue(breached['workflow23']['outcome_policy']['business_breach'])
        healthy['alert']['freshness']['lag_minutes']=11
        healthy['alert']['metric']['value']=11
        r=self.check(healthy)
        self.assertEqual(r['verdict'],'false_alarm')
        self.assertEqual(r['remediation']['status'],'observe')
        self.assertEqual(len(r['sources23']),1)


if __name__=='__main__':
    unittest.main()
