"""Contract tests for read-only native alert intake. No provider requests occur."""
from copy import deepcopy
from datetime import datetime
import json
import unittest
from unittest.mock import Mock, patch

from tracewise import bigquery
from tracewise.intake24 import (
    INTAKE_SCHEMA, fetch_intake_bigquery, normalize_external_identity, prepare_intake,
)
from tracewise.workflow23 import investigate

AT = '2026-11-05T12:02:00Z'
START = '2026-11-05T12:00:00Z'
END = '2026-11-05T12:01:00Z'
OBSERVED = '2026-11-05T12:01:30Z'
LATE = '2026-11-05T12:03:00Z'


def milliseconds(text):
    return str(int(datetime.fromisoformat(text).timestamp() * 1000))


def alert(target=None):
    return {'schema': INTAKE_SCHEMA,
            'alert': {'id': 'stale-report-27', 'component': 'daily-summary', 'at': AT,
                      'target': target or {'provider': 'export'}},
            'sources': []}


def bq_request():
    return alert({'provider': 'bigquery', 'project_id': 'demo-warehouse',
                  'job_id': 'report-job-123', 'location': 'US'})


def bq_job(status=None, *, ended=True):
    job = {
        'jobReference': {'projectId': 'demo-warehouse', 'jobId': 'report-job-123', 'location': 'us'},
        'statistics': {'creationTime': milliseconds(START), 'startTime': milliseconds(START)},
        'status': {'state': 'DONE'} if status is None else status,
    }
    if ended:
        job['statistics']['endTime'] = milliseconds(END)
    return job


def bq_document(status=None, *, ended=True, observed=OBSERVED):
    doc = bq_request()
    doc['sources'].append({'kind': 'bigquery_job', 'observed_at': observed,
                           'data': bq_job(status, ended=ended)})
    return doc


def record(rid='native-outcome', run='run-nightly', attempt='attempt-one',
           operation='materialize-daily', when=END, observed=OBSERVED, status='FAILED'):
    return {'id': rid, 'run_id': run, 'component': 'daily-summary',
            'purpose': 'failure', 'at': when, 'observed_at': observed, 'source': 'Execution export',
            'attempt_id': attempt, 'operation_id': operation, 'status': status}


def record_document(*rows, target=None):
    doc = alert(target=target)
    doc['sources'].append({'kind': 'records', 'records': list(rows)})
    return doc


class ExportIntakeTest(unittest.TestCase):
    def test_redacted_native_ids_keep_scope_receipt_and_dependency_joins(self):
        native_run, attempt = 'run-346198721', 'attempt-916192276'
        seen_component, upstream_component = 'svc-770876985', 'svc-877662198'
        affected_op, origin_op = 'step-844481139', 'step-903487716'
        affected_id, origin_id = 'ev-452047823', 'ev-615027399'
        original_alert = 'alert-910058328'
        affected = record(affected_id, run=native_run, attempt=attempt, operation=affected_op)
        affected.update(component=seen_component, case_id=original_alert,
                        blocked_by_operation_id=origin_op)
        origin = record(origin_id, run=native_run, attempt=attempt, operation=origin_op,
                        when='2026-11-05T12:00:50Z')
        origin.update(component=upstream_component, case_id=original_alert,
                      error_code='PERMISSION_DENIED')
        raw = record_document(affected, origin, target={'provider': 'export', 'run_id': native_run})
        raw['alert'].update(id=original_alert, component=seen_component,
                            lineage=[{'from': upstream_component, 'to': seen_component}])
        bundle = prepare_intake(raw)
        self.assertEqual(bundle['alert']['run_id'], normalize_external_identity(native_run))
        self.assertEqual(bundle['alert']['component'], normalize_external_identity(seen_component))
        self.assertEqual(bundle['records'][0]['event']['blocked_by_operation_id'],
                         normalize_external_identity(origin_op))
        serialized = json.dumps(bundle)
        for native in (native_run, attempt, original_alert, affected_id, origin_id,
                       seen_component, upstream_component, affected_op, origin_op):
            self.assertNotIn(native, serialized)
        report = investigate(bundle, lean='off')
        self.assertEqual(report['verdict'], 'incident')
        self.assertEqual(report['workflow23']['chain'],
                         [normalize_external_identity(origin_id), normalize_external_identity(affected_id)])

    def test_generated_alias_namespace_cannot_be_used_as_an_input_collision(self):
        native_value = 'run-346198721'
        alias = normalize_external_identity(native_value)
        self.assertEqual(normalize_external_identity(native_value), alias)
        self.assertNotEqual(normalize_external_identity(alias), alias)
        self.assertEqual(normalize_external_identity('run-nightly'), 'run-nightly')

    def test_raw_flat_export_resolves_native_run_without_prepared_scope(self):
        raw = record_document(record(), record('sibling-log', operation='unrelated', status=''))
        original = deepcopy(raw)
        bundle = prepare_intake(raw)
        self.assertEqual(raw, original)
        self.assertEqual(bundle['alert']['run_id'], 'run-nightly')
        self.assertEqual(bundle['alert']['pipeline_scope'],
                         {'attempt_id': 'attempt-one', 'operation_id': 'materialize-daily'})
        self.assertEqual(bundle['meta']['intake']['status'], 'resolved')
        report = investigate(bundle, lean='off')
        self.assertEqual(report['verdict'], 'incident')
        self.assertTrue(any(s['id'] == 'native-outcome' for s in report['sources23']))
        self.assertFalse(any(s['id'] == 'sibling-log' for s in report['sources23']))

    def test_two_native_scopes_stay_ambiguous_without_selector(self):
        raw = record_document(record(), record('retry-outcome', attempt='attempt-two', status='SUCCESS'))
        bundle = prepare_intake(raw)
        self.assertEqual(bundle['records'], [])
        self.assertEqual(bundle['meta']['intake']['status'], 'ambiguous')
        self.assertEqual(investigate(bundle, lean='off')['verdict'], 'insufficient_evidence')
        raw['alert']['target']['attempt_id'] = 'attempt-two'
        raw['alert']['target']['run_id'] = 'run-nightly'
        retry = prepare_intake(raw)
        self.assertEqual([r['id'] for r in retry['records']], ['retry-outcome'])
        self.assertEqual(investigate(retry, lean='off')['verdict'], 'false_alarm')
        self.assertEqual(retry['meta']['intake']['excluded']['foreign_scope'], 1)

    def test_inconsistent_same_attempt_outcomes_are_preserved_for_verified_conflict(self):
        raw = record_document(record(), record('competing-outcome', status='SUCCESS'))
        bundle = prepare_intake(raw)
        self.assertEqual(len(bundle['records']), 2)
        self.assertEqual(investigate(bundle, lean='off')['verdict'], 'insufficient_evidence')

    def test_nonterminal_provider_poll_does_not_conflict_with_later_success(self):
        raw = record_document(record('old-poll', when=START, observed=START,
                                     status={'state': 'RUNNING', 'errors': [{'reason': 'warning'}]}),
                              record('healthy', status='SUCCESS'))
        result = prepare_intake(raw)
        self.assertEqual(result['records'][0]['event']['provider_status']['state'], 'RUNNING')
        self.assertEqual(investigate(result, lean='off')['verdict'], 'false_alarm')

    def test_scoped_declared_start_supports_an_older_execution(self):
        stale = record('earlier-run', run='run-earlier', when='2026-11-05T09:14:00Z')
        result = prepare_intake(record_document(stale, record()))
        self.assertEqual(result['alert']['run_id'], 'run-nightly')
        self.assertEqual(result['meta']['intake']['excluded']['outside_attempt_window'], 1)
        target = {'provider': 'export', 'run_id': 'run-earlier', 'started_at': '2026-11-05T09:00:00Z'}
        old_bundle = prepare_intake(record_document(stale, record(), target=target))
        self.assertEqual(old_bundle['alert']['pipeline_scope']['started_at'], '2026-11-05T09:00:00Z')
        self.assertEqual(investigate(old_bundle, lean='off')['verdict'], 'incident')

    def test_outcome_without_observation_clock_cannot_select_scope(self):
        original = record()
        original.pop('observed_at')
        raw = record_document(original)
        bundle = prepare_intake(raw)
        self.assertEqual(bundle['meta']['intake']['excluded']['missing_observation_time'], 1)
        self.assertEqual(investigate(bundle, lean='off')['verdict'], 'insufficient_evidence')
        raw['sources'][0]['observed_at'] = OBSERVED
        self.assertEqual(investigate(prepare_intake(raw), lean='off')['verdict'], 'incident')

    def test_late_and_foreign_records_do_not_override_scoped_outcome(self):
        healthy = record('healthy', status='SUCCESS')
        late = record('after-decision', observed=LATE)
        foreign = record('belongs-elsewhere')
        foreign['case_id'] = 'other-alert'
        raw = record_document(healthy, late, foreign)
        result = prepare_intake(raw)
        self.assertEqual(investigate(result, lean='off')['verdict'], 'false_alarm')
        self.assertEqual(result['meta']['intake']['excluded']['after_cutoff'], 1)
        self.assertEqual(result['meta']['intake']['excluded']['foreign_scope'], 1)

    def test_record_inconsistent_source_time_rejected(self):
        raw = record_document(record(when=LATE, observed=OBSERVED))
        with self.assertRaisesRegex(ValueError, 'time order'):
            prepare_intake(raw)

    def test_duplicate_record_is_idempotent_but_conflicting_alias_refused(self):
        evidence = record()
        bundled = prepare_intake(record_document(evidence, evidence))
        self.assertEqual(len(bundled['records']), 1)
        self.assertEqual(bundled['meta']['intake']['excluded']['duplicate'], 1)
        with self.assertRaisesRegex(ValueError, 'same evidence ID'):
            prepare_intake(record_document(evidence, dict(evidence, status='SUCCESS')))

    def test_freshness_breach_with_successful_operation_does_not_clear_signal(self):
        raw = record_document(record(status='SUCCESS'))
        raw['alert']['freshness'] = {'lag_minutes': 56, 'sla_minutes': 20, 'downstream': ['report']}
        self.assertEqual(investigate(prepare_intake(raw), lean='off')['verdict'], 'incident')


class BigQueryIntakeTest(unittest.TestCase):
    def test_terminal_quota_is_distinct_from_throttling_and_unknown_failure(self):
        for reason, family, cause in (
                ('quotaExceeded', 'cloud', 'provider_quota_exceeded'),
                ('rateLimitExceeded', 'api', 'rate_limited'),
                ('jobRateLimitExceeded', 'api', 'rate_limited'),
                ('unrecognizedLimit', 'unknown', None)):
            with self.subTest(reason=reason):
                doc = bq_document({'state': 'DONE', 'errorResult': {
                    'reason': reason, 'message': 'Untrusted context not for export'}})
                bundle = prepare_intake(doc)
                report = investigate(bundle, lean='off')
                self.assertEqual(report['verdict'], 'incident')
                self.assertEqual(report['family'], family)
                self.assertEqual(report['workflow23']['diagnosis'], cause)
                self.assertEqual(report['remediation']['status'], 'investigate')
                self.assertNotIn('Untrusted context', json.dumps(report))
                if cause:
                    self.assertIn('reason=' + reason, report['sources23'][0]['detail'])
                else:
                    self.assertNotIn(reason, json.dumps(bundle))

    def test_quota_in_nonfatal_warnings_does_not_create_an_incident(self):
        doc = bq_document({'state': 'DONE', 'errors': [{'reason': 'quotaExceeded'}]})
        report = investigate(prepare_intake(doc), lean='off')
        self.assertEqual(report['verdict'], 'false_alarm')
        self.assertIsNone(report['workflow23']['diagnosis'])
        self.assertFalse(report['remediation']['executable'])

    def test_captured_job_status_and_nonfatal_warnings(self):
        for status, expected in (
                ({'state': 'DONE'}, 'false_alarm'),
                ({'state': 'DONE', 'errors': [{'reason': 'resourcesExceeded'}]}, 'false_alarm'),
                ({'state': 'DONE', 'errorResult': {'reason': 'accessDenied'}}, 'incident'),
                ({'state': 'DONE', 'errorResult': {'reason': 'opaqueProviderCode'}}, 'incident'),
                ({'state': 'RUNNING'}, 'insufficient_evidence')):
            with self.subTest(status=status):
                bundle = prepare_intake(bq_document(status, ended=status['state'] == 'DONE'))
                report = investigate(bundle, lean='off')
                self.assertEqual(report['verdict'], expected)
                self.assertFalse(report['approval']['applied'])
                self.assertFalse(report['remediation']['executable'])

    def test_done_without_end_time_and_late_observation_remain_open(self):
        args = ({'ended': False}, {'observed': LATE}, {'observed': None})
        for arg in args:
            with self.subTest(arg=arg):
                bundle = prepare_intake(bq_document(**arg))
                self.assertEqual(bundle['meta']['intake']['status'], 'incomplete')
                self.assertEqual(bundle['records'], [])
                self.assertEqual(investigate(bundle, lean='off')['verdict'], 'insufficient_evidence')

    def test_job_identity_is_exact_and_unknown_token_fields_are_not_forwarded(self):
        doc = bq_document()
        doc['sources'][0]['data']['configuration'] = {'query': {'query': 'SELECT private_column'}}
        bundle = prepare_intake(doc)
        self.assertNotIn('private_column', json.dumps(bundle))
        self.assertNotIn('report-job-123', json.dumps(bundle))
        doc['sources'][0]['data']['jobReference']['projectId'] = 'different-project'
        with self.assertRaisesRegex(ValueError, 'does not match'):
            prepare_intake(doc)

    def test_native_bigquery_pseudonym_is_stable_without_creation_time(self):
        doc = bq_document()
        old = prepare_intake(doc)['alert']
        data = doc['sources'][0]['data']
        del data['statistics']['creationTime']
        data['jobReference']['location'] = 'US'
        new = prepare_intake(doc)['alert']
        self.assertEqual(old['run_id'], new['run_id'])
        self.assertEqual(old['pipeline_scope'], new['pipeline_scope'])

    def test_live_read_is_explicitly_injected_and_uses_a_new_observation_epoch(self):
        doc = bq_request()
        doc['alert']['at'] = START
        doc['token'] = 'untrusted-envelope-value'
        mock = Mock(return_value=bq_job())
        result = fetch_intake_bigquery(doc, fetch=mock,
                                       clock=lambda: datetime.fromisoformat(OBSERVED))
        mock.assert_called_once_with('demo-warehouse', 'report-job-123', 'US')
        self.assertEqual(result['alert']['signal_at'], START)
        self.assertEqual(result['alert']['at'], OBSERVED)
        self.assertEqual(result['records'][0]['at'], END)
        self.assertEqual(result['records'][0]['observed_at'], OBSERVED)
        self.assertNotIn(doc['token'], json.dumps(result))
        self.assertEqual(investigate(result, lean='off')['verdict'], 'false_alarm')
        self.assertEqual(doc['sources'], [])

    def test_live_transport_cannot_be_triggered_by_offline_envelope(self):
        doc = bq_request()
        doc.update({'url': 'https://untrusted.invalid/native-job', 'fetch': True})
        with patch.object(bigquery, 'fetch') as mocked:
            prepared = prepare_intake(doc)
        mocked.assert_not_called()
        self.assertEqual(prepared['meta']['intake']['status'], 'incomplete')

    def test_live_path_validates_targets_before_making_provider_read(self):
        doc = bq_request()
        doc['alert']['target']['job_id'] = '../other-project'
        mock = Mock()
        with self.assertRaisesRegex(ValueError, 'job ID'):
            fetch_intake_bigquery(doc, fetch=mock)
        mock.assert_not_called()

    def test_existing_transport_defaults_to_legacy_and_opt_in_returns_native(self):
        response = Mock()
        response.status = 200
        response.getheader.return_value = None
        response.read.return_value = json.dumps(bq_job()).encode()
        connection = Mock()
        connection.getresponse.return_value.__enter__ = Mock(return_value=response)
        connection.getresponse.return_value.__exit__ = Mock(return_value=False)
        with patch.dict('os.environ', {'TRACEWISE_BQ_TOKEN': 'test-readonly-token'}), \
                patch.object(bigquery, 'HTTPSConnection', return_value=connection) as transport:
            a = bigquery.fetch('demo-warehouse', 'report-job-123', 'US')
            b = bigquery.fetch('demo-warehouse', 'report-job-123', 'US', raw=True)
        self.assertIn('events', a)
        self.assertEqual(b, bq_job())
        self.assertEqual(transport.call_args.args[0], 'bigquery.googleapis.com')
        self.assertEqual(connection.request.call_args.args[0], 'GET')
        expected = '/bigquery/v2/projects/demo-warehouse/jobs/report-job-123?'
        self.assertTrue(connection.request.call_args.args[1].startswith(expected))


class NativeSourceTests(unittest.TestCase):
    def test_github_completed_job_does_not_import_a_sibling_step_as_outcome(self):
        doc = alert({'provider': 'github', 'job_id': '481'})
        data = {'id': 481, 'status': 'completed', 'conclusion': 'failure',
                'started_at': START, 'completed_at': END,
                'steps': [{'name': 'Check package', 'conclusion': 'failure', 'completed_at': END},
                          {'name': 'Setup', 'conclusion': 'success', 'completed_at': START}]}
        doc['sources'].append({'kind': 'github_job', 'observed_at': OBSERVED, 'data': data})
        result = prepare_intake(doc)
        self.assertEqual(sum(item['purpose'] == 'failure' for item in result['records']), 1)
        self.assertEqual(investigate(result, lean='off')['verdict'], 'incident')
        doc['sources'][0]['data']['id'] = 482
        with self.assertRaisesRegex(ValueError, 'does not match'):
            prepare_intake(doc)

    def test_otlp_failure_is_bound_to_the_requested_native_trace_at_cutoff(self):
        trace_id, root = '0123456789abcdef0123456789abcdef', '0123456789abcdef'
        child = 'fedcba9876543210'
        nanos = lambda value: str(int(milliseconds(value)) * 1_000_000)
        doc = alert({'provider': 'otlp', 'trace_id': trace_id, 'root_span_id': root})
        outer = {'traceId': trace_id, 'spanId': root, 'startTimeUnixNano': nanos(START),
                 'endTimeUnixNano': nanos(END), 'status': {'code': 2},
                 'attributes': [{'key': 'tracewise.blocked_by', 'value': {'stringValue': child}}]}
        inner = {'traceId': trace_id, 'spanId': child, 'parentSpanId': root,
                 'startTimeUnixNano': nanos(START), 'endTimeUnixNano': str(int(nanos(END)) - 1_000_000),
                 'status': {'code': 2}}
        data = {'resourceSpans': [
            {'resource': {'attributes': [{'key': 'service.name', 'value': {'stringValue': 'front'}}]},
             'scopeSpans': [{'spans': [outer]}]},
            {'resource': {'attributes': [{'key': 'service.name', 'value': {'stringValue': 'warehouse'}}]},
             'scopeSpans': [{'spans': [inner]}]},
        ]}
        doc['sources'].append({'kind': 'otlp_trace', 'observed_at': OBSERVED, 'data': data})
        normalized = prepare_intake(doc)
        self.assertEqual(normalized['alert']['pipeline_scope']['trace_id'], trace_id)
        self.assertEqual(len(normalized['records']), 2)
        outcome = investigate(normalized, lean='off')
        self.assertEqual(outcome['verdict'], 'incident')
        self.assertEqual(len(outcome['workflow23']['chain']), 2)
        doc['sources'][0]['observed_at'] = LATE
        self.assertEqual(investigate(prepare_intake(doc), lean='off')['verdict'], 'insufficient_evidence')


if __name__ == '__main__':
    unittest.main()
