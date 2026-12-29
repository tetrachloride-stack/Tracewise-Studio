"""Regressions for judge exports, formal approvals and model accounting."""
import json
from unittest import TestCase
from unittest.mock import MagicMock, patch

from tracewise.deliver24 import decision_trace, render_approval
from tracewise.desk23 import review_ready
from tracewise.dory_reasoner import CHAT, INPUT_TOKENS, MODEL_ALIAS, DoryReasoner
from tracewise.usage24 import capture
from tracewise.scope_pipeline22 import _arguments


def client():
    reviewer = DoryReasoner.__new__(DoryReasoner)
    reviewer.port = 8766
    reviewer.timeout = 5
    reviewer._api_key = None
    reviewer.spec = dict(repo='fixture', rev='resolved-digest', sha256='model-sha',
                         runtime_revision='runtime-sha', gpu_layers=0, loops=2)
    return reviewer


def response(payload, status=200):
    transport = MagicMock()
    incoming = transport.getresponse.return_value.__enter__.return_value
    incoming.status = status
    incoming.read.return_value = json.dumps(payload).encode()
    return transport


class Usage24Tests(TestCase):
    def test_counts_both_model_attempts_and_distinguishes_tokenization(self):
        reviewer = client()
        def measured(input_tokens, output_tokens):
            return {'model': MODEL_ALIAS, 'usage': {'prompt_tokens': input_tokens,
                    'completion_tokens': output_tokens, 'total_tokens': input_tokens + output_tokens}}

        captures = [
            response({'input_tokens': 61}), response(measured(61, 17)),
            response({'input_tokens': 43}), response(measured(43, 7)),
        ]
        with patch('http.client.HTTPConnection', side_effect=captures), capture() as usage:
            reviewer._request(INPUT_TOKENS, {})
            reviewer._request(CHAT, {})
            reviewer._request(INPUT_TOKENS, {})
            reviewer._request(CHAT, {})
        report = {'usage': {'model': 'off', 'tool_calls': 4}}
        usage.attach(report, reviewer)
        out = report['usage']
        self.assertEqual((out['prompt_tokens'], out['completion_tokens'], out['tokens']), (104, 24, 128))
        self.assertEqual((out['model_http_calls'], out['inference_calls'], out['token_count_requests']), (4, 2, 2))
        self.assertEqual(out['tool_calls'], 4)
        self.assertEqual(out['model'], 'Dory 2.0 4B')

    def test_transport_error_is_unknown_usage_never_fourth_zero(self):
        reviewer = client()
        with patch('http.client.HTTPConnection', return_value=response({}, 503)), capture() as usage:
            with self.assertRaises(RuntimeError):
                reviewer._request(CHAT, {})
        report = {}
        usage.attach(report, reviewer)
        self.assertEqual(report['usage']['unknown_usage_calls'], 1)
        self.assertEqual(report['usage']['model_status'], 'partial')
        self.assertIsNone(report['usage']['tokens'])

    def test_model_configured_but_guard_prevented_chat_is_reported(self):
        with capture() as usage:
            pass
        report = {}
        usage.attach(report, client())
        self.assertEqual(report['usage']['model_status'], 'not_called')
        self.assertEqual(report['usage']['tokens'], 0)


class Delivery24Tests(TestCase):
    def test_severity_when_primary_unassessed(self):
        report = dict(severity='unknown', workflow23=dict(impact=dict(severity='medium')))
        self.assertIn('<dt>Severity</dt><dd>medium</dd>', render_approval(report))
        report['severity'] = 'high'
        self.assertIn('<dt>Severity</dt><dd>high</dd>', render_approval(report))
        report['severity'] = 'unknown'
        report['workflow23'] = {}
        self.assertIn('<dt>Severity</dt><dd>unknown</dd>', render_approval(report))

    def test_python_call_grammar_binds_a_specific_immediate_diagnostic(self):
        event = {'exception_type': 'TypeError'}
        for text, expected in [
            ("TypeError: archive.open() got an unexpected keyword argument 'encoding'.", True),
            ("TypeError: render() got an unexpected keyword argument 'depth'", True),
            ("TypeError: object of type 'float' has no len()", False),
            ("If it says TypeError: render() got an unexpected keyword argument 'depth'", False),
        ]:
            with self.subTest(text=text):
                self.assertEqual(any(result[1] == 'unexpected_keyword_argument'
                                     for result in _arguments(event, [text])), expected)

    def test_human_export_is_inert_and_uses_local_receipt_links(self):
        report = {
            'id': 'a-01', 'summary': '<img src=x onerror="bad()">',
            'dory_advisory': {'status': 'proposed', 'record_id': 'capture-a',
                              'mechanism': '<script>malformed</script>'},
            'remediation': {'status': 'investigate', 'target': {'<script>': 'field'}},
            'workflow23': {'steps': [{'tool': 'read', 'records': ['capture-a']}]},
            'sources23': [{'id': 'capture-a', 'detail': 'Diagnostic content'}],
        }
        html = render_approval(report)
        self.assertNotIn('<img', html)
        self.assertNotIn('<script>', html)
        self.assertIn('href="#evidence-1"', html)
        self.assertIn('Diagnostic content', html)
        self.assertIn('default-src', html)
        self.assertEqual(decision_trace(report)['steps'][0]['records'], ['capture-a'])
        self.assertFalse(decision_trace(report)['review']['applied'])

    def test_approval_requires_evidence_and_remediation_certificates(self):
        report = {'remediation': {'status': 'proposed', 'applied': False, 'executable': False,
                                   'verification': {'formal': True}},
                  'evidence_verification': {'formal': True}}
        self.assertTrue(review_ready(report))
        report['evidence_verification']['formal'] = False
        self.assertFalse(review_ready(report))
