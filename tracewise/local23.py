"""Loopback-only review desk. Review decisions never call an action endpoint."""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from secrets import token_urlsafe

MAX_BODY = 8192
MAX_INTAKE = 512 * 1024
MAX_CASES = 30
MAX_PACKAGE = 8 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[1] / 'web23'
ASSETS = {
    '/': ('index.html', 'text/html'),
    '/desk23.css': ('desk23.css', 'text/css'),
    '/desk23.js': ('desk23.js', 'text/javascript'),
}
ACTIONS = {'approve', 'reject', 'investigate'}


def _json(data):
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')


def _timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _focus_options(package):
    """Only investigate an outstanding request created by the investigation."""
    from .desk23 import focus_options
    return focus_options(package)


def _review_ready(package):
    from .desk23 import review_ready
    return review_ready(package)


def server(cases, investigate, port=8766, *, register=None):
    """Serve alerts and an immutable local package revision per investigation.

    cases maps case IDs to alert summaries. investigate(case_id, focus=None)
    performs a read-only investigation and returns a JSON-serializable package.
    Approval and rejection update local review state only. Further investigation
    reruns the same read-only callback with a package-selected evidence request.
    """
    index = {str(case_id): dict(alert) for case_id, alert in cases.items()}
    assets = {route: ((ROOT / name).read_bytes(), mime) for route, (name, mime) in ASSETS.items()}
    packages = {}
    review_history = {}

    def new_package(case_id, focus=None, *, excluded=None):
        options = {'excluded': excluded} if excluded is not None else {}
        package = investigate(case_id, focus=focus, **options)
        if not isinstance(package, dict):
            raise ValueError('Expected one investigation package')
        envelopes = [package, package.get('remediation') or {}, package.get('approval') or {}]
        if any(not isinstance(row, dict) or row.get('applied') is True
               or row.get('executable') is True for row in envelopes):
            raise ValueError('Expected an unapplied review package')
        if excluded is not None:
            package = {**package, 'local_evidence_view': {'excluded': excluded, 'source_changed': False}}
        # Keep our own snapshot so callback-side mutation cannot change a review.
        data = _json(package)
        if len(data) > MAX_PACKAGE:
            raise ValueError('Review package exceeds the local display limit')
        revision = token_urlsafe(12)
        packages[case_id] = {'package': json.loads(data), 'revision': revision, 'excluded': excluded}

    def result(case_id):
        current = packages[case_id]
        return {**current, 'review_history': list(review_history.get(case_id, ())),
                'focus_options': _focus_options(current['package']),
                'review_ready': _review_ready(current['package'])}

    class Handler(BaseHTTPRequestHandler):
        server_version = 'Tracewise/2.4.7'
        sys_version = ''

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *_):
            pass

        def allowed(self, *, post=False):
            port = self.server.server_port
            host = self.headers.get('Host')
            origin = self.headers.get('Origin')
            fetch_site = self.headers.get('Sec-Fetch-Site')
            loopback = {f'127.0.0.1:{port}', f'localhost:{port}'}
            if host not in loopback or origin not in (None, 'http://' + host):
                return False
            if fetch_site not in (None, 'same-origin', 'none'):
                return False
            return not post or self.headers.get('X-Tracewise-Review') == 'local'

        def reply(self, status, body, kind='application/json'):
            if kind == 'application/json':
                body = _json(body)
            self.send_response(status)
            self.send_header('Content-Type', kind+'; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self.allowed():
                return self.reply(403, {'error': 'Use the local review desk.'})
            if self.path in assets:
                payload, mime = assets[self.path]
                return self.reply(200, payload, mime)
            if self.path == '/health':
                return self.reply(200, {'ready': True, 'read_only': True})
            if self.path == '/api/alerts':
                return self.reply(200, {'alerts': [{**alert, 'id': case_id} for case_id, alert in index.items()]})
            return self.reply(404, {'error': 'Unknown local route.'})

        def input(self, limit=MAX_BODY):
            from .sources23 import _object

            sizes = self.headers.get_all('Content-Length')
            if (not sizes or len(sizes) != 1 or not sizes[0].isascii() or not sizes[0].isdigit()
                    or len(sizes[0]) > len(str(limit)) or not 1 <= int(sizes[0]) <= limit
                    or self.headers.get('Transfer-Encoding')):
                raise ValueError('Use a small JSON request.')
            if self.headers.get_content_type() != 'application/json':
                raise ValueError('Expected a JSON request.')
            body = self.rfile.read(int(sizes[0]))
            if len(body) != int(sizes[0]):
                raise ValueError('Incomplete JSON request.')
            def invalid_constant(_):
                raise ValueError('Non-finite number')

            request = json.loads(body, object_pairs_hook=_object, parse_constant=invalid_constant)
            if not isinstance(request, dict):
                raise ValueError('Expected a JSON object.')
            return request

        def do_POST(self):
            if not self.allowed(post=True):
                return self.reply(403, {'error': 'Use the local review desk.'})
            if self.path not in ('/api/investigate', '/api/review', '/api/intake', '/api/export',
                                 '/api/evidence-variant'):
                return self.reply(404, {'error': 'Unknown local route.'})
            try:
                request = self.input(MAX_INTAKE if self.path == '/api/intake' else MAX_BODY)
            except (ValueError, UnicodeError, RecursionError, OSError):
                return self.reply(400, {'error': 'Expected valid JSON within the local request limit.'})
            if self.path == '/api/intake':
                if register is None:
                    return self.reply(404, {'error': 'Intake is not configured for this desk.'})
                if len(index) >= MAX_CASES:
                    return self.reply(409, {'error': 'This session already has 30 alerts.'})
                try:
                    entry = register(request)
                except FileExistsError:
                    return self.reply(409, {'error': 'This alert ID exists. Give a new decision cutoff a new ID.'})
                except (ValueError, KeyError, TypeError, RuntimeError, OSError):
                    return self.reply(422, {'error': 'Intake could not read the alert and evidence. Check the schema, scope and observation times.'})
                index[entry['id']] = entry
                return self.reply(201, {'alert': entry})
            case_id = request.get('case_id')
            if not isinstance(case_id, str) or case_id not in index:
                return self.reply(404, {'error': 'Unknown alert.'})
            if self.path == '/api/investigate':
                if set(request) != {'case_id'}:
                    return self.reply(400, {'error': 'Choose one alert to investigate.'})
                try:
                    new_package(case_id, excluded=packages.get(case_id, {}).get('excluded'))
                except (ValueError, KeyError, RuntimeError, OSError):
                    return self.reply(422, {'error': 'Could not complete this investigation. Check the local evidence and runtime.'})
                return self.reply(200, result(case_id))
            if self.path == '/api/export':
                return self.export(case_id, request)
            if self.path == '/api/evidence-variant':
                return self.evidence_variant(case_id, request)
            return self.review(case_id, request)

        def evidence_variant(self, case_id, request):
            if (set(request) != {'case_id', 'revision', 'action', 'evidence_id'}
                    or request['action'] not in ('withdraw', 'restore')
                    or not isinstance(request['evidence_id'], str)):
                return self.reply(400, {'error': 'Choose a permitted local evidence change.'})
            current = packages.get(case_id)
            if not current or request['revision'] != current['revision']:
                return self.reply(409, {'error': 'Refresh the investigation before changing its evidence view.'})
            comparison = (current['package'].get('remediation') or {}).get('comparison') or {}
            evidence_id = request['evidence_id']
            withdraw = request['action'] == 'withdraw'
            expected = comparison.get('withdrawable_ref') if withdraw and not current['excluded'] else None
            if not withdraw:
                expected = current['excluded']
            if expected != evidence_id:
                return self.reply(422, {'error': 'That record cannot be changed in the local evidence view.'})
            try:
                new_package(case_id, excluded=evidence_id if withdraw else None)
            except (ValueError, KeyError, RuntimeError, OSError):
                return self.reply(422, {'error': 'Could not recheck the local evidence view.'})
            new_revision = packages[case_id]['revision']
            history = review_history.setdefault(case_id, [])
            history.append({
                'decision': 'withdraw_evidence' if withdraw else 'restore_evidence',
                'at': _timestamp(), 'revision': new_revision,
                'supersedes': current['revision'], 'evidence_id': evidence_id, 'applied': False,
                'outcome': 'Local evidence view rechecked. Prior decisions apply only to their original revision.',
            })
            del history[:-32]
            return self.reply(200, result(case_id))

        def export(self, case_id, request):
            from .deliver24 import decision_trace, render_approval

            if set(request) != {'case_id', 'revision', 'format'} or request['format'] not in ('html', 'trace'):
                return self.reply(400, {'error': 'Choose HTML or the investigation trace.'})
            current = packages.get(case_id)
            if not current or request['revision'] != current['revision']:
                return self.reply(409, {'error': 'Refresh the investigation before exporting.'})
            review = {'revision': current['revision'], 'applied': False,
                      'decisions': list(review_history.get(case_id, ()))}
            package = current['package']
            if request['format'] == 'trace':
                return self.reply(200, decision_trace(package, review))
            return self.reply(200, render_approval(package, review).encode('utf-8'), 'text/html')

        def review(self, case_id, request):
            decision = request.get('decision')
            focus = request.get('focus')
            if (not isinstance(decision, str) or decision not in ACTIONS
                    or set(request) - {'case_id', 'decision', 'revision', 'focus'}
                    or (focus is not None and not isinstance(focus, str))):
                return self.reply(400, {'error': 'Unknown review decision.'})
            current = packages.get(case_id)
            if not current or request.get('revision') != current['revision']:
                return self.reply(409, {'error': 'Refresh the investigation before reviewing.'})
            history = review_history.setdefault(case_id, [])
            if any(entry['revision'] == current['revision'] and entry['decision'] in ('approve', 'reject')
                   for entry in history):
                return self.reply(409, {'error': 'This package revision already has a recorded review.'})
            if decision == 'approve' and not _review_ready(current['package']):
                return self.reply(409, {'error': 'Collect evidence for a concrete proposal before approving.'})
            comparison = (current['package'].get('remediation') or {}).get('comparison')
            authorization = None
            if decision == 'approve' and comparison is not None:
                from .repair24 import authorize
                try:
                    authorization = authorize(comparison)
                except (ValueError, OSError):
                    return self.reply(409, {'error': 'Lean did not authorize this review revision.'})
            if decision == 'investigate':
                options = _focus_options(current['package'])
                if options and focus not in options:
                    return self.reply(400, {'error': 'Select a recorded evidence request.'})
                if not options and focus is not None:
                    return self.reply(400, {'error': 'This package contains no matching evidence request.'})
            elif focus is not None:
                return self.reply(400, {'error': 'A review decision does not take an evidence request.'})
            row = {'decision': decision, 'at': _timestamp(), 'revision': current['revision'],
                   'applied': False}
            if authorization is not None:
                row['repair_authorization'] = authorization
            if decision == 'investigate':
                if focus is not None:
                    row['focus'] = focus
                    try:
                        new_package(case_id, focus=focus, excluded=current['excluded'])
                        row['outcome'] = 'Read-only follow-up completed. Review the new package.'
                    except (ValueError, RuntimeError, OSError):
                        row['outcome'] = 'The requested evidence could not be retrieved.'
                else:
                    row['outcome'] = 'This package lists no outstanding evidence request.'
            history.append(row)
            del history[:-32]
            return self.reply(200, result(case_id))

    return HTTPServer(('127.0.0.1', port), Handler)
