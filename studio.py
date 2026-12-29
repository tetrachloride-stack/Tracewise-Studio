"""Tracewise Studio. Run a fresh local investigation, then review its evidence."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from copy import deepcopy
import os
from pathlib import Path
import re
from secrets import token_urlsafe
import sqlite3
import subprocess
import sys
import tempfile
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit
import webbrowser

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "studio"
MAX_BODY = 8192
MAX_UPLOAD = 1024 * 1024
FORMATS = frozenset({"csv", "json", "jsonl", "txt", "log"})
MAX_OPEN = 24
VERSION = "2.6.0"


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


class Refusal(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def prepare_upload(raw, fmt):
    """Accept bytes only. Never use a client-supplied path, URL or connector."""
    from tracewise.upload26 import parse_upload, UploadError
    if fmt not in FORMATS:
        raise Refusal(415, "Choose a JSON, CSV, JSONL, LOG or TXT file.")
    if not raw or len(raw) > MAX_UPLOAD:
        raise Refusal(413, "Choose a non-empty file up to 1 MiB.")
    try:
        text = raw.decode("utf-8-sig", "strict")
        if not text.strip() or any(ord(c) < 32 and c not in "\r\n\t" for c in text):
            raise Refusal(400, "Choose a non-empty UTF-8 text file without binary characters.")
        bundle, stats = parse_upload(text, fmt)
        # Validate all returned fields before a model call or a history update.
        encode(bundle)
        encode(stats)
        return bundle, stats, sha256(raw).hexdigest()
    except Refusal:
        raise
    except UploadError as err:
        raise Refusal(400, str(err)) from None
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, ArithmeticError, RecursionError):
        raise Refusal(400, "Cannot read this incident. Check the UTF-8 encoding, timestamps and sample format.") from None


class Investigation:
    """Keep the producer's sandbox and the original evidence isolated per run."""
    def __init__(self, scenario, advisory=None, progress=lambda *args: None, *, upload=None):
        self.advisory = advisory
        self.progress = progress
        self.scenario = scenario
        self.history = []
        self.stack = ExitStack()
        try:
            self.progress("source", "Reading the alert and its original source records.")
            if scenario == "upload":
                self.started = monotonic()
                self.bundle, stats, self.original = upload
                alert = self.bundle["alert"]
                self.source_info = dict(engine="Local file", source_reads=[], upload=stats,
                                        signal={k: alert[k] for k in ("id", "component", "at")})
                self.snapshot = sha256(encode(self.bundle)).hexdigest()
            else:
                self.collect()
            self.check()
            if scenario == "upload":
                # Keep only the reviewed projection and a digest of the original.
                # A new file always starts a different investigation.
                del self.bundle
                self.snapshot = sha256(encode([self.source_info, self.report])).hexdigest()
        except BaseException:
            self.close()
            raise

    def close(self):
        self.stack.close()

    def collect(self):
        from run23 import ROOT as product, prepare
        from tracewise.sources23 import bounded_json
        from demo_live24 import execute_pipeline, platform_source, receive_alert

        self.started = monotonic()
        if self.scenario == "iam":
            self.source = product / "demo_intake24" / "pipeline-permission" / "bundle.json"
            self.original = digest(self.source)
            self.bundle = prepare(bounded_json(self.source))
            self.source_info = dict(engine="BigQuery IAM replay", synthetic=True, source_reads=[],
                                    signal=self.bundle["alert"])
            return

        sandbox = self.stack.enter_context(tempfile.TemporaryDirectory(prefix="tracewise-"))
        self.source = Path(sandbox) / "platform.sqlite"
        # The separate producer performs the insert. The investigator gets three
        # bounded read-only views, never a write connection to the database.
        views = execute_pipeline(self.source, valid=self.scenario == "healthy")
        self.original = digest(self.source)
        reads = []
        with platform_source(views, reads) as port:
            self.bundle = receive_alert(port)
        self.source_info = dict(engine=f"SQLite {sqlite3.sqlite_version}", synthetic=False,
                                source_reads=reads, signal=views["/signal"],
                                outcome=views["/outcome"], contract=views["/contract"],
                                sqlite_error=views["/outcome"]["error"])

    def verify_source(self):
        if self.scenario == "upload":
            data = self.bundle if hasattr(self, "bundle") else [self.source_info, self.report]
            if sha256(encode(data)).hexdigest() != self.snapshot:
                raise Refusal(409, "The captured evidence changed. Import the file again.")
            return
        if digest(self.source) != self.original:
            raise Refusal(409, "The original evidence changed. Run a new investigation.")

    def check(self, withdrawn=False):
        from run23 import investigate_package
        from tracewise.desk23 import review_ready
        bundle = self.bundle
        if withdrawn:
            records = [row for row in bundle["records"] if row["id"] != self.reference]
            if len(records) + 1 != len(bundle["records"]):
                raise Refusal(409, "The prior policy could not be isolated.")
            bundle = dict(bundle, records=records)
        from tracewise.investigation25 import explain
        from tracewise.dory_review25 import review as model_review
        from tracewise.studio_gate25 import check as check_gate
        self.progress("scope", "Matching the alert to time-stamped evidence and checking the outcome with Lean.")
        report = investigate_package(bundle, lean="required", advisory=self.advisory)
        if self.scenario == "upload":
            info = self.source_info["upload"]
            report["upload26"] = {k: v for k, v in info.items() if k != "preview"}
            report["upload26"].update(sha256=self.original, read_only=True)
            if info.get('warnings') and report["verdict"] != "false_alarm":
                report["missing"] = list(dict.fromkeys([*info["warnings"], *report.get("missing", [])]))
        report.update(studio_version=VERSION, investigation25=explain(report))
        report["dory_review"] = model_review(report, self.advisory, self.progress)
        if self.advisory is not None:
            report["usage"].update({k:self.advisory.spec[k] for k in
                                    ("threads","server_sha256","server_provenance","context_tokens")})
        report["usage"]["workflow_ms"] = round((monotonic()-self.started)*1000)
        if withdrawn:
            report["local_evidence_view"] = dict(excluded=self.reference, source_changed=False)
        if self.scenario in ("incident", "healthy"):
            reads = self.source_info["source_reads"]
            report["usage"].update(provider_reads=len(reads), loopback_platform_reads=len(reads))
            report["live_local_source"] = dict(engine=self.source_info["engine"], reads=reads,
                                                cloud_calls=0, read_only=True)
        if any(section.get("applied") is True or section.get("executable") is True
               for section in (report, report["remediation"], report.get("approval") or {})):
            raise ValueError("Unsafe package")
        if report["id"] != bundle["alert"]["id"]:
            raise ValueError("Alert identity changed")
        self.progress("policy", "Checking citations and repair eligibility in Lean 4.37.1.")
        self.verify_source()
        gate = check_gate(report)
        report["studio_gate"] = gate
        self.verify_source()
        self.gate = deepcopy(gate)
        self.id = token_urlsafe(12)
        self.report = report
        if not withdrawn:
            comparison = report["remediation"].get("comparison") or {}
            self.reference = comparison.get("withdrawable_ref")
        self.withdrawn = withdrawn
        self.ready = review_ready(report) and gate["eligible"]
        self.decision = None
        self.elapsed = round((monotonic() - self.started) * 1000)

    def result(self):
        report = self.report
        receipt = dict(self.source_info, version=VERSION, case_id=report["id"],
                       source_unchanged=True, source_sha256=self.original,
                       verdict=report["verdict"], cause=report.get("causal20", {}).get("mechanism"),
                       lean=report["evidence_verification"]["formal"],
                       typed_plan=report["remediation"]["kind"], plan_state=report["remediation"]["status"],
                       changes_applied=0, model_calls=report["usage"].get("inference_calls",0), cloud_calls=0,
                       model_status=report["usage"].get("model_status","off"),
                       lean_version=self.gate["version"], gate=self.gate,
                       cpu_only=True)
        if self.scenario in ("incident", "healthy"):
            receipt["database_unchanged"] = True
        return dict(id=self.id, scenario=self.scenario, report=report, receipt=receipt,
                    withdrawn=self.withdrawn, review_ready=self.ready and self.decision is None,
                    decision=self.decision, history=self.history, elapsed_ms=self.elapsed)

    def evidence(self, withdrawn):
        if self.scenario != "iam" or not self.reference or withdrawn == self.withdrawn:
            raise Refusal(409, "This evidence change is unavailable for the current package.")
        self.verify_source()
        old, reference = self.id, self.reference
        self.started = monotonic()
        self.check(withdrawn)
        self.history.append(dict(decision="withdraw_evidence" if withdrawn else "restore_evidence",
                                 at=timestamp(), revision=self.id, supersedes=old,
                                 evidence_id=reference, applied=False))
        del self.history[:-64]

    def review(self, decision, note):
        from tracewise.data import clean
        from tracewise.desk23 import review_ready
        from tracewise.repair24 import authorize
        if self.decision is not None:
            raise Refusal(409, "A decision is already recorded for this revision.")
        self.verify_source()
        row = dict(decision=decision, at=timestamp(), revision=self.id, note=clean(note, 512), applied=False)
        if decision == "approve":
            from tracewise.studio_gate25 import authorize as authorize_revision
            self.progress("policy", "Rechecking the current revision and its evidence before recording approval.")
            if not review_ready(self.report) or not self.ready:
                raise Refusal(409, "Approval is blocked. A verified proposal and its supporting evidence are required.")
            try:
                row["studio_authorization"] = authorize_revision(self.report, self.gate)
            except (ValueError, OSError, subprocess.SubprocessError):
                raise Refusal(409, "The current revision could not be verified by Lean.") from None
            comparison = self.report["remediation"].get("comparison")
            if comparison is not None:
                try:
                    row["repair_authorization"] = authorize(comparison)
                except (ValueError, OSError):
                    raise Refusal(409, "Lean could not authorize this revision. No change was made.") from None
        self.verify_source()
        self.history.append(row)
        self.decision = row

    def export(self, kind):
        from tracewise.deliver24 import decision_trace, render_approval
        self.verify_source()
        review = dict(revision=self.id, applied=False, decisions=self.history)
        if kind == "html":
            return render_approval(self.report, review).encode("utf-8")
        if kind == "trace":
            payload = decision_trace(self.report, review)
        else:
            payload = dict(self.report, review=review, studio_receipt=self.result()["receipt"])
        return encode(payload, indent=2)


def encode(value, **kwargs):
    return json.dumps(value, allow_nan=False, ensure_ascii=False, **kwargs).encode("utf-8")


class Session:
    """Each tab sees the same local revisions. Serialize verification and decisions."""
    def __init__(self, advisory=None):
        self.advisory = advisory
        self.state = {}
        self.runs = []
        self.lock = Lock()

    def close(self):
        with self.lock:
            for investigation in self.runs:
                investigation.close()
            self.runs.clear()

    def find(self, revision):
        for run in self.runs:
            if run.id == revision:
                return run
        raise Refusal(409, "That revision has expired. Refresh the desk to see the latest investigation.")

    def progress(self, stage, text):
        # Replace the snapshot atomically so the browser can poll while the
        # investigation holds the session lock. No raw source text is exposed.
        self.state = dict(stage=stage, text=text)

    def process(self, route, request):
        if route in ("/api/run", "/api/upload"):
            if route == "/api/upload":
                self.progress("source", "Validating the selected file and its evidence scope.")
                upload = prepare_upload(*request)
                run = Investigation("upload", self.advisory, self.progress, upload=upload)
            else:
                if set(request) != {"scenario"} or request["scenario"] not in ("incident", "healthy", "iam"):
                    raise Refusal(400, "Select one of the available investigations.")
                run = Investigation(request["scenario"], self.advisory, self.progress)
            result = encode(run.result())
            self.runs.insert(0, run)
            if len(self.runs) > MAX_OPEN:
                self.runs.pop().close()
            return result
        elif route == "/api/forget":
            if set(request) != {"id"}:
                raise Refusal(400, "Choose a single uploaded investigation.")
            run = self.find(request["id"])
            if run.scenario != "upload":
                raise Refusal(400, "Choose an uploaded investigation.")
            self.runs.remove(run)
            run.close()
            return encode(dict(removed=run.id))
        elif route == "/api/evidence":
            if set(request) != {"id", "withdrawn"} or type(request["withdrawn"]) is not bool:
                raise Refusal(400, "Select the prior policy to withdraw or restore.")
            run = self.find(request["id"])
            run.evidence(request["withdrawn"])
        elif route == "/api/review":
            note = request.get("note", "")
            if (set(request) - {"id", "decision", "note"}
                    or request.get("decision") not in ("approve", "reject", "send_back")
                    or not isinstance(note, str) or len(note) > 512):
                raise Refusal(400, "Choose a review decision and use at most 512 characters for the note.")
            run = self.find(request.get("id"))
            run.review(request["decision"], note)
        else:
            raise Refusal(404, "Unknown route.")
        return encode(run.result())


MIME = {
    ".html": "text/html", ".css": "text/css", ".js": "text/javascript",
    ".svg": "image/svg+xml", ".webp": "image/webp", ".png": "image/png",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".ico": "image/x-icon",
    ".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf",
}


def static_asset(path):
    name = "index.html" if path == "/" else path[1:]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./-]*", name) or ".." in name:
        raise Refusal(404, "Unknown route.")
    file = (ASSETS / name).resolve()
    mime = MIME.get(file.suffix.lower())
    if not mime or not file.is_relative_to(ASSETS.resolve()) or not file.is_file():
        raise Refusal(404, "Unknown route.")
    return file.read_bytes(), mime


class Handler(BaseHTTPRequestHandler):
    server_version = "TracewiseStudio"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, *_):
        pass

    def check_origin(self):
        host, port = self.headers.get("Host"), self.server.server_port
        if (len(self.headers.get_all("Host", [])) != 1
                or host not in (f"127.0.0.1:{port}", f"localhost:{port}")
                or self.headers.get("Origin") not in (None, "http://" + host)
                or self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none")
                or (self.command == "POST" and self.headers.get("X-Tracewise-Review") != "local")):
            raise Refusal(403, "Open the local Tracewise Studio page to continue.")

    def request_json(self):
        from tracewise.sources23 import _object
        sizes = self.headers.get_all("Content-Length", [])
        if (len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,4}", sizes[0])
                or not 1 <= int(sizes[0]) <= MAX_BODY or self.headers.get_all("Transfer-Encoding")
                or self.headers.get_content_type() != "application/json"):
            raise Refusal(400, "Expected a small JSON request.")

        def invalid(_):
            raise ValueError("Unexpected constant")

        try:
            raw = self.rfile.read(int(sizes[0]))
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=invalid)
            if not isinstance(data, dict) or len(raw) != int(sizes[0]):
                raise ValueError("Expected a single JSON object")
        except (RecursionError, ValueError, OSError):
            raise Refusal(400, "Expected a complete JSON request.") from None
        return data

    def request_file(self):
        sizes = self.headers.get_all("Content-Length", [])
        formats = self.headers.get_all("X-Tracewise-Format", [])
        if (len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,12}", sizes[0])
                or self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Encoding")):
            raise Refusal(400, "Send one uncompressed incident file.")
        size = int(sizes[0])
        if not 1 <= size <= MAX_UPLOAD:
            raise Refusal(413, "Choose a non-empty file up to 1 MiB.")
        if (len(formats) != 1 or formats[0] not in FORMATS
                or self.headers.get_content_type() != "application/octet-stream"):
            raise Refusal(415, "Choose a JSON, CSV, JSONL, LOG or TXT file.")
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise Refusal(400, "File transfer incomplete. Select the file again.")
        return raw, formats[0]

    def reply(self, status, body, mime="application/json", download=None):
        self.send_response(status)
        if mime.startswith("text/") or mime == "application/json":
            mime += "; charset=utf-8"
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; connect-src 'self'; script-src 'self'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if download:
            self.send_header("Content-Disposition", 'attachment; filename="' + download + '"')
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self):
        self.check_origin()
        session = self.server.session
        path = urlsplit(self.path).path
        if self.command == "POST":
            if path == "/api/preview":
                _, stats, _ = prepare_upload(*self.request_file())
                return self.reply(200, encode(stats))
            request = self.request_file() if path == "/api/upload" else self.request_json()
            with session.lock:
                try:
                    response = session.process(path, request)
                finally:
                    session.state = {}
            return self.reply(200, response)
        if path == "/api/progress":
            return self.reply(200, encode(session.state))
        runtime = dict(studio=VERSION, lean="4.37.1", model="Dory 2.0 4B" if session.advisory else None,
                       read_only=True, gpu=False)
        if path == "/health":
            return self.reply(200, encode(dict(ready=True, **runtime)))
        if path in ("/sample/incident.json", "/sample/events.csv", "/sample/metric.csv"):
            name = path.split("/")[-1]
            return self.reply(200, (ROOT / "upload_examples" / name).read_bytes(),
                              "application/json" if name.endswith("json") else "text/csv",
                              "Tracewise-" + name)
        if path == "/api/session":
            with session.lock:
                response = encode(dict(runtime=runtime, runs=[run.result() for run in session.runs]))
            return self.reply(200, response)
        export = re.fullmatch(r"/api/export/([A-Za-z0-9_-]{16})/(html|json|trace)", path)
        if export:
            revision, kind = export.groups()
            with session.lock:
                body = session.find(revision).export(kind)
            suffix = {"trace": "trace.json", "json": "approval.json", "html": "approval.html"}[kind]
            return self.reply(200, body, "text/html" if kind == "html" else "application/json",
                              f"Tracewise-{revision}-{suffix}")
        return self.reply(200, *static_asset(path))

    def do_GET(self):
        try:
            self.dispatch()
        except Refusal as error:
            self.reply(error.status, encode({"error": str(error)}))
        except (ConnectionResetError, BrokenPipeError):
            pass
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, ArithmeticError,
                IndexError, AttributeError, subprocess.SubprocessError, sqlite3.Error):
            self.reply(422, encode({"error": "Verification could not finish. Check the local CPU runtime and Lean 4.37.1, then retry."}))

    do_POST = do_GET


class Studio(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self, port=0, advisory=None):
        self.session = Session(advisory)
        super().__init__(("127.0.0.1", port), Handler)

    def server_close(self):
        super().server_close()
        self.session.close()


def main():
    from full23 import lean, runtime
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default=0, type=int, help="Loopback port, defaults to a free port")
    parser.add_argument("--no-browser", action="store_true", help="Print the URL without opening a browser")
    parser.add_argument("--install", action="store_true", help="Set up the CPU dependencies and Lean 4.37.1")
    parser.add_argument("--dory-model", type=Path)
    parser.add_argument("--dory-server", type=Path)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--evidence-only", action="store_true", help="Explicitly omit local model review")
    args = parser.parse_args()
    if not 1 <= args.threads <= 128:
        parser.error("Use 1–128 CPU threads.")
    if args.evidence_only and (args.dory_model or args.dory_server):
        parser.error("Choose Dory or --evidence-only.")
    model = args.dory_model or os.getenv("TRACEWISE_DORY_MODEL")
    binary = args.dory_server or os.getenv("TRACEWISE_DORY_SERVER")
    if not args.evidence_only and not (model and binary):
        parser.error("Provide both Dory paths or run python start_local.py --install.")
    if not 0 <= args.port <= 65535:
        parser.error("Choose a port between 0 and 65535.")
    if args.install and sys.version_info[:2] != (3, 12):
        parser.error("Use Python 3.12 for the one-command CPU setup.")
    python = runtime(args.install, qwen=False)
    if Path(python).absolute() != Path(sys.executable).absolute():
        if args.install:
            os.environ["TRACEWISE_LEAN"] = lean(True)
        command = [python, "-B", str(Path(__file__).resolve()), "--port", str(args.port)]
        if args.no_browser:
            command.append("--no-browser")
        if args.evidence_only:
            command.append("--evidence-only")
        else:
            command += ["--dory-model", str(model), "--dory-server", str(binary), "--threads", str(args.threads)]
        if os.name == "posix":
            os.execv(python, command)
        raise SystemExit(subprocess.call(command))
    os.environ["TRACEWISE_LEAN"] = lean(args.install)
    try:
        import run23  # Set CPU-only runtime flags and check dependencies before serving.
    except ModuleNotFoundError as error:
        parser.error(f"Missing {error.name}. Run python studio.py --install using Python 3.12.")
    with ExitStack() as stack:
        from tracewise.dory23 import dory_runtime
        advisory = None
        if not args.evidence_only:
            advisory = stack.enter_context(dory_runtime(model, binary, threads=args.threads))
        server = stack.enter_context(Studio(args.port, advisory))
        url = f"http://127.0.0.1:{server.server_port}/"
        print("Open " + url, flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
