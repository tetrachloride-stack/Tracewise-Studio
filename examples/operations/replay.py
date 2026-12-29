"""Verify the bundled Studio exports or regenerate all cases in a new directory.

Only disposable local producers make inserts and serve controlled HTTP traffic.
Studio reads their observations and never applies a change. Review clicks are scripted.
"""
import argparse
from contextlib import closing, nullcontext
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sqlite3
import sys
from threading import Thread

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
import studio
from full23 import lean
from tracewise.deliver24 import decision_trace, render_approval


def review(session, current, decision, note=""):
    return json.loads(session.process("/api/review", dict(id=current["id"], decision=decision, note=note)))


def snapshot(session, current, out, name):
    folder = out / name
    folder.mkdir()
    run = session.find(current["id"])
    for kind, filename in [("json", "Approval.json"), ("trace", "Trace.json"), ("html", "Approval.html")]:
        (folder / filename).write_bytes(run.export(kind))
    print(f"Saved {name}", flush=True)


def expect_blocked(session, current):
    try:
        review(session, current, "approve")
    except studio.Refusal as failure:
        if failure.status != 409:
            raise
        return dict(status=failure.status, message=str(failure), revision=current["id"])
    raise RuntimeError("A blocked decision was accepted")


def failed_event(operation, message, **details):
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    return studio.encode(dict(id=operation + "-response", timestamp=now, observed_at=now,
                              component="parcel-scan-refresh", run_id="sort-refresh",
                              attempt_id="first", operation_id=operation,
                              status="FAILED", message=message, **details), indent=2)


def api_receipt():
    """Deliberately throttle the second GET to an isolated demonstration service."""
    class Endpoint(BaseHTTPRequestHandler):
        calls = 0

        def do_GET(self):
            Endpoint.calls += 1
            self.send_response(200 if Endpoint.calls == 1 else 429)
            if Endpoint.calls > 1:
                self.send_header("Retry-After", "60")
            self.end_headers()

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Endpoint) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for expected in (200, 429):
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                    client.request("GET", "/tracking")
                    with client.getresponse() as response:
                        response.read()
                        if response.status != expected:
                            raise RuntimeError("Unexpected HTTP fixture response")
                        if response.status == 429:
                            return failed_event("fetch-tracking", f"GET /tracking returned HTTP {response.status} "
                                                f"{response.reason}. Retry-After: {response.getheader('Retry-After')}.",
                                                http_status=response.status)
        finally:
            server.shutdown()
            worker.join()


def quality_receipt():
    """Try to attach a scan to a parcel missing from a disposable in-memory database."""
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.executescript("""
            PRAGMA foreign_keys=ON;
            CREATE TABLE parcels (id INTEGER PRIMARY KEY);
            CREATE TABLE scans (parcel_id INTEGER REFERENCES parcels(id));
        """)
        try:
            connection.execute("INSERT INTO scans VALUES (?)", (101,))
        except sqlite3.IntegrityError as exc:
            return failed_event("record-scan", f"SQLite INSERT into scans failed. {exc}",
                                error_code=exc.sqlite_errorname)
        raise RuntimeError("The missing parent row was not rejected")


def lab_cases(out, rejected):
    with closing(studio.Session()) as session:
        for name, produce in (("rate-limit", api_receipt), ("foreign-key", quality_receipt)):
            payload = produce()
            current = json.loads(session.process("/api/upload", (payload, "json")))
            rejected[name] = expect_blocked(session, current)
            snapshot(session, current, out, name)
            (out / name / "Input.json").write_bytes(payload)


def capture(out, model):
    rejected = {}
    with model as advisory, closing(studio.Session(advisory)) as session:
        print("Starting warehouse investigation", flush=True)
        ready = json.loads(session.process("/api/run", {"scenario": "iam"}))
        approved = review(session, ready, "approve",
                          "Scripted rehearsal. Restore only the previous table binding in staging.")
        snapshot(session, approved, out, "warehouse")
        held = json.loads(session.process("/api/evidence", dict(id=ready["id"], withdrawn=True)))
        rejected["withdrawn"] = expect_blocked(session, held)
        rejected["stale"] = expect_blocked(session, approved)
        sent = review(session, held, "send_back",
                      "Scripted rehearsal. Retrieve the approved prior policy and verify the permission scope.")
        snapshot(session, sent, out, "withdrawn")
    with closing(studio.Session()) as session:
        for name, request in [
            ("healthy", None),
            ("missing", ROOT / "demo_intake24/missing-receipt/bundle.json"),
            ("metric", ROOT / "upload_examples/metric.csv"),
        ]:
            if request is None:
                current = json.loads(session.process("/api/run", {"scenario": "healthy"}))
            else:
                current = json.loads(session.process("/api/upload", (request.read_bytes(), request.suffix[1:])))
            rejected[name] = expect_blocked(session, current)
            snapshot(session, current, out, name)
    lab_cases(out, rejected)
    (out / "checks.json").write_bytes(studio.encode(rejected, indent=2))


def check(condition, message):
    if not condition:
        raise ValueError(message)


def read(folder, filename):
    return json.loads((folder / filename).read_text(encoding="utf-8"))


def verify(out, native=False, require_model=False):
    """Check exports against one another and, optionally, rerun the native gate."""
    if native:
        from tracewise.studio_gate25 import authorize, check as native_gate

    expected = {
        "warehouse": ("incident", "permission_denied"),
        "withdrawn": ("incident", "permission_denied"),
        "healthy": ("false_alarm", None),
        "missing": ("incident", None),
        "metric": ("insufficient_evidence", None),
        "rate-limit": ("incident", "rate_limited"),
        "foreign-key": ("incident", "foreign_key_violation"),
    }
    sources = {
        "warehouse": ROOT / "demo_intake24/pipeline-permission/bundle.json",
        "withdrawn": ROOT / "demo_intake24/pipeline-permission/bundle.json",
        "missing": ROOT / "demo_intake24/missing-receipt/bundle.json",
        "metric": ROOT / "upload_examples/metric.csv",
        "rate-limit": out / "rate-limit/Input.json",
        "foreign-key": out / "foreign-key/Input.json",
    }
    proof = sha256((ROOT / "proof/StudioGate25.lean").read_bytes()).hexdigest()
    blocked = read(out, "checks.json")
    check(set(blocked) == (set(expected) - {"warehouse"}) | {"stale"}, "Unexpected refusal list")
    reports = {}
    reviews = {}
    for name, outcome in expected.items():
        folder = out / name
        report = reports[name] = read(folder, "Approval.json")
        review_log = reviews[name] = report.pop("review")
        receipt = report.pop("studio_receipt")
        gate = report["studio_gate"]
        usage = report["usage"]
        trace = read(folder, "Trace.json")
        check(trace == decision_trace(report, review_log), f"{name} trace differs from report")
        check((folder / "Approval.html").read_bytes() == render_approval(report, review_log).encode(),
              f"{name} HTML differs from report")
        check(receipt["source_unchanged"] and receipt["case_id"] == report["id"], name)
        if name in sources:
            check(receipt["source_sha256"] == sha256(sources[name].read_bytes()).hexdigest(),
                  f"{name} input hash changed")
        check(receipt["cpu_only"] and not usage["external_services"] and not receipt["cloud_calls"], name)
        check(not receipt["changes_applied"] and not review_log["applied"] and
              not any(decision["applied"] for decision in review_log["decisions"]) and
              not report["remediation"]["executable"] and not report["remediation"]["applied"], name)
        check((report["verdict"], report["workflow23"]["diagnosis"]) == outcome,
              f"{name} unexpected diagnosis")
        check(gate == receipt["gate"] and gate["formal"] and gate["version"] == "4.37.1" and
              gate["proof_sha256"] == proof and gate["eligible"] == (name == "warehouse") and
              not gate["authorized"], f"{name} gate")
        if native:
            check(native_gate(report) == gate, f"{name} native gate changed")
        refusal = blocked["stale" if name == "warehouse" else name]
        check(refusal["status"] == 409 and refusal["revision"] == review_log["revision"], name)
        check(usage["tokens"] == usage["prompt_tokens"] + usage["completion_tokens"], name)
        if require_model and name in ("warehouse", "withdrawn"):
            check(receipt["model_calls"] == usage.get("inference_calls") == 1, f"{name} missing review")
        if receipt["model_calls"]:
            check(name in ("warehouse", "withdrawn") and usage["model"] == "Dory 2.0 4B" and
                  usage["gpu_layers"] == 0 and usage["model_status"] == "measured" and
                  report["dory_review"]["status"] == "selected" and gate["advice_supported"], name)
        print(f'{name:12} {outcome[0]:22} {usage["tool_calls"]} tool calls, {usage["tokens"]} tokens')

    before, after = reports["warehouse"], reports["withdrawn"]
    first, second = reviews["warehouse"], reviews["withdrawn"]
    prior = first["decisions"][0]
    check(prior["decision"] == "approve" and prior["studio_authorization"]["authorized"] and
          prior["repair_authorization"]["results"]["restore_exact"] == [True, True], "Staging decision")
    if native:
        check(authorize(before, before["studio_gate"]) == prior["studio_authorization"], "Approval gate")
    check(second["decisions"][0] == prior and second["revision"] != first["revision"] and
          second["decisions"][1]["supersedes"] == first["revision"] and
          second["decisions"][-1]["decision"] == "send_back", "Withdrawal history")
    check([row for row in before["sources23"] if row["id"] != "eta-prior-policy"] == after["sources23"],
          "Evidence difference")
    check(before["remediation"]["comparison"]["selected"] == "restore_exact" and
          after["remediation"]["comparison"]["selected"] == "hold", "Policy comparison")
    for doc in (before, after):
        check(doc["remediation"]["comparison"]["verification"]["results"]["broaden"] == [False, False],
              "Broader permissions should be blocked")
    check(reports["metric"]["upload26"]["metric"]["flagged"], "Metric control")
    check(read(out / "rate-limit", "Input.json")["http_status"] == 429, "HTTP producer")
    check(read(out / "foreign-key", "Input.json")["error_code"] == "SQLITE_CONSTRAINT_FOREIGNKEY",
          "SQLite producer")
    print("Seven reports, traces, HTML exports and refusal checks agree.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Run Studio and write new exports to a new directory")
    parser.add_argument("--dory", action="store_true", help="Run the two IAM reviews with CPU Dory")
    parser.add_argument("--lean", action="store_true", help="Also rerun the native gates on saved reports")
    args = parser.parse_args()
    if args.dory and not args.out:
        parser.error("--dory requires --out and a new directory")
    if args.out or args.lean:
        os.environ["TRACEWISE_LEAN"] = lean(False)
    if args.out:
        model = nullcontext(None)
        if args.dory:
            from start_local import dory_paths
            from tracewise.dory23 import dory_runtime
            options = argparse.Namespace(dory_model=None, dory_server=None, install=False)
            _, weights, _, binary = dory_paths(options)
            model = dory_runtime(weights, binary, threads=2)
        args.out.mkdir(parents=True)
        capture(args.out, model)
    verify(args.out or HERE, native=args.lean, require_model=args.dory or not args.out)


if __name__ == "__main__":
    main()
