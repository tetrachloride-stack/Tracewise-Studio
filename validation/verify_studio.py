"""Rehearse the Studio API with fresh CPU investigations and real Lean checks."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import sys
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from studio import Studio
from full23 import lean


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def verify(server):
    port = server.server_port
    checks = []

    def request(path, data=None, status=200, **overrides):
        headers = {"Content-Type": "application/json", "X-Tracewise-Review": "local", **overrides}
        client = HTTPConnection("127.0.0.1", port, timeout=90)
        try:
            raw = data if isinstance(data, bytes) else json.dumps(data) if data is not None else None
            client.request("GET" if data is None else "POST", path, raw, headers)
            with client.getresponse() as response:
                body = response.read()
                assert response.status == status, (path, response.status, status, body[:200])
                assert response.headers.get("Cache-Control") == "no-store"
                assert "frame-ancestors 'none'" in response.headers.get("Content-Security-Policy", "")
                if path.startswith("/api/export/") and status == 200:
                    assert response.headers.get("Content-Disposition", "").startswith("attachment;")
                if response.headers.get_content_type() == "application/json":
                    result = json.loads(body)
                    if status != 200:
                        assert result["error"]
                    return result
                return body.decode("utf-8")
        finally:
            client.close()

    def investigate(scenario):
        result = request("/api/run", {"scenario": scenario})
        assert result["scenario"] == scenario and result["decision"] is None
        receipt = result["receipt"]
        assert receipt["lean"] and receipt["source_unchanged"]
        assert receipt["cloud_calls"] == receipt["changes_applied"] == receipt["model_calls"] == 0
        assert receipt["source_sha256"] == digest(server.session.find(result["id"]).source)
        assert result["report"]["remediation"]["applied"] is False
        assert result["report"]["remediation"]["executable"] is False
        return result

    def decide(run, decision, note="", expected=200):
        return request("/api/review", dict(id=run["id"], decision=decision, note=note), expected)

    def export(run, kind, expected=200):
        return request("/api/export/" + run["id"] + "/" + kind, status=expected)

    assert server.server_address[0] == "127.0.0.1"
    assert request("/health") == dict(ready=True, read_only=True, gpu=False, model=None, studio="2.6.0", lean="4.37.1")
    assert "Tracewise" in request("/")
    assert request("/api/session")["runs"] == []
    request("/api/session", status=403, Host="external.invalid")
    request("/api/run", dict(scenario="iam"), 403, Origin="https://external.invalid")
    request("/api/run", dict(scenario="iam"), 403, **{"X-Tracewise-Review": ""})
    request("/api/run", dict(scenario="other"), 400)
    request("/api/run", b'{"scenario":"iam","scenario":"healthy"}', 400)
    request("/api/run", dict(scenario="iam", path="ignored"), 400)
    request("/../studio.py", status=404)
    request("/api/apply", dict(id="ignored"), 404)
    checks.append("loopback and input checks")

    live = investigate("incident")
    receipt = live["receipt"]
    assert not receipt["synthetic"] and receipt["database_unchanged"]
    assert receipt["source_reads"] == ["/signal", "/outcome", "/contract"]
    assert receipt["signal"]["id"] == receipt["outcome"]["run_id"] == receipt["contract"]["run_id"]
    assert receipt["signal"]["metric"]["value"] == 1 and receipt["sqlite_error"]
    assert receipt["outcome"]["actual_type"] == "TEXT" and receipt["contract"]["expected_type"] == "INTEGER"
    assert receipt["verdict"] == "incident" and receipt["cause"] == "schema_mismatch"
    checks.append("live SQLite rejection")
    assert receipt["typed_plan"] == "schema_restore_contract" and receipt["plan_state"] == "proposed"
    assert live["review_ready"] and live["report"]["remediation"]["verification"]["formal"]
    approved = decide(live, "approve", "Check samples with reviewer@example.invalid")
    assert not approved["review_ready"] and approved["decision"]["decision"] == "approve"
    assert approved["decision"]["studio_authorization"]["authorized"] is True
    assert approved["decision"]["applied"] is False and approved["decision"]["revision"] == live["id"]
    checks.append("Lean and human review")
    package = export(approved, "json")
    trace = export(approved, "trace")
    html = export(approved, "html")
    assert package["review"] == trace["review"] == dict(revision=live["id"], applied=False,
                                                         decisions=approved["history"])
    assert package["id"] == trace["case_id"] == receipt["case_id"]
    assert package["studio_receipt"] == receipt and live["id"] in html and "approve" in html
    checks.append("three matching exports")
    assert "[masked]" in approved["decision"]["note"]
    for value in (approved, package, trace, html):
        assert "reviewer@example.invalid" not in str(value)
    checks.append("note masking")
    decide(live, "reject", expected=409)
    checks.append("duplicate review blocked")
    assert digest(server.session.find(live["id"]).source) == receipt["source_sha256"]
    checks.append("SQLite unchanged after review")

    healthy = investigate("healthy")
    clean = healthy["receipt"]
    assert clean["verdict"] == "false_alarm" and clean["plan_state"] == "observe"
    assert clean["signal"]["metric"]["value"] == 0 and clean["sqlite_error"] is None
    assert clean["outcome"]["state"] == "SUCCESS" and not healthy["review_ready"]
    checks.append("healthy input cleared")
    decide(healthy, "approve", expected=409)
    checks.append("approval without proposal blocked")
    rejected = decide(healthy, "reject", "No action required")
    assert rejected["decision"]["decision"] == "reject" and rejected["decision"]["applied"] is False
    checks.append("rejection recorded")

    fixture = ROOT / "demo_intake24" / "pipeline-permission" / "bundle.json"
    original = digest(fixture)
    iam = investigate("iam")
    assert iam["receipt"]["synthetic"] and iam["receipt"]["cause"] == "permission_denied"
    comparison = iam["report"]["remediation"]["comparison"]
    assert comparison["selected"] == "restore_exact" and iam["review_ready"]
    assert comparison["verification"]["formal"] and comparison["inputs"]["prior_policy"]
    assert comparison["verification"]["results"]["restore_exact"] == [True, False]
    prior = decide(iam, "approve")
    auth = prior["decision"]["repair_authorization"]
    assert auth["formal"] and auth["results"]["restore_exact"] == [True, True]
    checks.append("IAM restricted repair verified")
    assert comparison["verification"]["results"]["broaden"] == [False, False]
    assert next(row for row in comparison["candidates"] if row["id"] == "broaden")["status"] == "rejected"
    checks.append("overbroad grant blocked")
    held = request("/api/evidence", dict(id=iam["id"], withdrawn=True))
    assert held["withdrawn"] and held["id"] != iam["id"] and held["decision"] is None
    assert held["receipt"]["cause"] == "permission_denied" and held["receipt"]["verdict"] == "incident"
    assert held["report"]["local_evidence_view"]["excluded"] == comparison["withdrawable_ref"]
    checks.append("withdrawal retains diagnosis")
    blocked = held["report"]["remediation"]["comparison"]
    assert not held["review_ready"] and blocked["selected"] == "hold"
    assert not blocked["inputs"]["prior_policy"] and blocked["verification"]["formal"]
    assert blocked["verification"]["results"]["restore_exact"] == [False, False]
    decide(held, "approve", expected=409)
    checks.append("withdrawal blocks approval")
    decide(iam, "approve", expected=409)
    export(iam, "json", expected=409)
    request("/api/evidence", dict(id=iam["id"], withdrawn=False), 409)
    checks.append("stale review and export blocked")
    sent = decide(held, "send_back", "<strong>Check prior policy</strong>")
    assert sent["decision"]["decision"] == "send_back"
    rendered = export(sent, "html")
    assert "&lt;strong&gt;Check prior policy&lt;/strong&gt;" in rendered
    assert "<strong>Check prior policy</strong>" not in rendered
    checks.append("send back with escaped note")
    restored = request("/api/evidence", dict(id=held["id"], withdrawn=False))
    assert restored["id"] not in (iam["id"], held["id"]) and not restored["withdrawn"]
    assert restored["decision"] is None and restored["review_ready"]
    assert restored["history"][0] == prior["decision"]
    assert restored["history"][-1]["supersedes"] == held["id"]
    assert restored["report"]["remediation"]["comparison"]["selected"] == "restore_exact"
    checks.append("restore requires new review")
    assert original == digest(fixture) == restored["receipt"]["source_sha256"]
    checks.append("IAM fixture unchanged")

    def compete(decision):
        try:
            decide(restored, decision)
        except AssertionError as error:
            if error.args[0][1] == 409:
                return "duplicate"
            raise
        return "accepted"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(compete, ["approve", "reject"])) == ["accepted", "duplicate"]
    runs = request("/api/session")["runs"]
    assert [run["id"] for run in runs] == [restored["id"], healthy["id"], live["id"]]
    assert all(len([item for item in run["history"] if item["revision"] == run["id"]
                    and item["decision"] in ("approve", "reject")]) == 1 for run in runs)
    assert all(not row["applied"] for run in runs for row in run["history"])
    checks.extend(["concurrent decisions serialized", "session recovery"])
    return dict(passed=len(checks), checks=checks, gpu=False, cloud_calls=0, changes_applied=0,
                lean=comparison["verification"]["version"], sqlite=receipt["engine"])


def main():
    if not __debug__:
        raise SystemExit("Run verification without -O to enforce all checks.")
    os.environ["TRACEWISE_LEAN"] = lean(False)
    with Studio() as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = verify(server)
        finally:
            server.shutdown()
            thread.join()
        paths = [run.source for run in server.session.runs if run.scenario != "iam"]
    assert paths and not any(path.exists() for path in paths)
    result["temporary_databases_removed"] = True
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
