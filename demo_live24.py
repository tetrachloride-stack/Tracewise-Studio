"""Rehearse a live SQLite pipeline incident and its read-only human handoff."""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sqlite3
from threading import Thread
from uuid import uuid4

from run23 import investigate_package, prepare
from tracewise.data import iso
from tracewise.deliver24 import decision_trace, render_approval
from tracewise.local23 import server as review_server
from tracewise.sources23 import BundleSource


RESOURCE = "parcel_eta"
MAX_RESPONSE = 64 * 1024
# Some Python sqlite3 builds omit this SQLite extended result symbol.
STRICT_DATATYPE_CONSTRAINT = getattr(sqlite3, "SQLITE_CONSTRAINT_DATATYPE", 3091)


def text_json(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False) + "\n"


def now():
    return iso(datetime.now(timezone.utc))


def execute_pipeline(database, *, valid):
    """Run the independent producer, using SQLite to enforce its sink contract."""
    run_id = "live-" + uuid4().hex
    started = now()
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("CREATE TABLE parcel_eta (eta_epoch INTEGER NOT NULL) STRICT")
        connection.commit()
        storage = connection.execute("PRAGMA table_info(parcel_eta)").fetchone()
        table_sql, = connection.execute(
            "SELECT sql FROM sqlite_schema WHERE name = ?", (RESOURCE,),
        ).fetchone()
        sample = 1735689600 if valid else "2025-01-01T00:00:00Z"
        actual_type, = connection.execute("SELECT typeof(?)", (sample,)).fetchone()
        failure = None
        try:
            connection.execute("INSERT INTO parcel_eta (eta_epoch) VALUES (?)", (sample,))
            connection.commit()
        except sqlite3.IntegrityError as error:
            if error.sqlite_errorcode != STRICT_DATATYPE_CONSTRAINT:
                raise
            connection.rollback()
            failure = str(error)
    ended = now()
    # The monitor emits the count of rejected rows. The source and contract
    # are served from independent views of the execution.
    return {
        "/signal": dict(id=run_id, component="parcel-ingest", at=ended,
                        title="Parcel ETA ingest monitor",
                        target=dict(provider="export", run_id=run_id,
                                    attempt_id="insert-attempt", operation_id="insert-parcel-eta"),
                        metric=dict(name="Rows rejected by SQLite", unit="rows",
                                    max=0.5, value=int(failure is not None))),
        "/outcome": dict(run_id=run_id, started=started, ended=ended,
                         state="FAILED" if failure else "SUCCESS",
                         error=failure, actual_type=actual_type.upper()),
        "/contract": dict(run_id=run_id, dataset=RESOURCE, column=storage[1],
                          expected_type=storage[2], repo="tracewise/local-demo",
                          path="demo_live24.py", contract_revision=sha256(
                              table_sql.encode("utf-8")
                          ).hexdigest()[:16]),
    }


@contextmanager
def platform_source(views, reads):
    """Expose only bounded read endpoints for one completed platform run."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path not in views:
                self.send_error(404)
                return
            reads.append(self.path)
            data = text_json(views[self.path]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", 0), Handler) as source:
        thread = Thread(target=source.serve_forever, daemon=True)
        thread.start()
        try:
            yield source.server_port
        finally:
            source.shutdown()
            thread.join()


def read_source(port, path):
    """The investigator can only issue GETs to the demo's loopback service."""
    with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as connection:
        connection.request("GET", path)
        with connection.getresponse() as response:
            data = response.read(MAX_RESPONSE + 1)
            if response.status != 200 or len(data) > MAX_RESPONSE:
                raise ValueError("The demo source did not return a bounded JSON view.")
    return json.loads(data)


def receive_alert(port):
    """Read one live signal, then collect scoped execution and schema receipts."""
    alert = read_source(port, "/signal")
    outcome = read_source(port, "/outcome")
    contract = read_source(port, "/contract")
    if alert["id"] != outcome["run_id"] or alert["id"] != contract["run_id"]:
        raise ValueError("Live evidence belongs to a different run.")
    cutoff = now()
    rows = []
    common = dict(case_id=alert["id"], component=alert["component"], run_id=alert["id"],
                  at=outcome["ended"], observed_at=cutoff)
    scope = dict(attempt_id=alert["target"]["attempt_id"], operation_id=alert["target"]["operation_id"])
    schema_event = dict(scope, operation="Read the current SQLite schema",
                        detail=f"The SQLite catalog declares {contract['column']} "
                               f"as {contract['expected_type']}.")
    rows.append(dict(common, id="live-sqlite-schema", source="Live SQLite catalog",
                     purpose="trace", event=schema_event))
    terminal = dict(scope, operation="Load parcel ETA", status=outcome["state"])
    native = dict(common, id="live-sqlite-outcome", source="Live SQLite execution",
                  purpose="failure", event=terminal)
    if outcome["error"]:
        terminal.update(
            error_code="SCHEMA_MISMATCH",
            detail="SQLite rejected the load with a schema mismatch. " + outcome["error"],
            field=contract["column"], expected_type=contract["expected_type"],
            actual_type=outcome["actual_type"],
        )
        native["review"] = dict(kind="schema_mismatch", fields=dict(
            dataset=contract["dataset"], column=contract["column"],
            expected_type=contract["expected_type"], actual_type=outcome["actual_type"],
            repo=contract["repo"], path=contract["path"],
            contract_revision=contract["contract_revision"],
        ))
    else:
        terminal["detail"] = "SQLite committed the accepted parcel ETA row."
    rows.append(native)
    alert = dict(alert, signal_at=alert["at"], at=cutoff)
    alert["target"] = dict(alert["target"], started_at=outcome["started"])
    return prepare(dict(schema="tracewise.intake.v1", alert=alert,
                        sources=[dict(kind="records", records=rows)]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="New directory for the sandbox and exports.")
    parser.add_argument("--valid-input", action="store_true", help="Run a healthy comparison.")
    parser.add_argument("--serve", action="store_true", help="Open the local desk for a manual decision.")
    args = parser.parse_args()
    args.out.mkdir(parents=True)
    database = args.out / "platform.sqlite"
    views = execute_pipeline(database, valid=args.valid_input)
    original = sha256(database.read_bytes()).hexdigest()
    reads = []
    with platform_source(views, reads) as port:
        bundle = receive_alert(port)
    case = bundle["alert"]["id"]

    def analyze(case_id, focus=None, *, excluded=None):
        if case_id != case or excluded is not None:
            raise ValueError("Expected the live demo alert.")
        result = investigate_package(bundle, lean="required", focus=focus)
        result["usage"].update(provider_reads=len(reads), loopback_platform_reads=len(reads))
        result["live_local_source"] = dict(engine=f"SQLite {sqlite3.sqlite_version}", reads=reads,
                                           cloud_calls=0, read_only=True)
        return result

    report = analyze(case)
    receipt = dict(
        version=report["version"], case_id=case, signal=views["/signal"],
        engine=f"SQLite {sqlite3.sqlite_version}",
        source_reads=reads, database_unchanged=sha256(database.read_bytes()).hexdigest() == original,
        sqlite_error=views["/outcome"]["error"], verdict=report["verdict"],
        cause=report.get("causal20", {}).get("mechanism"), lean=report["evidence_verification"]["formal"],
        typed_plan=report["remediation"]["kind"], plan_state=report["remediation"]["status"],
        changes_applied=0, model_calls=0, cloud_calls=0,
    )
    for name, data in (
        ("approval.json", text_json(report)), ("approval.html", render_approval(report)),
        ("investigation.trace.json", text_json(decision_trace(report))),
        ("live-source-receipt.json", text_json(receipt)),
    ):
        (args.out / name).write_text(data, encoding="utf-8")
    print(text_json(receipt), end="", flush=True)
    if args.serve:
        with review_server({case: BundleSource(bundle).summary()}, analyze, port=0) as desk:
            print(f"Open http://127.0.0.1:{desk.server_port}/", flush=True)
            try:
                desk.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
