"""Check the sample exports offline or rerun all uploads through Studio with native Lean."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CASES = ("pipeline", "schema", "sql", "cloud", "access", "config", "api", "quality", "code")


def read_bundle(folder):
    return {name: (folder / name).read_bytes() for name in
            ("input.json", "Approval.json", "Approval.html", "Trace.json")}


def replay(raw):
    from studio import Investigation, prepare_upload

    upload = prepare_upload(raw, "json")
    with closing(Investigation("upload", advisory=None, upload=upload)) as run:
        return {
            "input.json": raw,
            "Approval.json": run.export("json"),
            "Approval.html": run.export("html"),
            "Trace.json": run.export("trace"),
        }


def inspect(files):
    report = json.loads(files["Approval.json"])
    trace = json.loads(files["Trace.json"])
    gate = report["studio_gate"]
    receipt = report["studio_receipt"]
    usage = report["usage"]
    review = report["review"]
    plan = report["remediation"]
    source_hash = sha256(files["input.json"]).hexdigest()

    def check(ok, reason):
        if not ok:
            raise ValueError(f"{report['id']}: {reason}")

    check(source_hash == report["upload26"]["sha256"] == trace["upload26"]["sha256"]
          == receipt["source_sha256"] and source_hash.encode() in files["Approval.html"],
          "mismatched source bytes")
    check(json.loads(files["input.json"])["alert"]["id"] == report["id"] == trace["case_id"]
          and trace["review"] == review and trace["verdict"] == report["verdict"]
          and trace["usage"] == usage, "inconsistent exports")
    check(gate == trace["studio_gate"] == receipt["gate"] and gate["formal"]
          and gate["version"] == "4.37.1" and gate["proof_sha256"]
          == sha256((ROOT / "proof" / "StudioGate25.lean").read_bytes()).hexdigest(),
          "policy receipt or source mismatch")
    check(not any((gate["authorized"], plan["applied"], plan["executable"], review["decisions"],
                   review["applied"], receipt["model_calls"], receipt["cloud_calls"],
                   usage["tokens"], usage["external_services"], usage["changes_applied"])),
          "unexpected decision, execution or model use")
    records = {r["id"] for r in trace["retrieved"]}
    reads = {rid for step in trace["steps"] for rid in step["records"]}
    witnesses = {w["record_id"] for w in report["causal20"]["witnesses"]}
    mechanism = report["causal20"]["mechanism"]
    check((not mechanism or witnesses) and (witnesses | set(trace["causal_chain"])) <= (records & reads),
          "diagnosis cites an unread record")
    return (report["verdict"], report["family"], mechanism, report["confidence"],
            gate["eligible"], trace["causal_chain"], usage["tool_calls"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="Repeat the investigations using native Lean")
    parser.add_argument("--out", type=Path, help="Write new exports under a new directory with --run")
    args = parser.parse_args()
    if args.out and not args.run:
        parser.error("--out needs --run")
    if args.out:
        args.out.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(ROOT))
    print("Replaying uploads with native Lean" if args.run else "Reading stored exports only")
    for case in CASES:
        saved = read_bundle(HERE / case)
        result = inspect(saved)
        if args.run:
            fresh = replay(saved["input.json"])
            if args.out:
                folder = args.out / case
                folder.mkdir()
                for filename, data in fresh.items():
                    (folder / filename).write_bytes(data)
            current = inspect(fresh)
            if current != result:
                raise ValueError(f"{case}: saved {result}, replayed {current}")
        verdict, family, cause, confidence, eligible, chain, calls = result
        print(f"{case:10} {verdict} | {family} | {cause} | {confidence} | "
              f"eligible={eligible} | {' -> '.join(chain)} | {calls} tool calls", flush=True)


if __name__ == "__main__":
    main()
