"""Verify the handoff in a source checkout with the standard library.

The optional --lean flag also exercises the actual gate and replays nine uploads.
No model or network connection is needed.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "examples" / "nyc"


def require(ok, message):
    if not ok:
        raise SystemExit(f"Check failed: {message}")


def digest(path):
    checksum = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def check_exports():
    """Recompute the usage declaration from the individual exported snapshots."""
    fields = ("tool_calls", "inference_calls", "prompt_tokens", "completion_tokens", "tokens",
              "model_http_calls", "token_count_requests")
    totals = dict.fromkeys(fields, 0)
    paths = sorted((ROOT / "examples").rglob("Approval.json"))
    require(len(paths) == 17, "expected 17 saved report snapshots")
    for path in paths:
        report = json.loads(path.read_bytes())
        trace = json.loads(path.with_name("Trace.json").read_bytes())
        require(path.with_name("Approval.html").stat().st_size > 0, path)
        usage = report["usage"]
        require(usage == trace["usage"] and trace["review"] == report["review"], path)
        require(usage["tokens"] == usage["prompt_tokens"] + usage["completion_tokens"], path)
        require(usage["tool_calls"] == len(trace["steps"]), path)
        require(not any((usage["changes_applied"], usage["external_services"],
                         usage.get("gpu_layers"), report["studio_receipt"]["cloud_calls"],
                         report["review"]["applied"], report["remediation"]["executable"])), path)
        for field in fields:
            totals[field] += usage.get(field, 0)
    require(tuple(totals.values()) == (53, 3, 1306, 52, 1358, 6, 3), "usage totals changed")
    print(f"{len(paths)} review snapshots agree with the declaration: {totals['tool_calls']} tool calls, "
          f"{totals['inference_calls']} inferences, {totals['tokens']} tokens.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", action="store_true", help="Recheck the policy with native Lean 4.37.1")
    args = parser.parse_args()
    if args.lean:
        # Match the launcher's executable discovery, including the repository's
        # private install. Propagate it to each independent replay process.
        sys.path.insert(0, str(ROOT))
        from full23 import lean
        os.environ["TRACEWISE_LEAN"] = lean(False)
    command = [sys.executable, "-B", str(CASE / "verify.py")]
    if args.lean:
        command.append(str(ROOT))
    subprocess.run(command, cwd=ROOT, check=True)
    for group, flag in (("operations", "--lean"), ("domains", "--run")):
        cmd = [sys.executable, "-B", str(ROOT / "examples" / group / "replay.py")]
        if args.lean:
            cmd.append(flag)
        subprocess.run(cmd, cwd=ROOT, check=True)
    check_exports()

    report = json.loads((CASE / "Approval.json").read_text(encoding="utf-8"))
    gate = report["studio_gate"]
    require(digest(ROOT / "proof" / "StudioGate25.lean") == gate["proof_sha256"],
            "the included policy differs from the recorded policy")
    require(report["studio_version"] == "2.6.0" and gate["version"] == "4.37.1", "unexpected release")
    checksum, name = (CASE / "video.sha256").read_text(encoding="ascii").split()
    require(name == "Tracewise_Studio_2.6_NYC_Taxi_Demo.mp4", "unexpected recording name")
    require(digest(ROOT / "demo" / name) == checksum, "demo differs from the reviewed recording")
    print("Policy and recording match the captured hashes.")

    docs = list(ROOT.glob("*.md"))
    for folder in ("docs", "examples", "proof", "validation", "demo23", "demo_intake24"):
        docs.extend((ROOT / folder).rglob("*.md"))
    links = 0
    for doc in docs:
        for url in re.findall(r"\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
            if url.startswith(("https://", "http://", "#")):
                continue
            path = (doc.parent / url.split("#")[0]).resolve()
            require(path.is_relative_to(ROOT) and path.exists(), f"{doc.name} links to {url}")
            links += 1
    print(f"Verified {links} local links in the reviewer documentation.")
    if not args.lean:
        print("Offline receipt check only. Add --lean to run the native approval gate.")


if __name__ == "__main__":
    main()
