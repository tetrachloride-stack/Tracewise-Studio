"""Verify the handoff in a source checkout with the standard library.

The optional --lean flag also exercises the actual gate and evidence withdrawal.
No model or network connection is needed.
"""
import argparse
from hashlib import sha256
import json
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", action="store_true", help="Recheck the policy with native Lean 4.37.1")
    args = parser.parse_args()
    command = [sys.executable, "-B", str(CASE / "verify.py")]
    if args.lean:
        command.append(str(ROOT))
    subprocess.run(command, cwd=ROOT, check=True)

    report = json.loads((CASE / "Approval.json").read_text(encoding="utf-8"))
    gate = report["studio_gate"]
    require(digest(ROOT / "proof" / "StudioGate25.lean") == gate["proof_sha256"],
            "the included policy differs from the recorded policy")
    require(report["studio_version"] == "2.6.0" and gate["version"] == "4.37.1", "unexpected release")
    checksum, name = (CASE / "video.sha256").read_text(encoding="ascii").split()
    require(name == "Tracewise_Studio_2.6_NYC_Taxi_Demo.mp4", "unexpected recording name")
    require(digest(ROOT / "demo" / name) == checksum, "demo differs from the reviewed recording")
    print("Policy and recording match the captured hashes.")

    docs = [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), CASE / "README.md",
            ROOT / "validation" / "studio26" / "RESULTS.md"]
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
