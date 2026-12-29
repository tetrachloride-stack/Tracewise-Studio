"""Separate confirmed impact from uncertainty about its cause.

The local Lean executable emits a complete 24-row decision table. It never
receives incident data. Lean proves that counts above two yield the same
decision as two. The evidence interpretation is outside this proof.
"""
from __future__ import annotations

from functools import lru_cache
from itertools import product
import os
from pathlib import Path
import re
import shutil
import subprocess
from threading import Lock

from .verify import VerificationError

_SOURCE = Path(__file__).resolve().parent.parent / "proof" / "Decision.lean"
_BITS = (False, True)
_LOCK = Lock()


def _policy(confirmed, cleared, causes, witnessed):
    if not confirmed:
        return ("false_alarm", "none") if cleared else ("insufficient_evidence", "unresolved")
    if causes != 1:
        return "incident", "unresolved"
    return "incident", "confirmed" if witnessed else "likely"


@lru_cache(maxsize=2)
def _table(binary, binary_mtime, source_mtime):
    """Cache successful checks only. A changed binary or source invalidates the cache."""
    try:
        proc = subprocess.run(
            [binary, "-j1", "--run", str(_SOURCE)], cwd=_SOURCE.parent,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise VerificationError("Lean decision check failed or timed out.") from exc
    lines = proc.stdout.decode("ascii", "replace").splitlines()
    if proc.returncode or len(lines) != 25:
        raise VerificationError("Lean failed to return the full decision table.")
    header = re.fullmatch(r"TWD1 ([0-9][A-Za-z0-9._+-]{0,63})", lines[0])
    if not header:
        raise VerificationError("Unrecognised Lean decision table.")
    table = {}
    for key, line in zip(product(_BITS, _BITS, range(3), _BITS), lines[1:]):
        fields = line.split()
        expected = tuple(str(item).lower() for item in key)
        if tuple(fields[:4]) != expected or tuple(fields[4:]) != _policy(*key):
            raise VerificationError("Lean and Python decision tables disagree.")
        table[key] = tuple(fields[4:])
    return header.group(1), table


def check(confirmed: bool, cleared: bool, causes: int, witnessed: bool,
          mode: str = "auto") -> dict:
    """Apply the policy to an evidence assessment, failing closed on disagreement.

    confirmed is a current breach or supported failure. cleared is positive
    evidence that the monitored property is healthy. causes counts unresolved
    candidate mechanisms, excluding bare symptoms and refuted alternatives.
    witnessed means a direct record links the candidate to the failure.
    """
    if mode not in ("off", "auto", "required"):
        raise ValueError("Verification mode must be off, auto, or required")
    if not all(type(v) is bool for v in (confirmed, cleared, witnessed)):
        raise ValueError("Decision flags must be booleans")
    if type(causes) is not int or causes < 0:
        raise ValueError("Candidate count must be a nonnegative integer")
    key = (confirmed, cleared, min(causes, 2), witnessed)
    result = _policy(confirmed, cleared, causes, witnessed)
    version = None
    if mode != "off":
        binary = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean")
        if binary:
            binary = os.path.abspath(binary)
            try:
                with _LOCK:
                    version, table = _table(binary, os.stat(binary).st_mtime_ns,
                                            _SOURCE.stat().st_mtime_ns)
            except OSError as exc:
                raise VerificationError("Lean decision files are unavailable.") from exc
            if result != table[key]:
                raise VerificationError("Lean and Python disagree on this decision.")
            result = table[key]
        elif mode == "required":
            raise VerificationError("Lean 4 is unavailable. Set TRACEWISE_LEAN or PATH.")
    return dict(verdict=result[0], cause_status=result[1], formal=version is not None,
                lean_version=version, backend="lean4" if version else "python")
