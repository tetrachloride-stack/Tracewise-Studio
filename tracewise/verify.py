"""Read-only, single-batch reconciliation. No raw ID is sent to Lean.

An absent list means unavailable or incomplete evidence. An empty list means
a complete snapshot containing no rows. Callers must establish this distinction
and apply any approved exclusions before passing the expected IDs.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

_SOURCE = Path(__file__).resolve().parent.parent / "proof" / "Reconcile.lean"
_LIMIT = 500_000
_REPLY = re.compile(
    r"TW1 ([0-9][A-Za-z0-9._+-]{0,63}) (match|mismatch|unknown) "
    r"([0-9]{1,6}) ([0-9]{1,6}) ([0-9]{1,6})"
)


class VerificationError(RuntimeError):
    """Verification failed. The caller must not emit a verified claim."""


def _validate(ids, name):
    if ids is None:
        return
    if not isinstance(ids, (list, tuple)):
        raise ValueError(f"{name} must be a list of strings or None")
    if len(ids) > _LIMIT:
        raise ValueError(f"{name} exceeds the reconciliation limit")
    if any(type(key) is not str or not key.strip() for key in ids):
        raise ValueError(f"{name} contains an invalid ID")


def _encode(expected, actual):
    """A dense, injective renaming. Every observed row retains its own entry."""
    if expected is None or actual is None:
        return "?"
    codes = {key: i for i, key in enumerate(expected)}
    rows = [str(codes.setdefault(key, len(codes))) for key in actual]
    return " ".join([str(len(expected)), str(len(codes)), *rows])


def _invoke(executable, line):
    # No shell, no generated source files, no network client and no raw keys.
    try:
        run = subprocess.run(
            [executable, "-j1", "--run", str(_SOURCE)],
            input=(line + "\n").encode("ascii"),
            capture_output=True,
            timeout=30,
            cwd=_SOURCE.parent,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise VerificationError("Local Lean execution failed or timed out") from error
    if run.returncode:
        raise VerificationError("Lean rejected the checker or its input")
    response = _REPLY.fullmatch(run.stdout.decode("utf-8", "replace").strip())
    if not response:
        raise VerificationError("Unrecognised Lean response")
    version, status, missing, unexpected, duplicates = response.groups()
    return version, (status, int(missing), int(unexpected), int(duplicates))


@lru_cache(maxsize=64)
def _cached(executable, executable_mtime, source_mtime, line):
    # Cache only successful outputs on precisely the same anonymous sequence.
    return _invoke(executable, line)


def check(expected: list[str] | None, actual: list[str] | None,
          mode: str = "auto") -> dict:
    """Compare unique contractual keys against observed keys, preserving repeats.

    'off' runs Python. 'auto' also invokes Lean when present. 'required' rejects
    missing Lean. Execution failures or disagreement always reject the result.
    'formal' means the Lean checker backed by general proved theorems ran and
    agreed with Python. It says nothing about the accuracy of the data source.
    """
    if mode not in ("off", "auto", "required"):
        raise ValueError("Verification mode must be off, auto, or required")
    _validate(expected, "expected")
    _validate(actual, "actual")
    target = set(expected or ())
    if expected is not None and len(target) != len(expected):
        raise ValueError("Expected IDs must be unique")
    computed = expected is not None and actual is not None
    if computed:
        seen = set(actual)
        unexpected = len(seen - target)
        if len(target) + unexpected > _LIMIT:
            raise ValueError("Too many distinct IDs in this batch")
        missing, duplicates = len(target - seen), len(actual) - len(seen)
        status = "mismatch" if missing or unexpected or duplicates else "match"
    else:
        missing = unexpected = duplicates = 0  # placeholders, never display as facts
        status = "unknown"
    report = dict(status=status, missing=missing, unexpected=unexpected,
                  duplicates=duplicates, computed=computed, formal=False,
                  backend="python", lean_version=None)
    if mode == "off":
        return report
    binary = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean")
    if not binary:
        if mode == "required":
            raise VerificationError("Lean 4 is unavailable. Set TRACEWISE_LEAN or PATH.")
        return report

    binary = os.path.abspath(binary)
    line = _encode(expected, actual)
    try:
        if len(line) <= 65_536:
            version, answer = _cached(binary, os.stat(binary).st_mtime_ns,
                                      _SOURCE.stat().st_mtime_ns, line)
        else:
            version, answer = _invoke(binary, line)
    except OSError as error:
        raise VerificationError("Local Lean checker files are unavailable") from error
    if answer != (status, missing, unexpected, duplicates):
        raise VerificationError("Lean and Python disagree. No finding was verified.")
    report.update(backend="lean4", formal=True, lean_version=version)
    return report
