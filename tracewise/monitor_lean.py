"""Replay monitoring decisions in Lean, with neither raw measurements nor labels.

The trust boundary is the list of compiled postfix rules, their persistence
parameters, and the trits that upstream metric comparisons produce. The Lean
process sees these inputs alone. It reconstructs, recompiles, and executes
each program. This adapter checks all responses against the Python runtime.
"""
from __future__ import annotations

from numbers import Integral
import os
from pathlib import Path
import re
import shutil
import subprocess

_SOURCE = Path(__file__).resolve().parent.parent / "proof" / "Monitor.lean"


def _integer(value, lo, hi):
    if (not isinstance(value, Integral) or isinstance(value, bool)
            or not lo <= int(value) <= hi):
        raise ValueError(f"Expected an integer between {lo} and {hi}")
    return int(value)


def _sized(items, lo, hi, name):
    if not isinstance(items, (list, tuple)) or not lo <= len(items) <= hi:
        raise ValueError(f"Invalid monitor {name} length (expected {lo} to {hi})")
    return len(items)


def _rule(rule, slots):
    _sized(rule, 3, 3, "rule")
    ops, need, width = rule
    width = _integer(width, 1, 256)
    need = _integer(need, 1, width)
    _sized(ops, 1, 512, "code")
    depth = 0
    words = [str(need), str(width)]
    for token in ops:
        i = _integer(token, -3, slots - 1)
        if i >= 0:
            depth += 1
        elif i in (-1, -2):
            depth -= 1
        if depth < 1:
            raise ValueError("Monitor stack underflow")
        words.append(str(i))
    if depth != 1:
        raise ValueError("Monitor code must produce exactly one result")
    return " ".join(words)


def _trits(row, size):
    _sized(row, size, size, "row")
    return "".join("012"[_integer(v, 0, 2)] for v in row)


def _encode(programs, traces):
    n = _sized(programs, 1, 128, "programs")
    streams = _sized(traces, 1, 4096, "traces")
    _sized(traces[0], 2, 2, "trace")
    _sized(traces[0][0], 1, 250_000, "frames")
    slots = _sized(traces[0][0][0], 1, 256, "leaves")
    data = [f"{n} {slots} {streams}"]
    data.extend(_rule(rule, slots) for rule in programs)
    cost = sum(len(rule[0]) + int(rule[2]) for rule in programs)
    expected = []
    ticks = 0
    for pair in traces:
        _sized(pair, 2, 2, "trace")
        frames, outcomes = pair
        count = _sized(frames, 1, 250_000 - ticks, "frames")
        _sized(outcomes, count, count, "answers")
        ticks += count
        if ticks * cost > 100_000_000:
            raise ValueError("Monitor verification work budget exceeded")
        data.append(str(count))
        expected.append("S")
        for leaves, row in zip(frames, outcomes):
            data.append(_trits(leaves, slots))
            expected.append(_trits(row, n))
    expected.append(f"END {ticks}")
    return ("\n".join(data) + "\n").encode("ascii"), expected, ticks


def verify(programs, traces, mode="auto"):
    """Check lists of (tokens, need, width) and (observed rows, result rows).

    Integers encode false=0, true=1, unknown=2. Postfix opcodes are -1 for
    AND, -2 for OR and -3 for NOT. Each stream starts with unknown history.
    Missing Lean is an error in required mode. Any checker failure or
    disagreement is fatal when using Lean, including in automatic mode.
    """
    if mode not in ("off", "auto", "required"):
        raise ValueError("Verification mode must be off, auto, or required")
    encoded, expected, ticks = _encode(programs, traces)
    result = dict(formal=False, backend="python", lean_version=None,
                  workflows=len(traces), ticks=ticks, rules=len(programs),
                  decisions=ticks * len(programs))
    if mode == "off":
        return result

    executable = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean")
    if not executable:
        if mode == "required":
            raise RuntimeError("Lean 4 is required. Set TRACEWISE_LEAN or PATH.")
        return result
    try:
        proc = subprocess.run(
            [os.path.abspath(executable), "-j1", "--run", str(_SOURCE)],
            cwd=_SOURCE.parent, input=encoded, capture_output=True, timeout=150,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        lines = proc.stdout.decode("ascii").splitlines()
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError) as exc:
        raise RuntimeError("Lean monitor replay failed") from exc
    header = re.fullmatch(r"TWM1 ([0-9][A-Za-z0-9._+-]{0,63})", lines[0] if lines else "")
    if proc.returncode or not header or proc.stderr.strip():
        raise RuntimeError("Lean rejected the monitor replay or returned an invalid response")
    if lines[1:] != expected:
        raise RuntimeError("Lean and Python monitor decisions disagree or replay was incomplete")
    result.update(formal=True, backend="lean4", lean_version=header.group(1))
    return result
