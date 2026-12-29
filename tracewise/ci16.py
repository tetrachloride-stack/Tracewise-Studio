"""Read-only extraction of bounded, cited failure evidence from a captured CI log."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from io import StringIO
import hashlib
import os
from pathlib import Path
import re
import stat

from .data import LIMIT, clean, instant, iso, node, require
from .inquiry import UNSAFE
from .semantics15 import safe_clause

# Retrieval uses severity and source order. It never sees expected families.
TAIL_LINES = 20
DISTINCT_ERRORS = 12
RECORD_LIMIT = 64
LINE_LIMIT = 512

ANSI = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]"
)
TIMESTAMP = re.compile(
    r"^(?P<at>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:\d{2}))\s+"
)
MARKER = re.compile(
    r"^(?:##\[(?:group|endgroup|command)\]|::(?:group|endgroup|add-mask)::|"
    r"travis_(?:time|fold):|(?:\$|\+{1,3}|>)\s+|(?:shell|env):\s*)",
    re.I,
)
WRAPPER = re.compile(
    r"build exited with|done\. your build|\*\*\* Failed \*\*\*|"
    r"failed due to previous errors|command .{0,180} exited with|"
    r"script returned exit code|process completed with exit code|"
    r"job failed:\s*exit (?:code|status)",
    re.I,
)
ERROR = re.compile(
    r"\b(?:fatal error|panic|traceback|segmentation fault|assertion failed|"
    r"\w+(?:Error|Exception)\s*:|\d+:\d+:\s*error\b|error\s*:|"
    r"permission denied|command not found|cannot find|undefined reference|"
    r"FAILED\s+(?:tests?|[\w.]+::)|npm ERR!|FATAL\b)|"
    r"\[(?:ERROR|FATAL)\]|^##\[error\]|^::error(?:\s|::)",
    re.I,
)
WARNING = re.compile(r"^(?:\[warn(?:ing)?\]|warn(?:ing)?:|##\[warning\])", re.I)
PRIVATE_ENV = re.compile(
    r"(?i)^(?:export\s+)?[a-z_]\w*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH|PRIVATE)\w*\s*="
)
HOME_DIR = re.compile(r"(?i)(?:[A-Z]:)?[/\\](?:home|users)[/\\][^/\\\s]+")
PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE)-----", re.I)
PEM_END = re.compile(r"-----END [A-Z ]*(?:PRIVATE KEY|CERTIFICATE)-----", re.I)

@dataclass(frozen=True)
class Observation:
    line: int
    at: str
    message: str
    level: str
    timestamp_reported: bool


def load_ci_log(path: Path | str) -> str:
    """Read one bounded regular file chosen by the caller."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        meta = os.fstat(source.fileno())
        require(stat.S_ISREG(meta.st_mode), "CI log must be a regular file")
        require(meta.st_size <= LIMIT, "CI log exceeds 4 MiB")
        raw = source.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "CI log exceeds 4 MiB")
    return raw.decode("utf-8", errors="replace")


def _observations(text: str, cutoff: str):
    captured_at = instant(cutoff)
    hide_block = False
    for number, line in enumerate(StringIO(text, newline=None), 1):
        content = ANSI.sub("", line).strip()
        if hide_block:
            if PEM_END.search(content):
                hide_block = False
            continue
        if PEM_BEGIN.search(content):
            hide_block = not PEM_END.search(content)
            continue
        timestamp = TIMESTAMP.match(content)
        observed_at = captured_at
        if timestamp:
            observed_at = instant(timestamp["at"])
            if observed_at > captured_at:
                continue
            content = content[timestamp.end():]
        if not content or MARKER.match(content) or PRIVATE_ENV.match(content):
            continue
        message = clean(HOME_DIR.sub("[home]", content), LINE_LIMIT)
        if not message or "[masked]" in message:
            continue
        message = safe_clause(message)
        if not message or "[untrusted" in message or UNSAFE.search(message):
            continue
        level = "INFO"
        if ERROR.search(message) and not WRAPPER.search(message):
            level = "ERROR"
        elif WARNING.search(message):
            level = "WARN"
        yield Observation(number, iso(observed_at), message, level, bool(timestamp))


def with_ci_log(case: dict) -> dict:
    """Attach selected records from optional CI log text to this case only.

    Treat untimestamped records as visible at the capture cutoff. Their original
    source order and line numbers remain available without invented time offsets.
    The caller supplies a log captured by the case cutoff.
    """
    if "ci_log" not in case:
        return case
    component, run = node(case.get("component")), node(case.get("run_id"))
    cutoff = iso(instant(case.get("at")))
    log = case["ci_log"]
    require(isinstance(log, str), "CI log must be text")
    raw = log.encode("utf-8")
    require(len(raw) <= LIMIT, "CI log exceeds 4 MiB")
    result = dict(case)
    del result["ci_log"]
    source = hashlib.sha256(raw).hexdigest()
    tail = deque(maxlen=TAIL_LINES)
    anchors = {}
    seen = set()
    previous = None
    keep_neighbor = False
    for row in _observations(log, cutoff):
        tail.append(row)
        if keep_neighbor:
            anchors[row.line] = row
            keep_neighbor = False
        if len(seen) < DISTINCT_ERRORS and row.level == "ERROR" and row.message not in seen:
            if previous:
                anchors[previous.line] = previous
            anchors[row.line] = row
            keep_neighbor = True
            seen.add(row.message)
        previous = row
    all_picks = {**{r.line: r for r in tail}, **anchors}
    existing = result.get("logs", [])
    require(isinstance(existing, list) and len(existing) <= 250, "Logs must be a bounded list")
    all_logs = list(existing)
    existing_records = {}
    for index, item in enumerate(existing):
        require(isinstance(item, dict), "Log entries must be objects")
        at = item.get("at") or item.get("timestamp")
        key = (item.get("run_id", run), item.get("component", component), iso(instant(at)), item.get("message"))
        existing_records.setdefault(key, index)
    occupied = sum(len(result.get(key, [])) for key in ("events", "operations", "runs", "traces", "changes"))
    slots = max(0, min(RECORD_LIMIT, 250 - len(existing) - occupied))
    order = sorted(all_picks.values(), key=lambda row: (row.level != "ERROR", row.line))
    new_records = []
    for row in order:
        identity = (run, component, row.at, row.message)
        detail = f"CI log line {row.line}. "
        detail += "Time from log." if row.timestamp_reported else "Visible at capture. Original time unavailable."
        item = {
            "at": row.at, "component": component, "run_id": run, "level": row.level,
            "message": row.message, "detail": detail, "ci_line": row.line,
            "ci_sha256": source, "ci_timestamp_reported": row.timestamp_reported,
        }
        if identity in existing_records:
            index = existing_records[identity]
            prior = all_logs[index]
            if prior.get("level", "INFO").upper() in {"INFO", "WARN", "WARNING"} and row.level == "ERROR":
                all_logs[index] = {**prior, **item}
            continue
        if len(new_records) < slots:
            existing_records[identity] = len(all_logs)
            all_logs.append(item)
            new_records.append(item)
    all_logs[len(existing):] = sorted(new_records, key=lambda row: row["ci_line"])
    result["logs"] = all_logs
    return result
