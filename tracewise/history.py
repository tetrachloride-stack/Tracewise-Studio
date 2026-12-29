"""Read one pinned setting from committed contracts.json, never the checkout.

The operator selects a trusted local repository. A temporary bare Git directory
holds only a captured HEAD. Plumbing commands see the original object database
but not its config, attributes, hooks, remote definitions or replacement refs.
No input from an incident becomes a path, revision expression or command.
"""
from datetime import datetime, timezone
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

from .data import instant, iso, load

_HASH = re.compile(r"[a-fA-F0-9]{40}")
_LIMIT = 256 * 1024
_HISTORY = 4096


class _Unavailable(Exception):
    pass


def _local(path):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise _Unavailable("unsupported_repository")
    return path


def _text(path, limit=1024):
    if not _local(path).is_file():
        raise _Unavailable("unsupported_repository")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise _Unavailable("reference_limit")
    return data.decode("utf-8").strip()


def _head(directory):
    """Support ordinary branch and detached HEADs, including packed refs."""
    ref = _text(directory / "HEAD")
    if _HASH.fullmatch(ref):
        return ref.lower()
    if not re.fullmatch(r"ref: refs/heads/[a-zA-Z0-9_./-]+", ref):
        raise _Unavailable("unsupported_reference")
    ref = ref[5:]
    path = directory
    try:
        for part in ref.split("/"):
            if not part or part.startswith(".") or part.endswith(".") or ".." in part:
                raise _Unavailable("unsupported_reference")
            path = _local(path / part)
        value = _text(path)
    except FileNotFoundError:
        lines = _text(directory / "packed-refs", 1024 * 1024).splitlines()
        values = [row.split(" ", 1)[0] for row in lines if row.partition(" ")[2] == ref]
        value = values[0] if len(values) == 1 else ""
    if not _HASH.fullmatch(value):
        raise _Unavailable("unsupported_reference")
    return value.lower()


def _setting(git, revision, component, setting):
    # -l checks size first. Reject symlinks, trees and submodule references.
    row = git("ls-tree", "-l", revision, "--", "contracts.json")
    match = re.fullmatch(rb"100(?:644|755) blob ([a-f0-9]{40}) +([0-9]+)\tcontracts\.json\n?", row)
    if not match:
        raise _Unavailable("contract_unavailable")
    size = int(match[2])
    if size > _LIMIT:
        raise _Unavailable("contract_limit")
    raw = git("cat-file", "blob", match[1].decode("ascii"))
    if len(raw) != size:
        raise _Unavailable("invalid_contract")
    try:
        doc = load(raw)
    except (TypeError, ValueError, RecursionError):
        raise _Unavailable("invalid_contract") from None
    section = doc.get(component) if isinstance(doc, dict) else None
    if not isinstance(section, dict) or setting not in section:
        raise _Unavailable("setting_unavailable")
    item = section[setting]
    if type(item) is bool or (type(item) in (float, int) and abs(item) < 1e18 and math.isfinite(item)):
        return item
    if type(item) is str and len(item) <= 512 and item.isprintable():
        return item
    raise _Unavailable("invalid_setting")


def inspect_history(repo, revision, at, component, setting):
    """Compare a run's declared revision with its first parent by alert time.

    Values are raw, for internal comparison only. Never log this return value.
    Caller must independently establish that the revision was deployed.
    """
    calls = 0
    if not isinstance(revision, str) or not _HASH.fullmatch(revision):
        return {"status": "invalid_revision", "calls": 0}
    if not all(isinstance(k, str) and 0 < len(k) <= 256 and k.isprintable()
               for k in (component, setting)):
        return {"status": "invalid_selector", "calls": 0}
    try:
        cutoff = instant(at)
    except (TypeError, ValueError, OverflowError):
        return {"status": "invalid_time", "calls": 0}
    revision = revision.lower()
    try:
        binary = shutil.which("git")
        if not binary:
            raise _Unavailable("git_unavailable")
        root = Path(repo).absolute()
        if str(root).startswith(("//", "\\\\")):
            raise _Unavailable("unsupported_repository")
        directory = _local(_local(root) / ".git")
        objects = _local(directory / "objects")
        for child in ("info", "pack"):
            if (objects / child).exists():
                _local(objects / child)
        if os.path.lexists(objects / "info" / "alternates"):
            raise _Unavailable("unsupported_repository")
        tip = _head(directory)
        env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP")
               if k in os.environ}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
                   GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0",
                   GIT_OPTIONAL_LOCKS="0", GIT_OBJECT_DIRECTORY=str(objects), LC_ALL="C")
        with tempfile.TemporaryDirectory(prefix="tracewise-history-") as isolated:
            (Path(isolated) / "refs").mkdir()
            (Path(isolated) / "objects").mkdir()
            (Path(isolated) / "HEAD").write_bytes((tip + "\n").encode("ascii"))
            deadline = time.monotonic() + 8

            def git(*args, optional=False):
                nonlocal calls
                remaining = deadline - time.monotonic()
                if remaining <= 0 or calls >= 6:
                    raise _Unavailable("history_limit")
                calls += 1
                p = subprocess.run(
                    [binary, "--no-pager", "--no-replace-objects", "--git-dir=.", *args],
                    env=env, cwd=isolated, timeout=min(3, remaining), stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                if optional and p.returncode == 1:
                    return b""
                if p.returncode or len(p.stdout) > _LIMIT:
                    raise _Unavailable("history_unavailable")
                return p.stdout

            history = git("rev-list", "--timestamp", f"--max-count={_HISTORY}", "HEAD", "--")
            dates = {}
            for line in history.decode("ascii").splitlines():
                stamp, key = line.split()
                dates[key] = int(stamp)
            if revision not in dates:
                raise _Unavailable("history_limit" if len(dates) >= _HISTORY else "unreachable")
            committed = datetime.fromtimestamp(dates[revision], timezone.utc)
            if committed > cutoff:
                raise _Unavailable("future_revision")
            expected = _setting(git, revision, component, setting)
            answer = dict(status="ok", expected=expected, revision=revision,
                          committed_at=iso(committed), changed=None)
            parent = git("rev-parse", "--verify", "--quiet", revision + "^1",
                         optional=True).decode("ascii").strip()
            if parent in dates and dates[parent] <= cutoff.timestamp():
                try:
                    previous = _setting(git, parent, component, setting)
                except _Unavailable:
                    pass  # A valid pinned contract stands without historical context.
                else:
                    same = (type(previous) is bool) == (type(expected) is bool) and previous == expected
                    answer.update(parent=parent, previous=previous, changed=not same)
            return dict(answer, calls=calls)
    except _Unavailable as exc:
        return dict(status=str(exc), calls=calls)
    except (OSError, ValueError, TypeError, OverflowError, subprocess.SubprocessError):
        return dict(status="history_unavailable", calls=calls)
