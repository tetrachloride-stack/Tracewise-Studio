"""Check the hypothesis ranking policy in Lean against the actual candidate rows.

The caller establishes scope, evidence references, and claim support before
marking a row admissible. Lean checks which supplied row may be reported and
checks the read-only flag. Whether a diagnostic means what an investigator
claims remains a question about the source evidence.
"""
import atexit
import hashlib
import os
from pathlib import Path
import queue
import shutil
import subprocess
import threading

MIN_SCORE = 6
MARGIN = 2
VERSION = "4.37.1"
PROOF = Path(__file__).resolve().parents[1] / "proof" / "Semantic22.lean"


def _rows(candidates):
    rows = []
    ids = set()
    for candidate in candidates:
        try:
            identifier = candidate["id"]
            score = candidate["score"]
            admissible = candidate["admissible"]
        except (TypeError, KeyError) as error:
            raise ValueError("Expected hypothesis id, score and admissibility") from error
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError("Hypothesis id must be a nonempty string")
        if identifier in ids:
            raise ValueError("Duplicate hypothesis id")
        if type(score) is not int or type(admissible) is not bool:
            raise ValueError("Hypothesis score and admissibility must be an integer and a Boolean")
        ids.add(identifier)
        rows.append((identifier, score, admissible))
    return rows


def _choose(rows, incident):
    if type(incident) is not bool:
        raise ValueError("Incident status must be a Boolean")
    if not incident:
        return None
    ranked = sorted(
        ((score, identifier) for identifier, score, admissible in rows if admissible),
        reverse=True,
    )
    if not ranked or ranked[0][0] < MIN_SCORE:
        return None
    if len(ranked) > 1 and ranked[0][0] - ranked[1][0] < MARGIN:
        return None
    return ranked[0][1]


def choose(candidates, incident):
    """Select the unique admissible winner above the threshold and margin."""
    return _choose(_rows(candidates), incident)


class _LeanWorker:
    """Serve independent policy rows in one Lean session."""

    def __init__(self, executable, proof_hash):
        self.owner_pid = os.getpid()
        self.replies = queue.Queue()
        self.process = subprocess.Popen(
            [executable, "-j1", "--run", str(PROOF)],
            cwd=PROOF.parent,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.reader = threading.Thread(target=self._read_replies, daemon=True)
        self.reader.start()
        try:
            if self._reply(timeout=45) != f"TW22 {VERSION}":
                raise ValueError(f"Tracewise requires Lean {VERSION} and a valid semantic proof")
            if _proof_sha256() != proof_hash:
                raise ValueError("Semantic proof changed during Lean startup")
        except BaseException:
            self.close()
            raise

    def _read_replies(self):
        try:
            for line in self.process.stdout:
                self.replies.put(line.strip())
        finally:
            self.replies.put(None)

    def _reply(self, *, timeout):
        try:
            reply = self.replies.get(timeout=timeout)
        except queue.Empty as error:
            raise ValueError("Lean semantic verification timed out") from error
        if reply is None:
            raise ValueError("Lean semantic verifier closed its output")
        return reply

    def check(self, request):
        try:
            self.process.stdin.write(request + "\n")
            self.process.stdin.flush()
        except (OSError, ValueError) as error:
            raise ValueError("Cannot send hypotheses to Lean") from error
        if self._reply(timeout=10) != "pass":
            raise ValueError("Lean rejected the semantic ranking or the review policy")

    def close(self):
        if self.owner_pid != os.getpid():
            return
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process.stdin.close()
        self.reader.join(timeout=2)
        self.process.stdout.close()


def _proof_sha256():
    return hashlib.sha256(PROOF.read_bytes()).hexdigest()


_lock = threading.Lock()
_worker = None
_worker_key = None


def _stop_worker():
    global _worker, _worker_key
    worker = _worker
    _worker = None
    _worker_key = None
    if worker is not None:
        worker.close()


atexit.register(_stop_worker)


def _verify_in_lean(executable, request):
    global _worker, _worker_key
    executable = str(Path(executable).resolve())
    stamp = Path(executable).stat()
    proof_hash = _proof_sha256()
    key = (os.getpid(), executable, stamp.st_size, stamp.st_mtime_ns, proof_hash)
    with _lock:
        try:
            if _worker_key != key or _worker.process.poll() is not None:
                _stop_worker()
                _worker = _LeanWorker(executable, proof_hash)
                _worker_key = key
            _worker.check(request)
        except (ValueError, OSError):
            _stop_worker()
            raise
    return proof_hash


def verify(candidates, selected, *, incident, lean="required", read_only=True):
    """Verify the reported selection, abstention, and read-only policy."""
    if lean not in ("required", "auto", "off"):
        raise ValueError("Expected required, auto or off for Lean")
    if read_only is not True:
        raise ValueError("Semantic diagnosis requires read-only review")
    rows = _rows(candidates)
    expected = _choose(rows, incident)
    if selected != expected:
        raise ValueError("Reported diagnosis conflicts with admissible hypothesis ranking")
    executable = None
    if lean != "off":
        executable = shutil.which(os.environ.get("TRACEWISE_LEAN") or "lean")
    if not executable and lean == "required":
        raise ValueError(f"Lean {VERSION} is required for semantic verification")
    proof_hash = None
    if executable:
        chosen_row = next((i for i, (identifier, _, _) in enumerate(rows) if identifier == selected), "-")
        tokens = [str(int(incident)), str(int(read_only)), str(chosen_row)]
        for _, score, admissible in rows:
            tokens.extend((str(score), str(int(admissible))))
        proof_hash = _verify_in_lean(executable, " ".join(tokens))
    return {
        "formal": proof_hash is not None,
        "version": VERSION if proof_hash else None,
        "policy": "semantic-ranking-v2.2",
        "selected": selected,
        "min_score": MIN_SCORE,
        "margin": MARGIN,
        "proof_sha256": proof_hash,
        "hypotheses_checked": len(rows),
    }
