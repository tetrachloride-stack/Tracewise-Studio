"""One optional, local, constrained Qwen follow-up after the reviewer has stopped.

No raw records, component names, IDs, free-form model strings or tool handles
cross the model boundary. No weight fetching or model import on the core path.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import threading
import time

from .inquiry import UNSAFE, CONTEXT, HEDGE
from . import gate

REPO = "Qwen/Qwen2.5-0.5B-Instruct-GGUF"
REV = "9217f5db79a29953eb74d5343926648285ec7e67"
NAME = "qwen2.5-0.5b-instruct-q4_0.gguf"
BASE = f"https://huggingface.co/{REPO}/resolve/{REV}/"
SHA = "7671c0c304e6ce5a7fc577bcb12aba01e2c155cc2efd29b2213c95b18edaf6ed"
SEED = 7
CHECK = {
    "A": "Compare the scheduler and upstream task timelines.",
    "B": "Compare the input schema with the last accepted schema.",
    "C": "Inspect the SQL error and query plan.",
    "D": "Compare regional cloud health with independent service errors.",
    "E": "Review identity, permissions and access denials.",
    "F": "Compare resource limits and infrastructure settings.",
    "G": "Review downstream API responses and retry counts.",
    "H": "Check row counts, duplicates, freshness and null rates.",
    "I": "Inspect the application exception and recent code changes.",
    "J": "Insufficient evidence. Request another independent record.",
}
SYSTEM = ("Choose the most useful read-only check for these observations. "
          "Reply with only one letter.")
# Hard eligibility limits model output to checks grounded by a cited flag.
# Every candidate set also allows an explicit request for more evidence.
ROUTES = {
    "upstream blocking": "A", "scheduling delay": "A", "contract mismatch": "B",
    "query fault": "C", "regional impact": "D", "provider status": "D",
    "access denial": "E", "network error": "EG", "capacity pressure": "F",
    "settings": "F", "timeout": "EG", "throttling": "G", "unavailable": "DG",
    "request failure": "G", "data validation": "H", "exception": "I",
}
# The values given to Qwen are closed-set indicators in canonical order.
# No substring captured by a regular expression ever enters the prompt.
SIGNS = {
    "upstream blocking": r"blocked by|upstream|failed dependency|waiting for",
    "scheduling delay": r"backlog|scheduler|queue|queued|dag|missed trigger",
    "contract mismatch": r"schema|incompatible type|missing field|unknown column|type mismatch",
    "query fault": r"sql|sqlstate|invalid query|syntax error|division by zero",
    "regional impact": r"regions?|regional|zones?|availability zone|cross-region",
    "provider status": r"provider|service health|outage|cloud|degraded|degradation",
    "access denial": r"401|403|forbidden|access denied|permission denied|unauthorized|unauthenticated",
    "network error": r"dns|connection refused|connection reset|handshake|network",
    "capacity pressure": r"quota|memory|oom|exhausted|disk full|capacity",
    "settings": r"config|configuration|setting|configured limit|environment variable",
    "timeout": r"timeout|timed out|deadline exceeded|504",
    "throttling": r"429|throttled|throttling|rate limit|too many requests",
    "unavailable": r"502|503|unavailable|bad gateway",
    "request failure": r"api|endpoint|http|500|request failed",
    "data validation": r"quality|duplicates?|null|freshness|row count|missing rows|validation failed",
    "exception": r"crash|exception|traceback|runtimeerror|valueerror|typeerror|keyerror",
}
_PATTERNS = [(k, re.compile(r"\b(?:" + v + r")\b", re.I)) for k, v in SIGNS.items()]


def verify_weights(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError("Missing Qwen GGUF. See QWEN.md for offline setup.")
    if path.stat().st_size > 450_000_000:
        raise ValueError("Oversized Qwen checkpoint")
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if digest != SHA:
        raise ValueError("Wrong or incomplete Qwen GGUF. Refusing to load it.")
    return path.resolve()


def signals(report):
    """Project at most six final, cited execution records to fixed flags."""
    cited = set(report["citations"])
    rows, refs = [], []
    for e in report["evidence"]:
        rid = e["id"]
        if (e["source"] != "Execution record" or rid not in cited
                or not re.fullmatch(r"R[0-9]+", rid) or rid in refs):
            continue
        s = e["detail"]
        if (len(s) > 1200 or "[masked" in s.lower() or "[untrusted" in s.lower()
                or UNSAFE.search(s) or HEDGE.search(s) or CONTEXT.search(s)):
            continue
        # The first field is the affected component. Discard it and trace IDs.
        parts = s.split(" · ")[1:]
        text = " ".join(x for x in parts if not x.lower().startswith(
            ("trace id ", "attempt id ", "span id ", "operation id ", "lifecycle id ")))
        flags = [k for k, rx in _PATTERNS if rx.search(text)]
        if flags:
            rows.append(flags)
            refs.append(rid)
        if len(rows) == 6:
            break
    return rows, refs


def _cpu(path):
    for k in ("CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES", "ROCR_VISIBLE_DEVICES"):
        os.environ[k] = "-1"
    os.environ["GGML_VK_VISIBLE_DEVICES"] = "-1"
    os.environ["GGML_METAL_DISABLE"] = "1"
    try:
        import llama_cpp
    except (ImportError, OSError) as exc:
        raise RuntimeError("Install the CPU-only llama-cpp-python runtime. See QWEN.md.") from exc
    if not hasattr(llama_cpp, "llama_supports_gpu_offload") or llama_cpp.llama_supports_gpu_offload():
        raise RuntimeError("Qwen requires a CPU-only build of llama-cpp-python.")
    model = llama_cpp.Llama(model_path=str(path), n_gpu_layers=0, offload_kqv=False,
                            op_offload=False, n_ctx=2048, n_batch=128, n_threads=2,
                            n_threads_batch=2, seed=SEED, verbose=False)
    return model, llama_cpp.LlamaGrammar, llama_cpp.__version__


class Reviewer:
    """Trusted host code supplies the path. Incident data can never select a model."""

    def __init__(self, model_path):
        self._lock = threading.Lock()
        self._model, self._grammar, self.version = _cpu(verify_weights(model_path))

    def close(self):
        with self._lock:
            if self._model is not None:
                self._model.close()
                self._model = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def annotate(self, report):
        """Attach a single suggestion or an explicit skip. On error fail without mutation."""
        with self._lock:
            if self._model is None:
                raise RuntimeError("Qwen reviewer is closed.")
            if "qwen" in report:
                raise ValueError("A Qwen review is already recorded.")
            if not (report.get("gate") or {}).get("review_only"):
                raise ValueError("Expected a read-only report.")
            gate.check(report, "off")
            note = dict(status="skipped", refs=[], choice=None, suggestion="No eligible signals.",
                        model=REPO, revision=REV, sha256=SHA, license="Apache-2.0", file=NAME,
                        runtime="llama-cpp-python " + self.version, gpu_layers=0, seed=SEED,
                        temperature=0, repeat_penalty=1.0, prompt_tokens=0, completion_tokens=0,
                        total_tokens=0, calls=0, elapsed_ms=0, advisory_only=True)
            if report["verdict"] != "incident":
                note["suggestion"] = "No confirmed incident to investigate."
            elif report["conflict"]:
                note["suggestion"] = "Resolve conflicting evidence before model review."
            else:
                rows, refs = signals(report)
                if rows:
                    note.update(self._choose(rows), refs=refs)
            usage = dict(report["usage"])
            usage.update(qwen_calls=note["calls"], prompt_tokens=note["prompt_tokens"],
                         completion_tokens=note["completion_tokens"])
            warnings, trace = list(report["warnings"]), list(report["trace"])
            if note["calls"]:
                usage["model"] = REPO + " Q4_0"
                usage["tokens"] += note["total_tokens"]
                usage["elapsed_ms"] = round(usage["elapsed_ms"] + note["elapsed_ms"], 3)
                reason = note["suggestion"] + " Human review required. No action taken."
                trace.insert(-1, dict(action="Qwen advisory check", reason=reason, refs=refs))
                warnings.append("Qwen advisory only. " + reason)
            amended = dict(report, usage=usage, warnings=warnings, trace=trace, qwen=note)
            # Recheck citation closure on the augmented trace. Do not change the
            # original certificate or claim that Lean verified model output.
            gate.check(amended, "off")
            report.update(usage=usage, warnings=warnings, trace=trace, qwen=note)
            return report

    def _choose(self, rows):
        flags = list(dict.fromkeys(x for row in rows for x in row))
        options = ["J"] + sorted(set("".join(ROUTES[x] for x in flags)))
        rules = "root ::= [" + "".join(options) + "]"
        menu = "\n".join(k + ": " + CHECK[k] for k in options)
        prompt = ("<|im_start|>system\n" + SYSTEM + "<|im_end|>\n<|im_start|>user\n"
                  + "Observations: " + ", ".join(flags) + "\n" + menu
                  + "<|im_end|>\n<|im_start|>assistant\n")
        started = time.monotonic()
        grammar = self._grammar.from_string(rules, verbose=False)
        result = self._model.create_completion(prompt=prompt, grammar=grammar, temperature=0,
                                               seed=SEED, max_tokens=1, repeat_penalty=1.0, stream=False)
        duration = round(1000 * (time.monotonic() - started), 3)
        try:
            key = result["choices"][0]["text"]
            counts = {k: result["usage"][k] for k in
                      ("prompt_tokens", "completion_tokens", "total_tokens")}
            valid = (key in options and all(type(v) is int for v in counts.values())
                     and counts["prompt_tokens"] > 0 and counts["completion_tokens"] == 1
                     and counts["total_tokens"] == counts["prompt_tokens"] + 1)
        except (KeyError, IndexError, TypeError):
            valid = False
        if not valid:
            raise RuntimeError("Invalid Qwen output or usage. Review was not recorded.")
        return dict(status="abstained" if key == "J" else "suggested", calls=1,
                    choice=key, suggestion=CHECK[key], prompt=prompt,
                    signals=rows, grammar=rules, options=options,
                    elapsed_ms=duration, **counts)
