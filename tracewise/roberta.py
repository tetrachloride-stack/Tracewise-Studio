"""Offline retrieval over short English error descriptions using RoBERTa-base.

The encoder is frozen. The reference strings below are part of the classifier.
Returned scores rank hypotheses; they are not calibrated probabilities or proof.
Install PyTorch separately. The checkpoint is data only and never runs Python.
"""
from collections import Counter
from functools import lru_cache
import json
from math import exp, log, sqrt
import mmap
import os
from pathlib import Path
import re
from threading import Lock

_LOCK = Lock()
_REFS = {
    "timeout": (
        "Timeout while waiting for an upstream response",
        "Deadline exceeded before the operation completed",
        "Socket read timed out",
        "Request took too long and exceeded the time limit",
        "Gateway timeout HTTP 504",
        "No response before deadline",
        "Connection timed out after thirty seconds",
        "Operation cancelled after exhausting the time budget",
        "Deadline exceeded",
        "Timeout",
    ),
    "permission_denied": (
        "Access denied while reading the protected resource",
        "Permission denied",
        "The service account is not authorized to perform this operation",
        "Forbidden HTTP 403 insufficient permissions",
        "Authentication failed invalid or expired credentials",
        "Unauthorized request HTTP 401",
        "Missing grant to read the table",
        "Policy blocked access to the object",
        "IAM role lacks permission",
        "Access denied",
    ),
    "rate_limited": (
        "Too many requests HTTP 429",
        "API quota exhausted",
        "Request rate limit exceeded",
        "Throttled by the upstream provider",
        "Slow down and retry after a delay",
        "Traffic exceeded the allowed requests per minute",
        "Daily request allowance exceeded",
        "Calls rejected due to rate limiting",
        "Rate limit",
        "Request throttled",
    ),
    "unavailable": (
        "Backend service unavailable HTTP 503",
        "Connection refused by host",
        "Server unreachable",
        "Network is down",
        "DNS lookup failed for endpoint",
        "Connection reset by peer",
        "No healthy upstream servers",
        "Cannot connect to the database",
        "Refused connections",
        "Service outage",
    ),
    "sql_error": (
        "SQL syntax error near the SELECT keyword",
        "Query parser found an unexpected token",
        "Invalid SQL statement",
        "Division by zero in expression",
        "Ambiguous column reference in query",
        "Failed to compile query due to missing parenthesis",
        "Syntax error in join condition",
        "Malformed SQL query",
        "SQL error",
        "Query execution error",
    ),
    "schema": (
        "Schema mismatch between source and destination",
        "Expected an integer but received a string",
        "Required column missing from the table",
        "Field was renamed and no longer exists",
        "Incompatible data types in the new schema",
        "Column type changed from date to text",
        "Unknown field in input record",
        "Unexpected columns in the source file",
        "Schema drift",
        "Unable to cast column to the requested type",
    ),
    "quality": (
        "Data quality check failed",
        "Null values exceed allowed threshold",
        "Duplicate primary keys found in output",
        "Rows missing from the final dataset",
        "Uniqueness constraint violated",
        "Invalid values outside permitted range",
        "Record count does not match expected count",
        "Completeness validation failed because of empty values",
        "Repeated IDs found in source records",
        "Missing or invalid data",
    ),
    "config": (
        "Invalid configuration setting",
        "Required environment variable not set",
        "Incorrect deployment parameter",
        "Missing configuration file",
        "Application points to the wrong endpoint",
        "Wrong region configured for this resource",
        "Configuration does not match approved settings",
        "Invalid feature flag value",
        "Incorrect settings",
        "Configuration error",
    ),
    "unknown": (
        "Job failed for an unspecified reason",
        "Unexpected error",
        "Aborted by upstream failure",
        "Process terminated",
        "No further details available",
        "A retry has been scheduled",
        "Task completed successfully",
        "A new version was deployed",
        "Pipeline stopped",
        "Processing delayed",
        "Investigation pending",
        "No diagnostic information",
        "Task failed",
        "Step failed",
    ),
}
_TOKEN = re.compile(r"'(?:s|t|re|ve|m|ll|d)| ?[^\W\d_]+| ?\d+| ?(?:[^\w\s]|_)+|\s+(?!\S)|\s+")


def _checkpoint():
    override = os.environ.get("TRACEWISE_ROBERTA")
    if override:
        p = Path(override).expanduser()
        return p.parent if p.is_file() else p
    hub = Path.home() / ".cache/huggingface/hub"
    for model in ("models--roberta-base", "models--FacebookAI--roberta-base"):
        for p in sorted((hub / model / "snapshots").glob("*")):
            if (p / "model.safetensors").is_file() and (p / "vocab.json").is_file():
                return p
    raise RuntimeError("Set TRACEWISE_ROBERTA to a local RoBERTa-base snapshot directory")


def _byte_table():
    # Reversible byte alphabet used by the byte-level RoBERTa vocabulary.
    keep = list(range(33, 127)) + list(range(161, 173)) + list(range(174, 256))
    rest = [v for v in range(256) if v not in keep]
    return {**{v: chr(v) for v in keep}, **{v: chr(256 + i) for i, v in enumerate(rest)}}


def _normalize(text):
    s = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text[:512])
    return " ".join(s.replace("_", " ").lower().split())


def _terms(text):
    # Literal IDs and status words often carry more information than sentence style.
    return {word[:-1] if len(word) > 4 and word.endswith("s") and not word.endswith("ss") else word
            for word in re.findall("[a-z0-9]{3,}", text)}


@lru_cache(maxsize=1)
def _lexicon():
    docs=[_terms(_normalize(s)) for group in _REFS.values() for s in group]
    df=Counter(w for doc in docs for w in doc)
    idf={k:log((len(docs)+1)/(v+1))**2 for k,v in df.items()}
    lengths=[sqrt(sum(idf[k] for k in doc)) for doc in docs]
    return docs,idf,lengths


def _overlap(text):
    terms=_terms(text)
    docs,idf,lengths=_lexicon()
    size=sqrt(sum(idf.get(k,7.0) for k in terms)) or 1
    return [sum(idf[k] for k in terms.intersection(doc))/(size*length)
            for doc,length in zip(docs,lengths)]


def lexical(text):
    """Same retrieval bank, aggregation and gate, without a neural encoder."""
    text=_normalize(text)
    raw=iter(_overlap(text))
    ranked=[]
    for items in _REFS.values():
        top=sorted((next(raw) for _ in items),reverse=True)[:3]
        ranked.append(.6*top[0]+.4*sum(top)/3)
    floor=max(.20,max(ranked)+.07) if re.search(r"\b(?:or|either|possibly|maybe)\b",text) else .20
    ranked[-1]=max(floor,ranked[-1])
    weights=[exp(s/.052) for s in ranked]
    return dict(zip(_REFS,[v/sum(weights) for v in weights])),0


class _Encoder:
    def __init__(self):
        import torch
        self.torch = torch
        self.device = "cpu"
        p = _checkpoint()
        self.revision = p.name
        cfg = json.loads((p / "config.json").read_text("utf-8"))
        if (cfg["model_type"], cfg["hidden_size"], cfg["num_hidden_layers"],
                cfg["num_attention_heads"], cfg["vocab_size"]) != ("roberta", 768, 12, 12, 50265):
            raise ValueError("Expected a standard RoBERTa-base checkpoint")
        self.vocab = json.loads((p / "vocab.json").read_text("utf-8"))
        lines = (p / "merges.txt").read_text("utf-8").splitlines()
        self.ranks = {tuple(line.split()): i for i, line in enumerate(lines[1:]) if line}
        self.table = _byte_table()
        self.w = {}
        with (p / "model.safetensors").open("rb") as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as buf:
                n = int.from_bytes(buf[:8], "little")
                if not 0 < n < min(len(buf) - 8, 2_000_000):
                    raise ValueError("Invalid safetensors header")
                for k, t in json.loads(buf[8:8+n]).items():
                    if not k.startswith("roberta.") or k.endswith(".position_ids"):
                        continue
                    a, b = t["data_offsets"]
                    if not 0 <= a < b <= len(buf) - 8 - n or t["dtype"] != "F32" or (b-a) % 4:
                        raise ValueError("Expected FP32 RoBERTa weights")
                    self.w[k] = torch.frombuffer(
                        buf, dtype=torch.float32, offset=8+n+a, count=(b-a)//4
                    ).reshape(t["shape"]).to(self.device, copy=True)
        strings = [_normalize(text) for texts in _REFS.values() for text in texts]
        refs = [self._ids(text) for text in strings]
        with torch.inference_mode():
            z = self._embed(refs)
            self.center = z.mean(dim=0, keepdim=True)
            self.bank = torch.nn.functional.normalize(z-self.center, dim=-1)

    def _bpe(self, word):
        pieces = tuple(self.table[b] for b in word.encode("utf-8", errors="replace"))
        while len(pieces) > 1:
            pairs = zip(pieces, pieces[1:])
            best = min(pairs, key=lambda p: self.ranks.get(p, 1_000_000))
            if best not in self.ranks:
                break
            merged = []
            i = 0
            while i < len(pieces):
                if pieces[i:i+2] == best:
                    merged.append("".join(best))
                    i += 2
                else:
                    merged.append(pieces[i])
                    i += 1
            pieces = tuple(merged)
        return [self.vocab.get(x, 3) for x in pieces]

    def _ids(self, text):
        # Match the style of the reference strings and limit work on long logs.
        ids = []
        for word in _TOKEN.findall(" " + text):
            ids.extend(self._bpe(word[:96]))
            if len(ids) >= 96:
                break
        return [0] + ids[:96] + [2]

    def _embed(self, rows):
        torch = self.torch
        fn, w = torch.nn.functional, self.w

        def linear(x, k):
            return fn.linear(x, w[k+".weight"], w[k+".bias"])

        def norm(x, k):
            return fn.layer_norm(x, (768,), w[k+".weight"], w[k+".bias"], 1e-5)

        batch, n = len(rows), max(map(len, rows))
        ids = torch.tensor([r + [1]*(n-len(r)) for r in rows], device=self.device)
        mask = ids.ne(1)[:, None, None, :]
        tokens = ids.gt(2).unsqueeze(-1)
        e = "roberta.embeddings."
        x = norm(w[e+"word_embeddings.weight"][ids] +
                 w[e+"position_embeddings.weight"][2:n+2] +
                 w[e+"token_type_embeddings.weight"][0], e+"LayerNorm")
        pooled = []
        for i in range(12):
            l = f"roberta.encoder.layer.{i}."
            q, k, v = [linear(x, l+"attention.self."+key).reshape(batch, n, 12, 64).transpose(1, 2)
                       for key in ("query", "key", "value")]
            a = fn.scaled_dot_product_attention(q, k, v, attn_mask=mask)
            a = a.transpose(1, 2).reshape(batch, n, 768)
            x = norm(x+linear(a, l+"attention.output.dense"), l+"attention.output.LayerNorm")
            x = norm(x+linear(fn.gelu(linear(x, l+"intermediate.dense")), l+"output.dense"),
                     l+"output.LayerNorm")
            if i in (4, 8, 11):
                mean = (x*tokens).sum(1) / tokens.sum(1).clamp_min(1)
                pooled.append(fn.normalize(mean, dim=-1))
        return torch.cat(pooled, dim=-1)

    def classify(self, text):
        torch = self.torch
        text = _normalize(text)
        ids = self._ids(text)
        overlap = _overlap(text)
        with torch.inference_mode():
            z = self._embed([ids])
            cos = (torch.nn.functional.normalize(z-self.center, dim=-1) @ self.bank.T)[0]
            hybrid = .62*cos + .38*cos.new_tensor(overlap)
            groups = hybrid.split([len(v) for v in _REFS.values()])
            scores = torch.stack([.6*g.max()+.4*g.topk(3).values.mean() for g in groups])
            # Keep a rejection floor for out-of-domain logs. Ambiguous reports
            # that explicitly present alternatives need further investigation.
            floor = .20
            if re.search(r"\b(?:or|either|possibly|maybe)\b", text):
                floor = max(floor, float(scores.max())+.07)
            scores[-1] = torch.maximum(scores[-1], scores.new_tensor(floor))
            values = (scores/.052).softmax(dim=0).tolist()
        return dict(zip(_REFS, values)), len(ids)


@lru_cache(maxsize=1)
def _load():
    return _Encoder()


def classify(text):
    """Return relative retrieval scores and the number of query tokens encoded."""
    if not isinstance(text, str):
        raise TypeError("Expected a log message string")
    if not text.strip():
        return {code: float(code == "unknown") for code in _REFS}, 0
    with _LOCK:
        return _load().classify(text)
