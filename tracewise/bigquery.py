"""One read-only BigQuery jobs.get, or an offline conversion of that response.

No client library, credential discovery, redirects, retries, query text, logs
or impersonation. The caller supplies an expiring read-only OAuth access token
in TRACEWISE_BQ_TOKEN. Output identifies the job by a stable pseudonym.

https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/jobs/get
https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/Job#JobStatus
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPSConnection
import os
import re
import ssl
from urllib.parse import urlencode

from .data import iso, load, validate

_HOST = "bigquery.googleapis.com"
_TIMEOUT = 8
_MAX_BYTES = 64 * 1024
_FIELDS = ("jobReference(projectId,jobId,location),status(state,errorResult(reason)),"
           "statistics(creationTime,startTime,endTime)")

# A terminal reason documents the class of failure only. It cannot explain,
# for example, why a permission changed. Quota exhaustion is not necessarily
# rate limiting, and a stopped job need not have timed out.
_REASONS = {
    "accessDenied": ("permission_denied", "BigQuery denied access to a resource."),
    "invalidQuery": ("sql_error", "BigQuery rejected the query or its execution."),
    "quotaExceeded": ("failed", "BigQuery reported that a provider quota was exceeded."),
    "rateLimitExceeded": ("rate_limited", "BigQuery reported a rate or concurrency limit."),
    "jobRateLimitExceeded": ("rate_limited", "The job reached a rate or concurrency limit."),
    "timeout": ("timeout", "The operation exceeded its execution time limit."),
    "backendError": ("unavailable", "BigQuery reported a backend failure."),
    "jobBackendError": ("unavailable", "The job encountered a BigQuery backend failure."),
}


def _object(item):
    if not isinstance(item, dict):
        raise ValueError("Expected BigQuery job metadata.")
    return item


def _time(value):
    if type(value) not in (int, str) or not re.fullmatch(r"[0-9]{1,15}", str(value)):
        raise ValueError("Expected a BigQuery timestamp in epoch milliseconds.")
    ms = int(value)
    if ms > 253402300799999:
        raise ValueError("Invalid BigQuery timestamp.")
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms)


def from_job(job: dict) -> dict:
    """Project an exported Job to a minimal Tracewise case. No network I/O."""
    job = _object(job)
    stats = _object(job.get("statistics"))
    times = [_time(stats[k]) for k in ("creationTime", "startTime", "endTime")
             if stats.get(k) is not None]
    if not times or times != sorted(times):
        raise ValueError("Missing or inconsistent BigQuery job times.")
    at = iso(times[-1])
    ref = _object(job.get("jobReference", {}))
    fields = [ref.get(k, "") for k in ("projectId", "location", "jobId")]
    if any(not isinstance(s, str) or len(s) > 1024 for s in fields):
        raise ValueError("Invalid BigQuery job reference.")
    # For partial offline exports the observation time disambiguates local cases.
    digest = sha256(repr(fields + [iso(times[0])]).encode("utf-8", "replace")).hexdigest()[:16]
    component = "bigquery_job_" + digest
    status = _object(job.get("status", {}))
    state = status.get("state")
    error = status.get("errorResult")
    kind, detail = "warning", "No conclusive final BigQuery job status was supplied."
    reason = None
    if state == "DONE" and stats.get("endTime") is not None:
        if error is None:
            # status.errors[] can contain nonfatal warnings, including on success.
            kind, detail = "success", "BigQuery job completed. Data quality remains unverified."
        else:
            code = _object(error).get("reason")
            if isinstance(code, str) and code in _REASONS:
                reason = code
                kind, detail = _REASONS[code]
            else:
                kind, detail = "failed", "BigQuery recorded a final error with no supported cause."
    elif state in ("PENDING", "RUNNING") and error is None and stats.get("endTime") is None:
        kind, detail = "info", "The BigQuery job has no final outcome yet."

    event = dict(component=component, at=at, kind=kind, detail=detail)
    if reason is not None:
        event["reason"] = reason
        event["detail"] = f"status.errorResult.reason={reason}. {detail}"
    return validate(dict(id="bq-" + digest, title="BigQuery job observation",
                         at=at, component=component, lineage=[], events=[event]))


def _valid(s, pattern, size):
    return isinstance(s, str) and len(s) <= size and re.fullmatch(pattern, s, re.ASCII)


def fetch(project: str, job_id: str, location: str, *, raw: bool = False) -> dict:
    """Fetch one specified job. Opt in to the validated native Job shape for intake."""
    if not (_valid(project, r"[a-z][a-z0-9-]{4,28}[a-z0-9]", 30)
            and _valid(job_id, r"[a-zA-Z0-9_-]+", 1024)
            and _valid(location, r"(?i:us|eu|[a-z]{2,24}(?:-[a-z0-9]+){1,3}[0-9])", 63)):
        raise ValueError("Invalid BigQuery project, job ID or location.")
    token = os.environ.get("TRACEWISE_BQ_TOKEN", "")
    if not _valid(token, r"[A-Za-z0-9._~+/-]+=*", 8192):
        raise RuntimeError("Set TRACEWISE_BQ_TOKEN to a read-only OAuth access token.")
    path = (f"/bigquery/v2/projects/{project}/jobs/{job_id}?"
            + urlencode({"location": location, "fields": _FIELDS}))
    # http.client does not follow Location. Use only a fixed TLS authority,
    # no environment-supplied proxies and no URL supplied by an observation.
    try:
        conn = HTTPSConnection(_HOST, timeout=_TIMEOUT, context=ssl.create_default_context())
        try:
            conn.request("GET", path, headers={
                "Authorization": "Bearer " + token, "Accept": "application/json",
                "Accept-Encoding": "identity",
            })
            with conn.getresponse() as response:
                if response.status != 200:
                    raise ValueError()
                length = response.getheader("Content-Length")
                if length is not None and (not _valid(length, r"[0-9]+", 10)
                                           or int(length) > _MAX_BYTES):
                    raise ValueError()
                payload = response.read(_MAX_BYTES + 1)
                if len(payload) > _MAX_BYTES or (length is not None and len(payload) != int(length)):
                    raise ValueError()
        finally:
            conn.close()
        job = _object(load(payload))
        ref = _object(job.get("jobReference"))
        if (ref.get("projectId") != project or ref.get("jobId") != job_id
                or not isinstance(ref.get("location"), str)
                or ref["location"].lower() != location.lower()):
            raise ValueError()
        projected = from_job(job)
        return job if raw else projected
    except Exception:
        # Transport/parser errors may include the URL, response or credentials.
        # Raise a new message outside the handler to discard exception chaining.
        pass
    raise RuntimeError("Could not verify the requested BigQuery job response.")
