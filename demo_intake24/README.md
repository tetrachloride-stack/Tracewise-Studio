# Read-only alert intake examples

These six synthetic rehearsals start with a raw alert. They supply provider exports or execution evidence separately. The review desk resolves the run and attempt from the evidence. It checks the proposed package with Lean and leaves every change unapplied.

| Example | What to show |
| --- | --- |
| `pipeline-permission` | Follow a native blocker to the denied warehouse write. Inspect the earlier permission change and the read-only proposal. |
| `pipeline-schema` | Trace a failed data load to the typed schema mismatch and review its scoped change proposal. |
| `healthy-signal` | Clear a supplied alert with the matching successful operation. |
| `missing-receipt` | Confirm the failed operation and show the specific upstream evidence needed before naming a cause. |
| `serialization-failure` | Compare the deterministic result and a local Dory advisory against the same captured failure. |
| `bigquery-job` | Resolve a native BigQuery job from its full project, location and job identity. Confirm the permission failure and withhold remediation until the change evidence is available. |

Investigate a captured example without a model request.

```sh
python run23.py case demo_intake24/pipeline-permission/bundle.json --evidence-only --lean required
```

## Envelope

Set `schema` to `tracewise.intake.v1`. Provide the alert identity, target component and decision cutoff in `alert.at`. Supply the original alert time as `alert.signal_at` when it differs from the cutoff. A generic `export` target can optionally name the native run, attempt, operation, trace, span or attempt start. Supply any known dependency edges in `alert.lineage`. The adapter admits a unique compatible execution. For ambiguous targets it requests an exact selector.

Supported source payloads are `records` containing structured executions and scoped diagnostics, `bigquery_job` containing one Jobs API response, `github_job` containing one completed Actions job, and `otlp_trace` containing the explicitly selected failed root span. Provider captures supply the time of observation separately from the provider's recorded event times. A record export can provide `observed_at` per record or a shared capture timestamp on its wrapper. Missing clocks or observations after the decision cutoff exclude those records. Logs retain their severity separately from terminal operation status.

For a live BigQuery lookup, supply an envelope with the exact `alert.target.project_id`, `location` and `job_id`, without a captured Job. Set an authorized read-only access token in the local environment and explicitly pass `--bigquery-read`. That mode makes one fixed-host Jobs API GET and records the actual observation as a new decision cutoff. The offline examples make no provider requests.
