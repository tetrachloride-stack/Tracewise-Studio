# Parcel operations · investigation records

**A delivery dashboard is 57 minutes behind. Its freshness target is 30 minutes.** A permissions change seems suspicious. Which part failed, and does the evidence justify restoring access?

Start with [the warehouse trace](warehouse/Trace.json), then [withdraw the prior policy](withdrawn/Trace.json). Both runs identify the denied write. Only the first justifies asking an engineer to restore the recorded binding. This is a controlled BigQuery replay using [fictional resources](../../demo_intake24/pipeline-permission/bundle.json). No cloud account was contacted.

## The decision changes when evidence changes

| Time (UTC) | Retrieved observation | Evidence ID |
| --- | --- | --- |
| 08:04 | The table's approved prior role contains one permission. | `eta-prior-policy` |
| 08:09 | A previous write by the same service account succeeded. | `eta-prior-success` |
| 08:16 | Revision `f8c42e1` removed the binding. | `eta-policy-change` |
| 08:42 | BigQuery denied the `bigquery.tables.updateData` check. | `eta-write-denied` |
| 08:56 | The freshness monitor reported the blocked operation. | `eta-sla-breach` |

At the 08:57 cutoff on 28 December 2026, the investigator followed the failed operation upstream and checked the change history. Dory selected the policy change as evidence in both reviews. The denied operation is the direct witness for the failure. An engineer would still need to check current permission policy, verify fresh output after recovery and confirm the downstream dashboard catches up.

| Decision | Full record | Prior policy withheld |
| --- | --- | --- |
| Keep current access unchanged | Available | Selected while waiting for evidence |
| Restore the recorded table binding | Eligible for review | Blocked |
| Grant a project-wide role | Rejected | Rejected |
| Scripted review | Approve for staging | Send back for the prior policy |

The second report retains the first decision in its history. The two revisions have different IDs. The [recorded refusals](checks.json) show that both the old revision and the new incomplete plan failed the approval check. No changes were applied. The policy test concerns the documented scope of access. It cannot establish what a real provider would do.

## Inspect the seven reports

Each row links to the actual Studio exports. GitHub displays HTML source, so download the HTML and open it locally for the readable report. These are seven review snapshots, including two revisions of one warehouse case. They do not form an accuracy benchmark.

| Signal or input | Result | Report | Investigation |
| --- | --- | --- | --- |
| [Stale ETA table](../../demo_intake24/pipeline-permission/bundle.json) | Permission denied. Scoped restoration eligible. | [HTML](warehouse/Approval.html) · [JSON](warehouse/Approval.json) | [Trace](warehouse/Trace.json) |
| Same denial without prior policy | Diagnosis retained. Approval blocked. | [HTML](withdrawn/Approval.html) · [JSON](withdrawn/Approval.json) | [Trace](withdrawn/Trace.json) |
| [Tracking API response](rate-limit/Input.json) | HTTP 429. Check request spacing and idempotency before considering retries. | [HTML](rate-limit/Approval.html) · [JSON](rate-limit/Approval.json) | [Trace](rate-limit/Trace.json) |
| [Stale ETA without upstream receipt](../../demo_intake24/missing-receipt/bundle.json) | Failure confirmed. Retrieve the referenced operation and attempt before assigning a cause. | [HTML](missing/Approval.html) · [JSON](missing/Approval.json) | [Trace](missing/Trace.json) |
| [Metric spike](../../upload_examples/metric.csv) | Latest reading 61 against a median of 21. Execution evidence missing. | [HTML](metric/Approval.html) · [JSON](metric/Approval.json) | [Trace](metric/Trace.json) |
| [Healthy parcel insert](../../demo_live24.py) | SQLite accepted the row. The alert cleared. | [HTML](healthy/Approval.html) · [JSON](healthy/Approval.json) | [Trace](healthy/Trace.json) |
| [Rejected scan](foreign-key/Input.json) | SQLite rejected a foreign key. The report requests more evidence before any repair. | [HTML](foreign-key/Approval.html) · [JSON](foreign-key/Approval.json) | [Trace](foreign-key/Trace.json) |

**What the last example establishes.** The local SQLite producer attempted to insert a scan for a missing parcel. The first investigation recognized the failed insert but discarded the specific constraint name. After normalizing SQLite’s extended error codes, the same bytes yield `foreign_key_violation`. The failed write alone cannot tell the investigator why the parent row was absent. The [regression tests](../../tests/test_native_constraints.py) use an in-memory database to check foreign keys, uniqueness, primary keys and nullability. Unspecified or conflicting codes still leave the cause open.

## Reproduce the checks

Run from the repository root. The first command checks the saved exports and input hashes with Python 3.12. The second re-evaluates every approval gate with native Lean 4.37.1, without model inference.

~~~sh
python examples/operations/replay.py
python examples/operations/replay.py --lean
~~~

For new captures, follow the [local setup guide](../../START_STUDIO.md) and use the project's Python environment. Pick an unused output directory. The first command runs Dory on both warehouse revisions. The second runs the same exercises in evidence-only mode.

~~~sh
python examples/operations/replay.py --dory --out replay-with-model
python examples/operations/replay.py --out replay-evidence-only
~~~

The [replay script](replay.py) runs the same Studio session and export functions used by the app. It produces local HTTP and SQLite events before uploading their records. The demonstration endpoint deliberately returns 200 then 429. The other producers use temporary databases. Each new capture has its own timestamps, revision IDs and hashes. No input files are modified.

The two warehouse reviews used Dory 2.0 4B on CPU, two threads and zero GPU layers. They consumed 484 and 429 tokens respectively. The remaining five runs used evidence-only mode. The seven reports recorded 22 investigation tool calls, zero cloud calls and zero changes. The fixture's HTTP requests and SQLite setup run outside those investigation counters. See the [usage declaration](../../docs/USAGE.md) for model settings and the [Spark case](../nyc/) for a separate public-data replay.
