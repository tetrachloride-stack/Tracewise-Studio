# Approval packages and investigation traces

Start with the [engineer’s review](operations/warehouse/Decision.md) and the first two rows. They show the same incident before and after one policy record was removed. The final column links the actual sequence of evidence requests, the records they returned, competing hypotheses and the review history.

**17 snapshots** include two revisions of one incident, controls and teaching examples. Every row has a JSON package, a human-readable HTML report and a JSON reasoning trace. A package can document a blocked or inconclusive outcome. Only the two scripted staging approvals record an approval decision. Neither applied a change.

## Operating scenarios

| Signal | Source and outcome | Approval package | Reasoning trace |
| --- | --- | --- | --- |
| Stale parcel ETAs | Simulated warehouse denial. Review one table binding. | [JSON](operations/warehouse/Approval.json) · [HTML](operations/warehouse/Approval.html) | [Trace](operations/warehouse/Trace.json) |
| Prior policy withdrawn | Same denial. Earlier approval expires. Request evidence. | [JSON](operations/withdrawn/Approval.json) · [HTML](operations/withdrawn/Approval.html) | [Trace](operations/withdrawn/Trace.json) |
| Missing upstream record | Simulated blocked refresh. Cause remains open. | [JSON](operations/missing/Approval.json) · [HTML](operations/missing/Approval.html) | [Trace](operations/missing/Trace.json) |
| Tracking API | Controlled local HTTP 429. Review retry conditions. | [JSON](operations/rate-limit/Approval.json) · [HTML](operations/rate-limit/Approval.html) | [Trace](operations/rate-limit/Trace.json) |
| Rejected scan | Local SQLite foreign key violation. Check upstream integrity. | [JSON](operations/foreign-key/Approval.json) · [HTML](operations/foreign-key/Approval.html) | [Trace](operations/foreign-key/Trace.json) |
| Healthy insert | Local SQLite success. False alarm. | [JSON](operations/healthy/Approval.json) · [HTML](operations/healthy/Approval.html) | [Trace](operations/healthy/Trace.json) |
| Metric spike | Synthetic time series. Execution evidence missing. | [JSON](operations/metric/Approval.json) · [HTML](operations/metric/Approval.html) | [Trace](operations/metric/Trace.json) |
| Spark reader failure | Public NYC taxi records. Two months disagree on column type. | [JSON](nyc/Approval.json) · [HTML](nyc/Approval.html) | [Trace](nyc/Trace.json) |

[Run the local exercises](operations/README.md) · [Reproduce the Spark failure](nyc/README.md) · [Inspect approval refusals](operations/checks.json)

## Nine synthetic challenge examples

| Family | Upload | Approval package | Reasoning trace |
| --- | --- | --- | --- |
| Pipeline | [Blocked sort](domains/pipeline/input.json) | [JSON](domains/pipeline/Approval.json) · [HTML](domains/pipeline/Approval.html) | [Trace](domains/pipeline/Trace.json) |
| Schema | [Arrival field type](domains/schema/input.json) | [JSON](domains/schema/Approval.json) · [HTML](domains/schema/Approval.html) | [Trace](domains/schema/Trace.json) |
| SQL | [Deadlock](domains/sql/input.json) | [JSON](domains/sql/Approval.json) · [HTML](domains/sql/Approval.html) | [Trace](domains/sql/Trace.json) |
| Cloud | [BigQuery quota](domains/cloud/input.json) | [JSON](domains/cloud/Approval.json) · [HTML](domains/cloud/Approval.html) | [Trace](domains/cloud/Trace.json) |
| Identity and access | [Manifest denial](domains/access/input.json) | [JSON](domains/access/Approval.json) · [HTML](domains/access/Approval.html) | [Trace](domains/access/Trace.json) |
| Infrastructure | [Disk full](domains/config/input.json) | [JSON](domains/config/Approval.json) · [HTML](domains/config/Approval.html) | [Trace](domains/config/Trace.json) |
| API | [Rate limiting](domains/api/input.json) | [JSON](domains/api/Approval.json) · [HTML](domains/api/Approval.html) | [Trace](domains/api/Trace.json) |
| Data quality | [Duplicate key](domains/quality/input.json) | [JSON](domains/quality/Approval.json) · [HTML](domains/quality/Approval.html) | [Trace](domains/quality/Trace.json) |
| Application | [Unexpected argument](domains/code/input.json) | [JSON](domains/code/Approval.json) · [HTML](domains/code/Approval.html) | [Trace](domains/code/Trace.json) |

[Replay all nine](domains/README.md) · [Model and tool accounting](../docs/USAGE.md) · [Check the release offline](../validation/verify_release.py)

## How to inspect a decision

Download an HTML file and open it locally. GitHub shows the HTML source. The JSON package includes the proposed response, risk, impact, validation and rollback when available. Compare `studio_gate.eligible` with the current revision in `review.decisions`. A historical approval can remain visible after a later revision makes the plan ineligible.

Use `steps[].records` and `retrieved[].id` in the trace to follow the citations. Check `causal_chain` for the sequence of failures and `investigation25.timeline` for timestamps. An absent cause is intentional when the supplied records cannot identify the failing mechanism. No example establishes the accuracy of the system on unseen incidents.
