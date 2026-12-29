# How one alert becomes a decision

This is a guide to the running code. The [four-page design document](Tracewise_Design.pdf) covers the design decisions and evidence boundaries. The [example index](../examples/README.md) contains the corresponding artifacts.

## Where the evidence comes from

| Entry point | What Tracewise reads | Limitation |
| --- | --- | --- |
| [Local producer](../demo_live24.py) | One signal, the matching SQLite outcome and its contract over loopback | A disposable producer performs the operation. The investigator reads bounded views. |
| [File and paste](../tracewise/upload26.py) | Structured event records, captured incidents, a metric series or text | One UTF-8 upload up to 1 MiB and 256 records. Text alone cannot prove that the target failed. |
| [Provider exports](../tracewise/intake24.py) | BigQuery job metadata, a GitHub Actions job or an OpenTelemetry trace | The capture must match the alert’s provider identity and time window. Missing records stay missing. |
| [Explicit BigQuery CLI mode](../tracewise/bigquery.py) | One Jobs GET for a named project, location and job using operator-supplied read access | The transport is tested with a mocked transport in unit tests. The submitted examples use offline captures. Uploading a file cannot enable this mode. |

The input boundary screens instruction-like payloads and redacts recognized secret and identity patterns. Treat the input and every export as sensitive. The investigator cannot verify that a supplied capture is authentic or complete. No model has a shell, repository write access or an infrastructure action tool.

## How the investigation branches

The Python workflow chooses the next read from the observed result. No human chooses which upstream record to inspect in the [parcel ETA replay](../examples/operations/warehouse/Trace.json).

| Order | Read and decision | Parcel evidence |
| --- | --- | --- |
| 1 | Match the alert to the affected attempt. A successful target can clear the alert if no business breach remains. | `eta-sla-breach` points to a blocked write. |
| 2 | Follow a blocker only when there is a matching operation and dependency. If the link cannot be resolved, request the missing record. | `eta-write-denied` identifies the rejected permission. |
| 3 | Check whether the failed operation reports a specific mechanism or merely a terminal state. | The terminal diagnostic confirms a denied warehouse write. |
| 4 | Inspect earlier changes for the same scope. Compare the action, account, permission and resource against the prior state. | `eta-policy-change`, `eta-prior-policy` and `eta-prior-success` explain why a narrow restoration can be evaluated. |

The four reads return five unique records. The denial is used twice. `Trace.json → steps` preserves the retrieval order. `investigation25.timeline` orders the same evidence by event time. A candidate can be cited only if its record was actually read and the event time is no later than observation time, which must be no later than the decision cutoff.

Compare [the complete trace](../examples/operations/warehouse/Trace.json) with [the missing upstream trace](../examples/operations/missing/Trace.json). The second investigation can establish an incident, but cannot name the failed dependency’s internal cause.

## What the model can change

[Signal checks](../tracewise/upload_metric26.py) and [operation matching](../tracewise/scope_pipeline22.py) establish an outcome independently of the model. [Candidate ranking](../tracewise/semantic22.py) considers competing explanations. For the verified ranking, an admissible leader needs at least six points and a lead of two over any runner-up. The score expresses relative evidence strength on an integer scale. A confirmed failure can outlive an inconclusive diagnosis.

[The Dory reviewer](../tracewise/dory_review25.py) receives a bounded set of candidate names and source excerpts. It does not see the engine’s winner or scores. The model can select a hypothesis with one supporting record or abstain. The host verifies its choice against the original candidates, prompt and records. An unsupported claim blocks approval. An abstention contributes no support. A separate [provisional evidence selector](../tracewise/dory_evidence.py) can point to a source statement when an investigation remains open. A lead cannot promote itself to a verified repair.

## What the engineer controls

[Repair comparison](../tracewise/repair24.py) considers the expected effect, permission delta, risk, validation and rollback. In the warehouse example the predicted effect is limited to the specific permission check. A real operator would still need to validate the refreshed partition and downstream freshness. The agent never runs that change.

| Boundary | What it checks |
| --- | --- |
| [Outcome](../proof/Outcome23.lean) and [ranking](../proof/Semantic22.lean) | Whether the supplied outcome flags and admissible candidates satisfy the selection rules |
| [Repair comparison](../proof/RepairComparison24.lean) | Whether the exact former binding is the eligible choice, given the required facts |
| [Python host](../tracewise/studio_gate25.py) | Source identity, read membership, timestamps, model response binding, proof versions and the report digest |
| [Studio policy](../proof/StudioGate25.lean) | Encoded proof, proposal, read-only, citation, current-revision and human-decision conditions |
| [Studio session](../studio.py) | The browser submits a decision against a server-owned revision. A stale or duplicate decision fails. Removing evidence creates a new revision. |

Lean checks the formal conditions on values supplied by the host. It cannot certify the meaning of an arbitrary log, the correctness of a model’s judgment or whether a future repair will succeed.

## Extending coverage

A new data source needs a capture adapter that preserves identity, observation time and the provider’s terminal status. A new mechanism needs an explicit diagnostic, counterexamples for conflicting observations and a [playbook](../tracewise/playbooks.py) explaining the next useful evidence. A new approval type also needs its own typed prerequisites, scope checks, failure tests and policy review.

Two examples of this separation are [native BigQuery quota handling](../tests/test_intake24.py) and [SQLite constraint names](../tests/test_native_constraints.py). Both improve the immediate diagnosis while leaving changes ineligible. An unsupported failure can still be reported as a failed operation with a request for missing evidence.

For a quick source review, start with [the investigation loop](../tracewise/workflow23.py), [the displayed hypotheses](../tracewise/investigation25.py), [the export renderer](../tracewise/deliver24.py) and [the proof boundary tests](../tests/test_studio_gate25.py).
