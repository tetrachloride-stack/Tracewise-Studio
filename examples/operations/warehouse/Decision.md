# Parcel ETA refresh · engineer review

> **Current disposition · Sent back for evidence**
>
> The simulated staging approval expired when the prior policy was withdrawn. This rehearsal did not modify a role, a job or a table.

[Initial report](Approval.json) · [Initial trace](Trace.json) · [Revised report](../withdrawn/Approval.json) · [Revised trace](../withdrawn/Trace.json) · [Refused approvals](../checks.json)

## What failed

The dispatch ETA table was 57 minutes behind its 30-minute freshness target. The monitor pointed to a failed upstream write. BigQuery denied `bigquery.tables.updateData` after a binding was removed for the writer. An earlier write by the same identity had succeeded. The simulated dispatch dashboard consumed the stale table.

| Finding | Supporting record in the [source capture](../../../demo_intake24/pipeline-permission/bundle.json) |
| --- | --- |
| The previous role granted only the required permission | `eta-prior-policy`, withdrawn from the second review |
| The same writer had succeeded | `eta-prior-success` |
| Revision `f8c42e1` removed the binding | `eta-policy-change` |
| The affected operation failed its permission check | `eta-write-denied` |
| The downstream freshness check was blocked | `eta-sla-breach` |

The diagnosis has **medium confidence**. The freshness assessment in `workflow23.impact` reports **medium** severity for the supplied SLA and lag. The separate top-level severity is unknown. The capture cannot establish lost shipments, affected volume or financial impact.

## What should change

Ask the access owner to verify the previous role inventory before considering restoration for the masked writer `service-account-3cdcb20b0311`. The only candidate that passed the original policy check was the recorded binding on `projects/dispatch-demo/datasets/ops/tables/parcel_eta`. The target configuration was `infra/dispatch/eta_table_iam.tf` in the fictional dispatch repository.

| Option | Consequence | Review outcome |
| --- | --- | --- |
| Hold access unchanged | The partition may remain stale while the owner verifies policy. | Current recommendation |
| Restore the exact table binding | Expected to satisfy the denied check. Does not establish that the whole job will succeed. | Requires the withdrawn record |
| Grant a project-wide role | Extends access beyond the affected resource. | Rejected in both reviews |

**Risk.** The owner may have removed access intentionally. Restoring a role without checking current authorization could reverse that decision.

**Validation.** An authorized operator would first verify the role inventory and the permission for the same identity and table, then check the affected run and confirm that the dashboard meets its freshness target again.

**Rollback.** If the scope expands or recovery fails, the operator would revert only the reviewed binding change and verify the prior access state.

## Decision history

The initial staging decision and later send-back were scripted. The first decision remains visible in history. The [second report](../withdrawn/Approval.json) has a different revision. Both the previous approval and a new approval attempt without the policy were refused. Retrieving the prior policy and confirming its scope would allow a new review.

This page summarizes the exported records for GitHub readers. The application also produced the original [HTML approval package](Approval.html) and [revised HTML package](../withdrawn/Approval.html).
