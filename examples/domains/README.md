# Nine logistics incidents

Start with a blocked sort plan, a failed warehouse write or a rejected transit request. Each row links one uploadable file to the reports Studio actually produced from it. Open the HTML locally to follow its evidence links.

These synthetic captures exercise the nine challenge families using structured source diagnostics. They illustrate how the workflow handles specific inputs. They cannot measure generalization to unseen incidents.

| Alert and input | Evidence behind the diagnosis | Review package | Investigation |
| --- | --- | --- | --- |
| [Pipeline · sort list blocked](pipeline/input.json) | A dependency points to an inbound scan task that timed out. The reason it ran long is unknown. | [JSON](pipeline/Approval.json) · [HTML](pipeline/Approval.html) | [Trace](pipeline/Trace.json) |
| [Schema · arrival projection rejected](schema/input.json) | The arrival timestamp arrived as a string. The cited contract revision makes a mapping eligible for human review. | [JSON](schema/Approval.json) · [HTML](schema/Approval.html) | [Trace](schema/Trace.json) |
| [SQL · stale trailer assignments](sql/input.json) | PostgreSQL reported a deadlock with SQLSTATE `40P01`. The competing transaction is unidentified. | [JSON](sql/Approval.json) · [HTML](sql/Approval.html) | [Trace](sql/Trace.json) |
| [GCP · hub totals delayed](cloud/input.json) | A captured BigQuery client error reports `quotaExceeded`. This does not establish a regional outage. | [JSON](cloud/Approval.json) · [HTML](cloud/Approval.html) | [Trace](cloud/Trace.json) |
| [Access · manifest unavailable](access/input.json) | gRPC status 7 confirms a denial. The capture lacks the prior policy needed to propose restoring access. | [JSON](access/Approval.json) · [HTML](access/Approval.html) | [Trace](access/Trace.json) |
| [Infrastructure · sort index stopped](config/input.json) | SQLSTATE `53100` identifies exhausted storage during the index write. | [JSON](config/Approval.json) · [HTML](config/Approval.html) | [Trace](config/Trace.json) |
| [API · transit estimates unavailable](api/input.json) | The current call returned HTTP 429. Studio excluded the 503 from the earlier attempt. | [JSON](api/Approval.json) · [HTML](api/Approval.html) | [Trace](api/Trace.json) |
| [Data quality · handover import rejected](quality/input.json) | SQLSTATE `23505` identifies a duplicate key. A separate null error was observed after the cutoff and excluded. | [JSON](quality/Approval.json) · [HTML](quality/Approval.html) | [Trace](quality/Trace.json) |
| [Application · label archive failed](code/input.json) | Python rejected an unexpected keyword argument. The deployed library version remains unknown. | [JSON](code/Approval.json) · [HTML](code/Approval.html) | [Trace](code/Trace.json) |

## Read the results

Studio marked each operation as an incident with medium confidence in the immediate failure mechanism. **One plan reached human review.** The eight other reports give investigation guidance and keep approval locked. None of these examples includes a human decision or an applied change. No SLA or business-loss measurements were supplied, so any severity labels are unverified.

Open the API and data-quality traces side by side. Compare `intake.excluded.foreign_scope` with `intake.excluded.after_cutoff`, then check which record IDs the agent actually read in `steps`. The pipeline trace adds a dependency read and shows how the failed task blocked a downstream operation.

## Reproduce the results

From the repository root, verify the saved source hashes, cross-report consistency, read references and policy source with standard Python 3.12.

~~~sh
python examples/domains/replay.py
~~~

To run the investigations again, use [the Studio setup guide](../../START_STUDIO.md). Run the following in an environment with NumPy and Lean 4.37.1 available. The script calls the [Studio upload and investigation code](../../studio.py) in evidence-only mode and checks the new results against the recorded verdict, family, mechanism, confidence, eligibility, causal chain and tool count. New revision IDs and timings can differ.

~~~sh
python examples/domains/replay.py --run
~~~

Add `--out exports/replay` to save fresh reports in a new directory. To explore one case in the browser, choose **Upload data** and select its `input.json`. Enabling Dory can add a separate review step.

The recorded runs used **28 tool calls** across the nine examples, with four for the dependency case and three each for the others. They used native Lean, zero LLM tokens and no cloud services. The BigQuery case uses an exported worker diagnostic. There was no connection to a cloud project.
