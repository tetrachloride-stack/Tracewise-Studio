# Tracewise Studio

**A read-only incident investigator for data platforms.** Tracewise starts with one abnormal signal, follows the failed operation across dependencies, and gives an engineer a cited diagnosis and a proposed response. When the evidence runs out, it names the missing record and keeps approval locked.

[**Run Studio**](#run-studio) · [**Engineer review**](examples/operations/warehouse/Decision.md) · [**Four-page design**](docs/Tracewise_Design.pdf) · [**Approval packages and traces**](examples/README.md) · [**Demo video**](demo/Tracewise_Studio_2.6_NYC_Taxi_Demo.mp4) · [**Usage declaration**](docs/USAGE.md)

[![A parcel ETA alert leads to a denied warehouse write. Removing the prior policy blocks approval while preserving the diagnosis.](docs/parcel-eta.svg)](examples/operations/README.md)

## Follow a parcel ETA alert

Dispatch planners are looking at old delivery estimates. The warehouse has **denied the writer permission** to update the table. Retrying with the same permissions leaves the problem in place.

In this simulated BigQuery investigation, Tracewise reads the alert, follows the upstream operation ID, checks its execution record and retrieves the relevant access change. An earlier successful write rules out the theory that the writer never had access. The investigator compares holding the change, restoring one table binding and granting a project-wide role.

| What the engineer can verify | With the prior policy | After withdrawing it |
| --- | --- | --- |
| Immediate failure | Write denied | Write denied |
| Dory’s independently selected source | `eta-policy-change` | `eta-policy-change` |
| Exact binding restoration | Eligible for review | Blocked |
| Wider project access | Rejected | Rejected |
| Scripted reviewer decision | Approve for staging | Send back for evidence |
| Inspect the actual exports | [Package](examples/operations/warehouse/Approval.json) · [Trace](examples/operations/warehouse/Trace.json) | [Package](examples/operations/withdrawn/Approval.json) · [Trace](examples/operations/withdrawn/Trace.json) |

**Why the decision changes.** The denial establishes what failed. Restoring access also requires proof of the previous permission scope. When the policy record disappears, Tracewise rejects the old approval and asks for evidence. The [recorded refusal checks](examples/operations/checks.json) show both attempts. No access was changed.

## What the agent investigates

Each of the nine challenge families has a [runnable logistics example](examples/domains/README.md). Every example includes its input, JSON and HTML reports, and a trace of the records the agent actually read.

| Failure family | Investigation example | What the evidence supports |
| --- | --- | --- |
| Data pipeline | [Blocked sort plan](examples/domains/pipeline/Trace.json) | An upstream scan task timed out. Its underlying delay remains open. |
| Schema or contract | [Rejected arrival time](examples/domains/schema/Approval.json) | A string conflicts with the timestamp contract. A scoped mapping is ready for review. |
| SQL or transformation | [Stale trailer assignments](examples/domains/sql/Trace.json) | A deadlock aborted the transaction. The other transaction is unknown. |
| GCP service | [Delayed hub totals](examples/domains/cloud/Trace.json) | A BigQuery client reported a quota failure. Regional health is undetermined. |
| Identity and access | [Manifest unavailable](examples/domains/access/Trace.json) | The request was denied. The previous policy is missing. |
| Infrastructure | [Sort index stopped](examples/domains/config/Trace.json) | The database ran out of storage during a write. |
| API or dependency | [Transit estimates unavailable](examples/domains/api/Trace.json) | This attempt received HTTP 429. An earlier 503 belongs to another attempt. |
| Source data quality | [Handover import rejected](examples/domains/quality/Trace.json) | A duplicate key failed the import. A later report arrived after the investigation cutoff. |
| Framework or application | [Label archive failed](examples/domains/code/Trace.json) | A Python call used an unsupported argument. The deployed library version is missing. |

These nine **synthetic examples** exercise specific behaviors. They do not measure accuracy on hidden incidents. The engine also accepts captured BigQuery jobs, GitHub Actions jobs and OpenTelemetry traces. [See how intake resolves a new run or rejects ambiguity.](demo_intake24/README.md)

## From one signal to a human decision

1. **Detect.** Match the component, run, attempt and operation. Check whether it failed, succeeded or lacks a terminal outcome. A freshness breach can remain open even if the job succeeded. For a metric series, a robust baseline flags deviations without assigning a cause.
2. **Investigate.** Follow explicit blocker links. Read diagnostics and earlier changes in scope. Store the source timeline separately from the order in which tools retrieved records. Exclude unrelated retries and evidence observed after the cutoff.
3. **Diagnose.** Rank competing hypotheses and cite a source for each supported claim. Dory 2.0 4B can review the candidates with the engine’s scores and answer hidden. It returns a candidate ID and a source ID or abstains. The report separates the failure mechanism, confidence and business impact.
4. **Recommend.** Compare the change scope, risks, expected impact, validation and rollback. Two plan types can reach approval in this release — a contract-backed schema mapping and restoration of a verified permission binding. Other cases receive investigation guidance.
5. **Review.** Lean 4.37.1 checks the encoded policy, citation membership and review conditions. The engineer approves, rejects or sends back a specific revision. Studio records the decision and has no repair executor.

[Architecture and source map](docs/ARCHITECTURE.md) · [Lean policy](proof/StudioGate25.lean) · [Repair comparison](tracewise/repair24.py) · [Test results](validation/studio26/RESULTS.md)

## Run Studio

Use Python 3.12 on x86-64 Linux or Windows. Install Git, CMake and a C++ toolchain. See the [setup guide](START_STUDIO.md) for platform packages and the Windows launcher.

~~~sh
python start_local.py --install
~~~

The launcher installs NumPy and native Lean, builds a CPU inference server, verifies the 2.69 GB Dory download and opens Studio on loopback. For later starts, run `python start_local.py`. To skip model installation and inference, use `python start_local.py --install --evidence-only`. Lean remains enabled.

[![Studio home with Upload data, a live parcel ingestion scenario, warehouse permissions and a healthy control](validation/studio26/home.png)](UPLOAD.md)

### Try three decisions

- **Warehouse permissions** → **Compare repairs** → **Withdraw policy evidence**. Open **Approval** to see why it is blocked. Restore the policy to create a fresh revision.
- **Parcel ETA ingestion** and **Healthy control** run a real local SQLite producer. Compare a rejected row with a successful write. The investigator has read-only access to the resulting observations.
- **Upload data** → choose [an API incident](examples/domains/api/input.json) or [a metric spike](upload_examples/metric.csv). Inspect which evidence is missing. Try [your own capture](UPLOAD.md) with sensitive data removed.

Use this local release for uploads, CPU Dory and native Lean. The older hosted preview offers preset scenarios only.

## What ran and what remains unproven

| Evidence | What happened |
| --- | --- |
| [Local service exercises](examples/operations/README.md) | A loopback endpoint returned HTTP 429. SQLite produced a rejected foreign key and a separate healthy write. The healthy control cleared. A metric spike alone left the cause unresolved. |
| [Public-data Spark replay](examples/nyc/README.md) | A real Spark 3.5.7 reader failed across two NYC taxi files. A separate dry run on the affected column retained **5,980,721 rows**, with zero new nulls and the same passenger total. The upload used structured evidence. |
| [Approval policy tests](tests/test_studio_gate25.py) | The native gate was exercised on 1,024 combinations of flags and citation choices. These are policy inputs, separate from incident examples. |
| [Browser validation](validation/studio26/RESULTS.md) | Chromium exercised uploads, diagnosis, human review, export and session history with local CPU inference. No live FedEx or Google Cloud environment was accessed. |

The [1:55 recording](demo/Tracewise_Studio_2.6_NYC_Taxi_Demo.mp4) shows the public-data upload through a scripted staging decision. [English captions](examples/nyc/English.srt) are included. Download the MP4 if GitHub cannot preview it.

## Verify the submission

With Python 3.12, run this from the repository root. It checks all 17 saved review snapshots, their linked traces and usage totals without downloading a model.

~~~sh
python validation/verify_release.py
~~~

With [Lean configured](START_STUDIO.md), add `--lean` to rerun policy checks and the nine structured examples. For the full test suite, follow the [validation guide](validation/studio26/RESULTS.md).

| IITM FedEx SMART Center deliverable | Open here |
| --- | --- |
| Source and README | [Studio entry point](studio.py) · [Investigation engine](tracewise/workflow23.py) · [One-command setup](START_STUDIO.md) |
| System design | [Four-page PDF](docs/Tracewise_Design.pdf) |
| Approval packages | [All reports](examples/README.md) · [Sample JSON](examples/operations/warehouse/Approval.json) · [Sample HTML](examples/operations/warehouse/Approval.html) |
| Reasoning traces | [All traces](examples/README.md) · [Warehouse trace](examples/operations/warehouse/Trace.json) |
| Live demonstration | [Run locally](START_STUDIO.md) · [Recorded walkthrough](demo/Tracewise_Studio_2.6_NYC_Taxi_Demo.mp4) |
| Usage declaration | [Versions, prompts, seeds, tokens, tools and services](docs/USAGE.md) · [Third-party notices](NOTICES.md) |

Keep Studio on a trusted, single-user machine. Masking has limits. Remove secrets and personal data before upload. Export the reports you need before stopping the session.
