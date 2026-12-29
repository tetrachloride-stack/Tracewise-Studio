# Tracewise Studio

**An incident investigator for data platforms.** Give Tracewise one alert and its supporting records. It reconstructs the failed operation, compares explanations and prepares a repair for human review. Every diagnosis links back to retrieved evidence. Approval records a decision and never executes a change.

**[Watch the 1:55 demo](demo/Tracewise_Studio_2.6_NYC_Taxi_Demo.mp4)** · [Read the four-page design](docs/Tracewise_Design.pdf) · [Inspect a real incident](examples/nyc/) · [Review test results](validation/studio26/RESULTS.md) · [Model and tool use](docs/USAGE.md)

[![Tracewise Studio home screen with Upload data and three investigation scenarios](validation/studio26/home.png)](START_STUDIO.md)

> **IITM FedEx SMART Center Hackathon · Level 02**  
> Studio 2.6.0 runs locally with Dory 2.0 4B on CPU and Lean 4.37.1. The earlier hosted preview only has preset scenarios. Start this version to see **Upload data** and the native approval checks.

## Run Studio

Use 64-bit Python 3.12 on x86-64 Linux or Windows. Install Git, CMake and a C++ toolchain first. See the [platform prerequisites](START_STUDIO.md) for Linux packages and Windows Build Tools.

~~~sh
python start_local.py --install
~~~

The first run installs NumPy and Lean, builds a CPU-only server, verifies a 2.69 GB model download and opens a loopback address. Reopen with `python start_local.py`. To run without the model, explicitly use `python start_local.py --install --evidence-only`. Both modes require Lean.

**Short on time?** Run `python validation/verify_release.py` with Python 3.12 to verify the saved evidence, decision, exports, proof source and video without installing the model. For the recording, use **Download raw file** if GitHub does not preview the MP4. [English captions](examples/nyc/English.srt) are included.

## Three checks for reviewers

| Try this | What to inspect |
| --- | --- |
| **Upload data** → [NYC_Taxi_Incident.json](examples/nyc/NYC_Taxi_Incident.json) → **Investigate** | Follow the Spark exception from **Evidence** to **Hypotheses**. Check Dory’s citation, compare the proposed mapping with its risks, then review the decision and export it. |
| Open **Warehouse permissions** and withdraw the prior policy | A simulated BigQuery denial has several possible responses. Removing the policy evidence must lock approval. Restoring it creates a new revision. |
| Drop [metric.csv](upload_examples/metric.csv) into **Upload data**, then run **Healthy control** | The spike leaves the cause unresolved. The control has a successful operation that clears the alert. Neither offers an approved repair. |

[Upload formats and examples](UPLOAD.md) · [Runtime setup](DORY_SETUP.md) · [Source data and replay procedure](examples/nyc/README.md)

## Why the Spark job failed

The job read two months of public NYC taxi trips. January stored `passenger_count` as `DOUBLE`. February stored it as `INT64`. A local Spark 3.5.7 reader expected the first type across both files and failed on the second. The incident adapter checked the native exception against both headers before creating the structured upload.

![The engine compares three hypotheses. Dory independently cites the same Spark failure.](docs/hypotheses.png)

A separate, read-only dry run loaded the months individually, normalized the selected column and combined the projections by name. It preserved **5,980,721 rows** with **zero new nulls**. Removing the cited failure from a copy of the report blocked the previous approval. These checks cover the selected column and two months. The recorded reviewer click was scripted. No production system was accessed.

| Inspect the handoff | Artifact |
| --- | --- |
| Failed operation and supporting records | [Input](examples/nyc/NYC_Taxi_Incident.json) · [Capture](examples/nyc/capture.json) · [Contract](examples/nyc/contract.json) |
| Investigation and recommended repair | [Reasoning trace](examples/nyc/Trace.json) · [Approval JSON](examples/nyc/Approval.json) · [Human-readable report](examples/nyc/Approval.html) |
| Human decision and negative control | [Review receipt](examples/nyc/review-receipt.json) · [Evidence withdrawal](examples/nyc/countercheck.json) · [Dry run](examples/nyc/validation.json) |

Download the HTML report and open it locally. GitHub displays its source. The [NYC case folder](examples/nyc/) preserves the original evidence bundle and its checksums. Its references to the full development archive describe the original capture.

## How review works

1. **Observe and detect.** [Intake](tracewise/upload26.py) validates the capture and limits it to one investigation. The engine checks the targeted attempt, event time and observation cutoff before deciding whether the operation failed.
2. **Investigate and diagnose.** [The investigation](tracewise/investigation25.py) shows competing explanations and a source timeline. [Dory](tracewise/dory_review25.py) sees candidate names and scoped evidence with ranks hidden. It can select a candidate and citation or abstain.
3. **Recommend.** [Repair comparison](tracewise/repair24.py) assesses alternatives. Only a documented schema mapping or a narrowly scoped permission restoration can reach approval in this release. Other cases can still yield a diagnosis and a request for missing evidence.
4. **Review.** [The host](tracewise/studio_gate25.py) binds the report to its evidence and revision. [Lean](proof/StudioGate25.lean) checks the encoded approval conditions. The engineer can approve, reject or send back the plan. A source may still be incomplete or wrong. Lean cannot authenticate it.

## Reproduce the checks

With the [runtime configured](START_STUDIO.md) and `lean` on the command path, run from the repository root.

~~~sh
python validation/verify_release.py --lean
python -B -m unittest discover -s tests -v
python -B validation/verify_upload_api.py
python -B validation/verify_studio.py
~~~

The [Linux validation record](validation/studio26/RESULTS.md) covers **137 Python tests**, **36 upload API checks**, **20 demo API checks** and **74 Chromium checks**. It includes the command for live CPU browser testing. These are functional checks. They do not estimate diagnosis accuracy on unseen incidents.

## Scope and privacy

Use a trusted, single-user machine. Remove secrets and personal information before uploading. Automated masking has limits. Keep the server on loopback and export any decisions you need before stopping it. For a private review, share only sanitized reports. Keep source files, local runtime downloads and investigation history out of public repositories.

The repository contains the Studio application, retained engine modules, Lean sources, tests, selected examples and the recorded demo. Model weights and raw taxi data are downloaded separately when needed. [Credits and third-party notices](NOTICES.md) · [Rebuild the design document](docs/render_design.py)
