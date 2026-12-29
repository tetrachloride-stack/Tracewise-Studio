# Tracewise Studio 2.6.0 validation

Tested on Linux x86-64 with a local Chromium browser, the CPU Dory 2.0 4B runtime and Lean 4.37.1. [Health check](health.json) · [Upload guide](../../UPLOAD.md) · [Home screen](home.png) · [Upload dialog](dialog.png).

| Check | Passed | Coverage |
|---|---:|---|
| [Python regression suite](tests.txt) | 141 | Evidence scope, diagnosis, native failure codes, upload handling, repair comparison and formal policy checks |
| [Upload API](api.json) | 36 | Loopback requests, input limits, malformed files, evidence, export and removal |
| [Demo API](demo.json) | 20 | Live local SQLite, healthy signal, simulated IAM, review and evidence withdrawal |
| [Chromium](browser.json) | 74 | File selection, drag and drop, paste, diagnosis, approval, downloads, five viewport widths and session history |

These are functional checks. They do not measure accuracy on independent incidents. The API tests use native Lean with inference disabled. Chromium uses live CPU inference where applicable.

## Checks reviewers can repeat

- **Nine failure families.** [Replay the nine logistics inputs](../../examples/domains/README.md). Each has an input, two report formats and the reasoning trace. The examples use structured, synthetic evidence. One includes the contract needed for an eligible plan.
- **Evidence withdrawal.** [Compare two warehouse revisions](../../examples/operations/README.md). Dory keeps its selected explanation while the Lean policy blocks approval of the revised plan. The [refusal log](../../examples/operations/checks.json) shows that the old revision is also rejected.
- **Native failure codes.** The [BigQuery tests](../../tests/test_intake24.py) distinguish a terminal quota failure from throttling, unknown reasons and warnings on a successful job. The [SQLite tests](../../tests/test_native_constraints.py) exercise four actual constraint failures, plus unknown and conflicting error codes.
- **Policy checks.** [This test](../../tests/test_studio_gate25.py) enumerates 256 combinations of eight flags with four citation and choice variants, giving 1,024 policy inputs within one regression test. These are included in the test coverage above.
- **Public data.** [The Spark replay](../../examples/nyc/README.md) includes the original exception, a checked input adapter, an independent dry run and a failed approval after evidence removal.

## What happened in the browser

- **Incident JSON.** The script changed the synthetic sample's component, run ID and column before uploading. The diagnosis identified the new column. Dory returned an evidence-linked hypothesis. Lean checked eligibility and the browser exercised the human approval button. The resulting JSON, HTML and trace carried the input digest and decision. The report survived reload. No change was applied.
- **Dragged metric CSV.** The last value was outside the baseline. With only a time series the agent could not establish the execution outcome. Approval stayed locked.
- **Pasted log.** The agent withheld sensitive test strings, reported the missing evidence and withheld approval. The script removed this case from the session.
- The page made no external requests during the test. The browser test uses synthetic data and intercepts attempted external requests. No live cloud system was investigated. The machine used preinstalled runtime files. A clean Windows install was not tested.

## Repeat the checks

Use the [setup guide](../../START_STUDIO.md) first. Run the following from the extracted project root in an environment with the dependencies and Lean available.

~~~sh
python -B validation/verify_release.py --lean
python -B -m unittest discover -s tests -v
python -B validation/verify_upload_api.py
python -B validation/verify_studio.py
~~~

For the automated browser rehearsal, use a fresh local session with a working CPU model. The test creates synthetic investigations and records a review decision. Start Studio with `python start_local.py --port 8766 --no-browser`. In a second terminal with Python Playwright installed, substitute your Chromium executable path.

~~~sh
python -B validation/verify_upload_browser.py --port 8766 --chrome PATH_TO_CHROMIUM
~~~

The [browser receipts](browser.json) include elapsed times, measured token counts, model revision, tool calls and GPU layer counts. Hardware and runtime settings affect latency.
