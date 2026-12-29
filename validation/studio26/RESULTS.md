# Studio 2.6.0 • Upload validation

Tested on Linux x86-64 with a local Chromium browser, the CPU Dory 2.0 4B runtime and Lean 4.37.1. [Health check](health.json) · [Upload guide](../../UPLOAD.md) · [Home screen](home.png) · [Upload dialog](dialog.png).

| Check | Passed | Coverage |
|---|---:|---|
| [Python regression suite](tests.txt) | 137 | Existing engine and 13 upload tests |
| [Upload API](api.json) | 36 | Loopback requests, input limits, malformed files, evidence, export and removal |
| [Demo API](demo.json) | 20 | Live local SQLite, healthy signal, simulated IAM, review and evidence withdrawal |
| [Chromium](browser.json) | 74 | File selection, drag and drop, paste, diagnosis, approval, downloads, five viewport widths and session history |

The counts refer to tests and assertions. They do not measure accuracy on independent real incidents. The upload subset and upload API were rerun after a change that keeps a CSV cutoff note out of the missing evidence list. The API suites use native Lean with inference disabled. The browser tests use live CPU inference where applicable.

## What happened in the browser

- **Incident JSON.** The script changed the synthetic sample's component, run ID and column before uploading. The diagnosis identified the new column. Dory returned an evidence-linked hypothesis. Lean checked eligibility and the browser exercised the human approval button. The resulting JSON, HTML and trace carried the input digest and decision. The report survived reload. No change was applied.
- **Dragged metric CSV.** The last value was outside the baseline. With only a time series the agent could not establish the execution outcome. Approval stayed locked.
- **Pasted log.** The agent withheld sensitive test strings, reported the missing evidence and withheld approval. The script removed this case from the session.
- The page made no external requests during the test. The browser test uses synthetic data and intercepts attempted external requests. No live cloud system was investigated. The machine used preinstalled runtime files. A clean Windows install was not tested. The original 2.5 video predates the upload feature.

## Repeat the checks

Use the [setup guide](../../START_STUDIO.md) first. Run the following from the extracted project root in an environment with the dependencies and Lean available.

~~~sh
python -B -m unittest discover -s tests -v
python -B validation/verify_upload_api.py
python -B validation/verify_studio.py
~~~

For the automated browser rehearsal, use a fresh local session with a working CPU model. The test creates synthetic investigations and records a review decision. Start Studio with `python start_local.py --port 8766 --no-browser`. In a second terminal with Python Playwright installed, substitute your Chromium executable path.

~~~sh
python -B validation/verify_upload_browser.py --port 8766 --chrome PATH_TO_CHROMIUM
~~~

The [browser receipts](browser.json) include elapsed times, measured token counts, model revision, tool calls and GPU layer counts. Hardware and runtime settings affect latency.
