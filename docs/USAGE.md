# Usage declaration

**Scope.** This declaration covers the [17 review snapshots](../examples/README.md) shipped with Tracewise Studio 2.6.0, engine 2.4.7. The warehouse alert was investigated twice with different evidence. Each revision is counted once. The totals exclude development, tests, demo production and setup. Replaying a case generates a new usage record.

## Measured investigation totals

| Included runs | Snapshots | Tool calls | Inferences | Input tokens | Output tokens | Total tokens |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Warehouse denial](../examples/operations/warehouse/Approval.json) | 1 | 4 | 1 | 469 | 15 | 484 |
| [After policy withdrawal](../examples/operations/withdrawn/Approval.json) | 1 | 4 | 1 | 414 | 15 | 429 |
| [Other operating scenarios](../examples/operations/README.md) | 5 | 14 | 0 | 0 | 0 | 0 |
| [Nine synthetic logistics inputs](../examples/domains/README.md) | 9 | 28 | 0 | 0 | 0 | 0 |
| [Public-data Spark replay](../examples/nyc/Approval.json) | 1 | 3 | 1 | 423 | 22 | 445 |
| **Total** | **17** | **53** | **3** | **1,306** | **52** | **1,358** |

- **Tools** counts `usage.tool_calls` for each report. A tool may retrieve multiple records or revisit a record. `main_calls` is an internal counter and is not added again. The three Dory inferences also generated three token-count requests, for six local model HTTP requests.
- **External investigation services** were zero. No cloud API or hosted inference service was contacted during these investigations. There were no GPU layers, Qwen calls or applied changes.
- **Accounting check.** Run `python validation/verify_release.py` from the root to recompute the totals from the saved JSON and compare the corresponding traces. The [validation suite](../validation/studio26/RESULTS.md) has its own separate browser measurements.

## Model and configuration

| Setting | Value for the three model-assisted snapshots |
| --- | --- |
| Model | NVIDIA Nemotron Labs Dory 2.0 4B, Q4_K_M GGUF from `ai-laboratories/Dory2.0-4B-GGUF` |
| Model revision | `9986f32e06d8a681d2ae16dd700e5a9b1ed42bf7` |
| Inference server | `shan18/llama.cpp` at `c7a2009584dce855eb7dece379010e89f1ceb521` |
| Runtime | CPU only, two inference threads, two latent loops, 1,536 context tokens, zero GPU layers |
| Review | `studio-review-1`, seed 7, temperature 0, maximum 36 generated tokens, constrained JSON, thinking disabled |
| Formal checker | Native Lean 4.37.1. Each report records its policy source digest and package digest in `studio_gate`. |
| Environment | Python 3.12 on Linux x86-64. See [runtime pins and hashes](../DORY_SETUP.md) and [dependencies](../requirements.txt). |

The [review prompt and output schema](../tracewise/dory_review25.py) show Dory candidate names and chronologically ordered evidence. They hide the engine’s scores, ranking and selected answer. The system instruction treats record contents as untrusted data, requires direct citation, and directs the model to return `NONE` for both IDs when evidence is ambiguous or insufficient. The host checks the returned IDs against the offered alternatives and actual records. A separate [provisional evidence selector](../tracewise/dory_evidence.py) is available for unresolved cases. It did not generate any of the three measured selections.

| Run | Dory selection | Cited record | Model time |
| --- | --- | --- | ---: |
| [Warehouse trace](../examples/operations/warehouse/Trace.json) | H1 / R3 | `eta-policy-change` | 86.441 s |
| [Withdrawn trace](../examples/operations/withdrawn/Trace.json) | H1 / R2 | `eta-policy-change` | 64.306 s |
| [Spark trace](../examples/nyc/Trace.json) | H3 / R3 | `spark-failure` | 88.481 s |

The R labels are local to each request. Removing the prior policy renumbered the same binding change from R3 to R2. Its source ID stayed the same. See `dory_review.prompt_sha256` for the exact prompt fingerprints and `usage` for the executable and model digests. CPU latency varies. The Spark recording condenses the wait.

## Data and services outside the investigator

- First installation retrieves software and model files from Python package infrastructure, GitHub and Hugging Face. These transfers happen during setup.
- The warehouse and nine domain cases use synthetic records. The controlled HTTP and SQLite exercises use disposable producers. Their fixture requests and inserts are separate from Tracewise’s tool calls. The investigator never edits the source under review.
- The Spark example uses public January and February 2023 NYC TLC data. [The replay notes](../examples/nyc/README.md) describe the local reader, structured evidence adapter and independent dry run. No FedEx or production GCP data was used.
- Chromium automation exercised the UI. Recorded decisions were scripted for demonstration. Synthetic narration used Kokoro v1.0. See [third-party notices](../NOTICES.md) for sources and attribution.
- The older hosted preview runs preset scenarios. The measured Dory and Lean work here used the local Studio release. For any new case, inspect **Run details** and export its JSON before making a usage claim.
