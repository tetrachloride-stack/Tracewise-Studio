# Model, tools and external services

This declaration covers the **recorded NYC taxi investigation** in Studio 2.6.0, engine 2.4.7. Every new report records its own usage. See the `usage`, `dory_review` and `studio_receipt` objects in [Approval.json](../examples/nyc/Approval.json) and the [browser capture](../examples/nyc/browser.json).

## What ran

| Item | Recorded value |
| --- | --- |
| Investigation input | Three admitted records from one local upload. Two Parquet headers and the native Spark error. |
| Model | NVIDIA Nemotron Labs Dory 2.0 4B, Q4_K_M GGUF, two latent loops |
| Server | CPU-only Dory fork of llama.cpp, two inference threads, 1,536 context tokens, zero GPU layers |
| Review request | `studio-review-1`, seed 7, temperature 0, maximum 36 generated tokens, constrained JSON, thinking disabled |
| Model usage | 423 input + 22 output = **445 tokens** across **one inference** |
| Requests | **Two** local model requests, one for token counting and one for inference |
| Engine counters | **Three** tool calls. The separate `main_calls` counter reports six internal calls. No Qwen, next-read or withdrawal calls during this run. |
| External services during investigation | **None**. No remote inference, cloud API calls or changes applied. |
| Checker | Native Lean 4.37.1. The proof source and package fingerprints are recorded in `studio_gate`. |
| Timing | 88.481 s in model review. The browser measured approximately 102.2 s for the investigation. The video shortens the wait. |

These counters cover the main investigation. The Spark reproduction, data-quality dry run, evidence withdrawal test, application startup and video production are separate operations. The earlier hosted preview does not perform native Lean checks or run Dory.

## What the model received

[The review prompt and schema](../tracewise/dory_review25.py) give the model candidate names and a time-ordered set of admitted records. They omit the engine's scores, ordering and answer. The system instruction directs the model to treat all record text as untrusted, cite direct support, and return `NONE` when evidence is insufficient or ambiguous. The output contains two IDs. The host checks those IDs and the citation before review.

In the replay, `H3` selected the schema mismatch and `R3` identified `spark-failure`. The prompt SHA-256 was `b75249dc473d7efdc8a443f73eceecc6d058a52cea8e6f0d92cf67dc006e64e7`. The [separate provisional selector](../tracewise/dory_evidence.py) can assist unresolved cases. It did not generate this decision.

See [runtime pins](../DORY_SETUP.md) for model and server revisions. The [recorded health check](../examples/nyc/health.json) confirms the app, checker and CPU mode. For a new run, open **Run details** and export the JSON to inspect exact usage. A model skip, an abstention and an accepted citation are distinct outcomes.

## Data, build and recording

- The installer retrieves dependencies from Python package infrastructure, GitHub and Hugging Face. These setup downloads are separate from investigation traffic.
- The example uses January and February 2023 NYC TLC yellow taxi Parquet files. [The replay notes](../examples/nyc/README.md) explain the external dataset, published failure, local reader, evidence adapter and dry run. No credentials for a production platform were used.
- The recording uses local Chromium, automated review clicks and synthetic narration. A person must review any real proposal. No action executor is included in the Studio approval flow.
- The source includes earlier research modules and versioned filenames. Use the Studio health response for the app version and the JSON `release` field for the engine version. The legacy package marker is retained for reproducibility.
