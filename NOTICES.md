# Credits and use

This private submission contains the Tracewise Studio source and selected demonstration material. It does not grant a general open-source license to the project's original code. Third-party materials retain their own terms.

## Application

- **Dory 2.0 4B** by NVIDIA Nemotron Labs. The local launcher fetches the [ai-laboratories Q4_K_M conversion](https://huggingface.co/ai-laboratories/Dory2.0-4B-GGUF) and builds the [Dory-compatible llama.cpp fork](https://github.com/shan18/llama.cpp). See [the exact revisions](DORY_SETUP.md) and the upstream model and software terms. The weights and inference binaries are excluded.
- **Lean** from [leanprover/lean4](https://github.com/leanprover/lean4) provides the proof checker and runtime. The Lean distribution is installed separately. Tracewise's [policy sources](proof/) are included.
- **NumPy** from [numpy/numpy](https://github.com/numpy/numpy) supports numeric processing. [Python Playwright](https://github.com/microsoft/playwright-python) and a Chromium browser support the optional UI tests. [ReportLab](https://www.reportlab.com/) is needed only to regenerate the PDF. The design source was tested with ReportLab 4.4.10.
- **Inter** by the Inter Project Authors. Two font files are included with the [SIL Open Font License](studio/fonts/OFL.txt).
- **Qwen** is represented in retained research modules. The [Qwen license notices](models/QWEN-LICENSE.txt) accompany the original adapters. No Qwen weights are included or used in the Studio recording. The legacy [SAFARI-LW-CC implementation](bench09/safari.py) credits Calikus et al. (2020).

## Demonstrations

The recorded case reproduces a [published Spark reader failure](https://github.com/mahardisetyoso/nyc_taxi_supply_demand_analysis/blob/main/DECISIONS.md) using two months of [NYC Taxi and Limousine Commission trip records](https://www.nyc.gov/site/tlc/about/tlc-trip-record-data.page). See [the reproduction details](examples/nyc/README.md) for the provenance and boundaries of the local experiment. Apache Spark 3.5.7 and PyArrow 25.0.1 were used outside the incident investigator. Original trip files are excluded.

Synthetic narration uses Kokoro v1.0 with the `af_heart` voice through [kokoro-onnx](https://github.com/thewh1teagle/kokoro-onnx). The video includes captions. Inference and checker timing are reported in the [usage declaration](docs/USAGE.md).

The warehouse permissions exercise uses [fictional resources](demo23/gcp-permission/PROVENANCE.md) and local evidence. It does not represent an authenticated Google Cloud investigation. No relationship with or endorsement by a dataset provider, cloud vendor or hackathon sponsor is implied.
