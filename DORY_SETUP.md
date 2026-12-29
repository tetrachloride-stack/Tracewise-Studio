# CPU runtime

Use [the local launcher](START_STUDIO.md) from the project root. The normal command is `python start_local.py --install`. Studio does not need a hosted LLM account. The first run requires internet access for dependencies unless you already have a complete local environment.

| Dependency | Pinned source |
| --- | --- |
| Model | [Dory 2.0 4B Q4_K_M](https://huggingface.co/ai-laboratories/Dory2.0-4B-GGUF/blob/9986f32e06d8a681d2ae16dd700e5a9b1ed42bf7/Dory2.0-4B-Q4_K_M.gguf) from `ai-laboratories/Dory2.0-4B-GGUF` at `9986f32e06d8a681d2ae16dd700e5a9b1ed42bf7` |
| Model file | `Dory2.0-4B-Q4_K_M.gguf`, 2,693,927,648 bytes. SHA-256 `33983d7eaee7fb9617af05f98b6cad81e636153d6cb4bd12c90c115f014ddd99` |
| Inference server | [shan18/llama.cpp](https://github.com/shan18/llama.cpp/tree/c7a2009584dce855eb7dece379010e89f1ceb521) at `c7a2009584dce855eb7dece379010e89f1ceb521`. Use the Dory-compatible fork. |
| Policy checker | [Lean 4.37.1](https://github.com/leanprover/lean4/releases/tag/v4.37.1). See [platform hashes and installer](full23.py). |
| Python | 3.12 with [NumPy 2.3.5](requirements.txt) |

## Use existing files

Set `TRACEWISE_LEAN`, `TRACEWISE_DORY_MODEL` and `TRACEWISE_DORY_SERVER` to trusted local executable and checkpoint paths, or use the equivalent options below. Keep the model's exact filename. Use a regular file and a CPU-only server with no offload devices.

~~~sh
python start_local.py --lean /path/to/lean --dory-model /path/to/Dory2.0-4B-Q4_K_M.gguf --dory-server /path/to/llama-server
~~~

The [launcher](start_local.py) checks the checkpoint and the server device list. The [runtime](tracewise/dory23.py) disables GPU layers and offloading. When supplying a prebuilt binary, verify its origin yourself. Its fingerprint in the report identifies the file that ran.

Open `/health` on the local address printed at startup. Confirm `studio` is `2.6.0`, `lean` is `4.37.1`, `model` is `Dory 2.0 4B` and `gpu` is `false`. A ready model can still be skipped on an ineligible input. Check [usage](docs/USAGE.md) for a measured run.

If compilation runs out of memory, retry with `python start_local.py --install --jobs 1`. To deliberately skip model download and inference use `--evidence-only`. Do not expose either local server on a shared network.
