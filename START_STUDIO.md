# Tracewise Studio on your computer

The local Studio uses Dory 2.0 4B on CPU and native Lean 4.37.1. It listens on the loopback interface only. The source archive excludes the model, server binary and Lean distribution.

## First start

Clone this private repository or unzip the source archive to a writable local folder. Open a terminal in the folder containing `start_local.py`. Use 64-bit Python 3.12 on x86-64 Windows or Linux. A first build requires Git, CMake and a C++ compiler.

- On Windows, install Visual Studio 2022 Build Tools with **Desktop development with C++** and the Windows SDK. Use the x64 Native Tools Command Prompt and a short folder such as `C:\Tracewise`. If needed, replace `python` with `py -3.12`.
- On Linux, install the Python venv package, a recent GCC or Clang toolchain, Make or Ninja, tar and zstd.

```sh
python start_local.py --install
```

The installer builds the pinned CPU server, fetches the 2.69 GB GGUF from Hugging Face, verifies the checkpoint, installs Lean from GitHub and installs NumPy in a project environment. Allow time and disk space for compilation and extraction. First setup needs Internet access. The application opens in your browser after the CPU model is ready. No project or incident files are published.

## Later starts

```sh
python start_local.py --port 8766
```

Open [local Studio](http://127.0.0.1:8766/) on that computer. Omit the port to select a free one. Use `--no-browser` for a terminal-only launch, `--threads 4` for four CPU inference threads, or `--jobs 1` during setup to limit compilation memory. Export your results before pressing Ctrl+C. Session history stays in memory.

## Upload your data

Use the app opened by the local launcher. In the app, select **Upload data → choose a file → Investigate**. You can also drop a file or paste text. The limit is one UTF-8 file of up to 1 MiB and 256 records.

For the full approval flow, try [the example incident](upload_examples/incident.json). For a signal with no causal evidence, try [the example metric](upload_examples/metric.csv). Both are downloadable from the dialog. See the [upload guide](UPLOAD.md) and [test results](validation/studio26/RESULTS.md).

## Check the demo

1. Run **Parcel ETA ingestion**. A local producer tries a real SQLite insert. Inspect the competing hypotheses, timeline, evidence and model calls for this investigation.
2. Review the repair, validation and rollback. Record a human decision and export the approval JSON, readable HTML and reasoning trace. No changes are applied.
3. Run **Warehouse permissions**, a simulated BigQuery replay. Compare the repair options. Withdraw the prior policy evidence to block approval, then restore it and inspect the new revision.
4. Run **Healthy control**. Confirm that the healthy row clears the alert without a repair.

Dory reviews evidence. Lean verifies the approval conditions. The reviewer decides. Check the per-run model and token counters to distinguish active inference from cases where the model was skipped.

## Check all review packages

The following command verifies the recorded evidence, usage totals and links without downloading anything.

~~~sh
python validation/verify_release.py
~~~

For native checks after installation, activate the project environment and use the installed Lean executable. If you provided a custom Lean executable, set `TRACEWISE_LEAN` to that path instead. On Linux, the following command selects the installed runtime.

~~~sh
.env15/bin/python -B validation/verify_release.py --lean
~~~

On Windows use `.env15\Scripts\python.exe -B validation/verify_release.py --lean`. The native checks replay the nine domain examples and check the other records without starting Dory.

## Reuse local dependencies

Set `TRACEWISE_LEAN`, `TRACEWISE_DORY_MODEL` and `TRACEWISE_DORY_SERVER` to the existing file paths. The equivalent options are `--lean`, `--dory-model` and `--dory-server`. These paths override automatic discovery. See [DORY_SETUP.md](DORY_SETUP.md) for the exact model, digest and server revision. Use only a trusted CPU build. Existing downloads under `models/dory`, `.runtime15` and `llama.cpp-dory/build/bin` are recognized automatically.

If setup was interrupted or an older environment already exists, retry with `python start_local.py --install` after correcting the reported path or prerequisite. The launcher will not silently switch off Dory. To deliberately inspect the separate no-model mode, run `python start_local.py --evidence-only`. Lean is still required. For an offline launch, prepare NumPy, Lean, the model and the CPU server first and omit `--install`.
