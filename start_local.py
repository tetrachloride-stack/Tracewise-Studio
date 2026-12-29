"""Start Tracewise Studio on loopback, with CPU Dory and native Lean by default."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from fetch15 import _check, _download
from full23 import ROOT, RUNTIME_HOME, lean, runtime
from tracewise.dory23 import _cpu_environment, _verify_cpu_server
from tracewise.dory_reasoner import (
    MODEL_NAME, MODEL_REPO, MODEL_REVISION, MODEL_SHA256, RUNTIME_REVISION,
)


MODEL_BYTES = 2_693_927_648
MODEL_URL = f"https://huggingface.co/{MODEL_REPO}/resolve/{MODEL_REVISION}/{MODEL_NAME}"
SERVER_REPO = "https://github.com/shan18/llama.cpp.git"
SERVER_NAME = "llama-server.exe" if os.name == "nt" else "llama-server"
CACHE = RUNTIME_HOME / "dory"
DISABLED = (
    "BUILD_SHARED_LIBS", "GGML_BACKEND_DL", "GGML_CUDA", "GGML_HIP",
    "GGML_METAL", "GGML_MUSA", "GGML_VULKAN", "GGML_SYCL", "GGML_OPENCL",
    "GGML_WEBGPU", "GGML_RPC", "GGML_OPENMP", "GGML_VIRTGPU",
    "GGML_VIRTGPU_BACKEND", "GGML_OPENVINO", "GGML_HEXAGON", "GGML_BLAS",
    "LLAMA_BUILD_TESTS", "LLAMA_BUILD_EXAMPLES", "LLAMA_BUILD_UI",
    "LLAMA_USE_PREBUILT_UI", "LLAMA_OPENSSL",
)


def resolve(explicit, key, candidates, install):
    supplied = explicit or os.environ.get(key)
    if supplied:
        path = Path(supplied).expanduser().absolute()
        if not path.is_file():
            raise ValueError(f"Missing {key} file at {path}. Check the path or unset the override.")
        return path
    for path in candidates:
        if path.exists() or path.is_symlink():
            return path
    if not install:
        raise ValueError(f"Missing {candidates[0].name}. Set {key} or run python start_local.py --install.")
    return candidates[0]


def download_model(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / MODEL_NAME
        _download(MODEL_URL, staged, MODEL_BYTES)
        _check(staged, MODEL_BYTES, MODEL_SHA256)
        os.link(staged, path)  # Atomic publication without replacing an existing file.


def build_server(path, jobs):
    """Build from a fresh checkout and verify that no offload devices are available."""
    print(f"Building CPU-only llama-server at {RUNTIME_REVISION} ...", flush=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=CACHE) as tmp:
        src, build = Path(tmp) / "src", Path(tmp) / "build"
        subprocess.run(["git", "init", "--quiet", str(src)], check=True)
        git = ["git", "-C", str(src)]
        subprocess.run([*git, "fetch", "--depth=1", "--no-tags", SERVER_REPO,
                        RUNTIME_REVISION], check=True)
        subprocess.run([*git, "checkout", "--detach", RUNTIME_REVISION], check=True)
        if subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != RUNTIME_REVISION:
            raise ValueError("Dory runtime revision mismatch.")
        subprocess.run([
            "cmake", "-S", str(src), "-B", str(build), "-DCMAKE_BUILD_TYPE=Release",
            "-DGGML_NATIVE=ON", "-DGGML_CPU=ON", "-DLLAMA_BUILD_SERVER=ON",
            *(f"-D{option}=OFF" for option in DISABLED),
        ], check=True)
        subprocess.run(["cmake", "--build", str(build), "--config", "Release",
                        "--target", "llama-server", "--parallel", str(jobs)], check=True)
        binary = build / "bin" / "Release" / SERVER_NAME
        if not binary.is_file():
            binary = build / "bin" / SERVER_NAME
        _verify_cpu_server(binary, _cpu_environment())
        os.link(binary, path)


def dory_paths(args):
    model = resolve(args.dory_model, "TRACEWISE_DORY_MODEL", [
        ROOT / "models" / "dory" / MODEL_NAME, CACHE / MODEL_NAME,
    ], args.install)
    built = ROOT / "llama.cpp-dory" / "build" / "bin"
    server = resolve(args.dory_server, "TRACEWISE_DORY_SERVER", [
        CACHE / RUNTIME_REVISION / SERVER_NAME, built / SERVER_NAME,
        built / "Release" / SERVER_NAME,
    ], args.install)
    if model.name != MODEL_NAME or model.is_symlink():
        raise ValueError(f"Use a regular checkpoint named {MODEL_NAME}.")
    if model.exists():
        _check(model, MODEL_BYTES, MODEL_SHA256)
    if server.exists() or server.is_symlink():
        _verify_cpu_server(server, _cpu_environment())
    elif args.install:
        missing = [name for name in ("git", "cmake") if not shutil.which(name)]
        if missing:
            raise ValueError("Install " + " and ".join(missing) + " or supply --dory-server.")
        build_server(server, args.jobs)
    if args.install and not model.exists():
        download_model(model)
    return ["--dory-model", str(model), "--dory-server", str(server)]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--install", action="store_true", help="Set up dependencies and missing runtimes")
    parser.add_argument("--port", type=int, default=0, help="Loopback port, default automatic")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--threads", type=int, default=2, help="CPU inference threads")
    parser.add_argument("--jobs", type=int, default=2, help="Parallel compiler jobs during setup")
    parser.add_argument("--lean", type=Path, help="Lean 4.37.1 executable")
    parser.add_argument("--dory-model", type=Path, help="Existing pinned Dory GGUF")
    parser.add_argument("--dory-server", type=Path, help="Trusted CPU-only Dory llama-server executable")
    parser.add_argument("--evidence-only", action="store_true", help="Explicitly disable Dory")
    args = parser.parse_args()
    if sys.version_info[:2] != (3, 12):
        parser.error("Use Python 3.12.")
    if not 0 <= args.port <= 65535 or args.threads < 1 or args.jobs < 1:
        parser.error("Use port 0–65535 and positive CPU thread and job counts.")
    if args.evidence_only and (args.dory_model or args.dory_server):
        parser.error("Choose Dory or --evidence-only.")
    os.environ.update(CUDA_VISIBLE_DEVICES="-1", NVIDIA_VISIBLE_DEVICES="void",
                      HIP_VISIBLE_DEVICES="-1", ROCR_VISIBLE_DEVICES="-1",
                      GGML_VK_VISIBLE_DEVICES="-1", GGML_METAL_DISABLE="1",
                      TRACEWISE_LEAN_VERSION="4.37.1")
    if args.lean:
        os.environ["TRACEWISE_LEAN"] = str(args.lean.expanduser().absolute())
    if args.evidence_only:
        os.environ.pop("TRACEWISE_DORY_MODEL", None)
        os.environ.pop("TRACEWISE_DORY_SERVER", None)
    try:
        if os.environ.get("TRACEWISE_LEAN"):
            # An explicit invalid executable should fail before a lengthy build.
            os.environ["TRACEWISE_LEAN"] = lean(False)
        model_args = ["--evidence-only"] if args.evidence_only else dory_paths(args)
        if not os.environ.get("TRACEWISE_LEAN"):
            os.environ["TRACEWISE_LEAN"] = lean(args.install)
        python = runtime(args.install, qwen=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Studio setup failed. {exc}\n")
    command = [python, "-B", str(ROOT / "studio.py"), "--port", str(args.port), *model_args]
    if not args.evidence_only:
        command += ["--threads", str(args.threads)]
    if args.no_browser:
        command.append("--no-browser")
    if os.name == "posix":
        return os.execv(python, command)
    raise SystemExit(subprocess.call(command))


if __name__ == "__main__":
    main()
