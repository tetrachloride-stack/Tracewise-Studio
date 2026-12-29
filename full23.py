"""Run Tracewise 2.4.7 with Lean and an optional local CPU model."""
import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import venv
import zipfile
from pathlib import Path
from urllib.request import build_opener
import hashlib

from fetch15 import MODELS, _HTTPSRedirect, prepare

ROOT = Path(__file__).resolve().parent
RUNTIME_HOME = ROOT / '.runtime15'
VENV = ROOT / '.env15'
VERSION = '4.37.1'
DIGEST = {
    'linux': 'dd354d8f12414de3ca9c53290c70c38f4272bd6d6c9b659da24fd3438873bea1',
    'windows': '9d68c16e1b2c98cc7ffd6540ffaa1c4bc58cb0690263a7d7c892fe9d329df463',
}
CPU_INDEX = 'https://abetlen.github.io/llama-cpp-python/whl/cpu'
RUNTIME = 'llama-cpp-python==0.3.38'


def _lean_version(exe):
    try:
        proc = subprocess.run([str(exe), '--version'], capture_output=True, text=True,
                              timeout=20, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and bool(re.search(
        r'\bversion ' + re.escape(VERSION) + r'(?=[,\s)]|$)', proc.stdout))


def lean(install):
    osname = platform.system().lower()
    name = f'lean-{VERSION}-{osname}'
    local = RUNTIME_HOME / name / 'bin' / ('lean.exe' if os.name == 'nt' else 'lean')
    if os.environ.get('TRACEWISE_LEAN'):
        exe = Path(os.environ['TRACEWISE_LEAN']).expanduser().absolute()
    elif local.is_file():
        exe = local
    elif (found := shutil.which('lean')) and _lean_version(found):
        return found
    else:
        if not install:
            sys.exit('Lean 4.37.1 missing. Run python full23.py --install demo or set TRACEWISE_LEAN.')
        if osname not in DIGEST or platform.machine().lower() not in ('amd64', 'x86_64'):
            sys.exit('Set TRACEWISE_LEAN to an existing Lean 4.37.1 binary on this platform.')
        if osname == 'linux' and not (shutil.which('zstd') and shutil.which('tar')):
            sys.exit('Install tar and zstd on Linux or supply an existing Lean 4.37.1.')
        RUNTIME_HOME.mkdir(exist_ok=True)
        suffix = '.zip' if osname == 'windows' else '.tar.zst'
        url = f'https://github.com/leanprover/lean4/releases/download/v{VERSION}/{name}{suffix}'
        print('Installing official Lean ' + VERSION + ' into .runtime15', file=sys.stderr, flush=True)
        with tempfile.TemporaryDirectory(dir=RUNTIME_HOME) as tmp:
            path = Path(tmp) / ('archive' + suffix)
            with build_opener(_HTTPSRedirect()).open(url, timeout=240) as stream, path.open('xb') as f:
                if not stream.geturl().startswith('https://'):
                    raise ValueError('Expected HTTPS')
                h = hashlib.sha256()
                for block in iter(lambda: stream.read(1048576), b''):
                    if f.tell() + len(block) > 2_000_000_000:
                        raise ValueError('Unexpected archive size')
                    f.write(block)
                    h.update(block)
            if h.hexdigest() != DIGEST[osname]:
                raise ValueError('Lean digest mismatch')
            if osname == 'windows':
                with zipfile.ZipFile(path) as z:
                    z.extractall(tmp)
            else:
                subprocess.run(['tar', '--zstd', '-xf', str(path), '-C', tmp], check=True)
            (Path(tmp) / name).rename(RUNTIME_HOME / name)
        exe = local
    if not _lean_version(exe):
        sys.exit('Lean 4.37.1 required. Check TRACEWISE_LEAN.')
    return str(exe)


def runtime(install, *, qwen=True):
    python = VENV / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    if install:
        if not python.is_file():
            venv.EnvBuilder(with_pip=True).create(VENV)
        command = [str(python), '-m', 'pip', 'install', '--disable-pip-version-check',
                   '--only-binary=:all:', '-r', str(ROOT / 'requirements.txt')]
        if qwen:
            command.extend(['--extra-index-url', CPU_INDEX, RUNTIME])
        subprocess.run(command, check=True, stdout=sys.stderr)
    return str(python if python.is_file() else sys.executable)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="See python run23.py --help for additional input and server options.")
    p.add_argument('--size', choices=MODELS,
                   help='Select Qwen2.5 Q4_K_M explicitly. The Qwen default is 1.5B.')
    p.add_argument('--dory-model', type=Path, help='Pinned Dory GGUF or TRACEWISE_DORY_MODEL')
    p.add_argument('--dory-server', type=Path, help='Local CPU llama-server or TRACEWISE_DORY_SERVER')
    p.add_argument('--install', action='store_true',
                   help='Install Python dependencies and Lean. Qwen mode also obtains its pinned model.')
    p.add_argument('--evidence-only', action='store_true',
                   help='Run the verified desk without an LLM or a model download.')
    options, args = p.parse_known_args()
    install = options.install
    if any(a.startswith(('--lean', '--qwen')) for a in args):
        sys.exit('full23.py manages Lean and model selection. Use run23.py for custom choices.')
    if options.size and (options.dory_model or options.dory_server):
        p.error('Choose either Dory or an explicit Qwen size')
    if options.evidence_only and (options.size or options.dory_model or options.dory_server):
        p.error('Choose a model or evidence-only mode')
    ambient_model = not (options.size or options.evidence_only)
    dory_model = options.dory_model or (os.getenv('TRACEWISE_DORY_MODEL') if ambient_model else None)
    dory_server = options.dory_server or (os.getenv('TRACEWISE_DORY_SERVER') if ambient_model else None)
    if bool(dory_model) != bool(dory_server):
        p.error('Supply both the Dory GGUF and the local CPU llama-server')
    if sys.version_info[:2] != (3, 12):
        sys.exit('Use Python 3.12 for the full CPU setup.')
    for key in ('CUDA_VISIBLE_DEVICES', 'HIP_VISIBLE_DEVICES', 'ROCR_VISIBLE_DEVICES',
                'GGML_VK_VISIBLE_DEVICES'):
        os.environ[key] = '-1'
    os.environ.update(NVIDIA_VISIBLE_DEVICES='void', GGML_METAL_DISABLE='1')
    try:
        python = runtime(install, qwen=not (dory_model or options.evidence_only))
        os.environ['TRACEWISE_LEAN'] = lean(install)
        if dory_model and dory_server:
            model_args = ['--dory-model', str(dory_model), '--dory-server', str(dory_server)]
        elif options.evidence_only:
            model_args = ['--evidence-only']
        else:
            size = options.size or '1.5'
            directory = ROOT / 'models' / size
            if os.environ.get('TRACEWISE_CONTAINER') == '1':
                directory = Path('/opt/models')
            model = prepare(directory, size=size, download=install)
            model_args = ['--qwen', str(model)]
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f'CPU setup failed. {exc}')
    command = [python, '-B', str(ROOT / 'run23.py'), *(args or ['demo']),
               '--lean', 'required', *model_args]
    if os.name == 'posix' or os.environ.get('TRACEWISE_CONTAINER') == '1':
        os.execv(python, command)
    raise SystemExit(subprocess.call(command))


if __name__ == '__main__':
    main()
