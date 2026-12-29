"""Launch the local CPU Dory advisory runtime from explicit trusted files."""

from contextlib import contextmanager
from hashlib import file_digest
import http.client
import json
import os
from pathlib import Path
from secrets import token_urlsafe
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from .dory_evidence import EvidenceDoryReasoner
from .dory_reasoner import MODEL_ALIAS, MODEL_SHA256, RUNTIME_REVISION, _checkpoint_digest

_CONTEXT_TOKENS = 1536
_LOOPS = 2
_STARTUP_SECONDS = 120
_BENCHMARK_SERVER_SHA256 = 'faec47625c7636649eccff159d2169376d443da7483eb5dbd652dc474147f5d7'


def _cpu_environment():
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(('GGML_', 'LLAMA_', 'MTMD_'))
           and key.upper() not in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'HF_TOKEN')}
    env.update(CUDA_VISIBLE_DEVICES='-1', NVIDIA_VISIBLE_DEVICES='void',
               HIP_VISIBLE_DEVICES='-1', ROCR_VISIBLE_DEVICES='-1',
               GGML_VK_VISIBLE_DEVICES='-1', GGML_METAL_DISABLE='1',
               ONEAPI_DEVICE_SELECTOR='*:cpu', OPENBLAS_NUM_THREADS='1',
               MKL_NUM_THREADS='1', OMP_NUM_THREADS='1')
    return env


def _verify_cpu_server(path, env):
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError('Supply an executable local Dory llama-server build.')
    try:
        probe = subprocess.run([str(path), '--list-devices'], env=env, check=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=15, text=True)
    except (subprocess.SubprocessError, UnicodeError) as exc:
        raise ValueError('The local Dory server device check failed.') from exc
    if [line.strip() for line in probe.stdout.splitlines() if line.strip()] != [
        'Available devices:', '(none)'
    ]:
        raise ValueError('Use the pinned CPU-only Dory build with no offload devices.')
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def _port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _ready(port, key):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
    try:
        connection.request('GET', '/health', headers={'Authorization': 'Bearer ' + key})
        with connection.getresponse() as reply:
            if reply.status != 200:
                return False
            body = reply.read(4097)
            return len(body) <= 4096 and json.loads(body) == {'status': 'ok'}
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        return False
    finally:
        connection.close()


def _await_ready(process, port, key):
    deadline = monotonic() + _STARTUP_SECONDS
    while monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('The local Dory server exited during startup.')
        if _ready(port, key) and process.poll() is None:
            return
        sleep(0.4)
    raise RuntimeError('The local Dory server did not start within two minutes.')


@contextmanager
def dory_runtime(model_path, server_path, *, threads=2):
    """Run the pinned checkpoint with the trusted operator-supplied CPU build."""
    if type(threads) is not int or threads < 1:
        raise ValueError('Dory CPU threads must be a positive integer.')
    model = Path(model_path).expanduser().absolute()
    if _checkpoint_digest(model) != MODEL_SHA256:
        raise ValueError('Dory GGUF digest mismatch.')
    server = Path(server_path).expanduser().resolve(strict=True)
    env = _cpu_environment()
    server_digest = _verify_cpu_server(server, env)
    with TemporaryDirectory(prefix='tracewise-dory-') as temporary:
        key_path = Path(temporary) / 'key'
        key = token_urlsafe(32)
        key_path.write_text(key + '\n', encoding='ascii')
        port = _port()
        command = [
            str(server), '--model', str(model), '--alias', MODEL_ALIAS,
            '--host', '127.0.0.1', '--port', str(port), '--api-key-file', str(key_path),
            '--ctx-size', str(_CONTEXT_TOKENS), '--parallel', '1',
            '--threads', str(threads), '--threads-batch', str(threads), '--poll', '0', '--poll-batch', '0',
            '--device', 'none', '--n-gpu-layers', '0', '--no-kv-offload', '--no-op-offload',
            '--flash-attn', 'on', '--no-context-shift', '--no-warmup', '--no-webui',
            '--offline', '--log-disable', '--jinja', '--reasoning', 'on',
            '--reasoning-format', 'deepseek', '--no-reasoning-preserve', '--override-kv',
            'dory2.num_loops=int:2,dory2.recurrent_kv_cache_mode=str:per_loop',
        ]
        process = subprocess.Popen(command, cwd=temporary, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            _await_ready(process, port, key)
            reviewer = EvidenceDoryReasoner(port, model_path=model, cpu_only=True, loops=_LOOPS,
                                            runtime_revision=RUNTIME_REVISION,
                                            context_tokens=_CONTEXT_TOKENS, api_key=key)
            reviewer.spec.update(
                threads=threads, server_sha256=server_digest,
                server_provenance=('verified_benchmark_binary' if server_digest == _BENCHMARK_SERVER_SHA256
                                   else 'operator_supplied_cpu_build'),
            )
            yield reviewer
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
