"""Verify a pinned Qwen2.5 Q4_K_M checkpoint and license. Downloads are opt-in."""
import argparse
import hashlib
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from urllib.request import build_opener

from fetch_qwen import _HTTPSRedirect
from tracewise.qwen15 import MODELS

ROOT = Path(__file__).resolve().parent
LICENSE = 'QWEN-LICENSE.txt'
LICENSE_LIMIT = 65536


def _download(url, dest, limit):
    print('Fetching ' + dest.name, file=sys.stderr, flush=True)
    with build_opener(_HTTPSRedirect()).open(url, timeout=240) as src, dest.open('xb') as out:
        if not src.geturl().startswith('https://'):
            raise ValueError('Expected HTTPS')
        for block in iter(lambda: src.read(1024 * 1024), b''):
            if out.tell() + len(block) > limit:
                raise ValueError(f'Unexpected size for {dest.name}')
            out.write(block)


def _check(path, expected_bytes, sha):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Expected a regular file for {path.name}')
    n = path.stat().st_size
    if (expected_bytes is None and n > LICENSE_LIMIT) or (expected_bytes is not None and n != expected_bytes):
        raise ValueError(f'Incorrect byte count for {path.name}')
    with path.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != sha:
            raise ValueError(f'SHA-256 mismatch for {path.name}')


def prepare(directory, size='1.5', download=False):
    """Verify one model folder and return its first shard. Never replace existing files."""
    if size not in MODELS:
        raise ValueError('Choose size 1.5, 3 or 7')
    directory = Path(directory).absolute()
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        raise ValueError('Expected a regular model directory')
    if size == '3' and download:
        print('3B uses the Qwen Research License for non-commercial research or evaluation. '
              'See QWEN15.md for the license terms.', file=sys.stderr)
    spec = MODELS[size]
    base = f"https://huggingface.co/{spec['repo']}/resolve/{spec['rev']}/"
    missing = []
    for name, n, sha in [(LICENSE, None, spec['license_sha']), *spec['files']]:
        dest = directory / name
        if dest.exists() or dest.is_symlink():
            _check(dest, n, sha)
        else:
            missing.append((dest, n, sha))
    if missing and not download:
        raise FileNotFoundError(f'Missing {missing[0][0]}. See QWEN15.md.')
    if missing:
        directory.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=directory) as tmp:
            for dest, n, sha in missing:
                source = 'LICENSE' if dest.name == LICENSE else dest.name
                staged = Path(tmp) / dest.name
                _download(base + source, staged, n or LICENSE_LIMIT)
                _check(staged, n, sha)
            # No new file is visible until the entire set passes validation.
            for dest, _, _ in missing:
                os.link(Path(tmp) / dest.name, dest)
    return directory / spec['files'][0][0]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--size', choices=MODELS, default='1.5',
                        help='Default 1.5. Size 3 is subject to the Qwen Research License.')
    parser.add_argument('--directory', type=Path, help='Exact checkpoint folder (default models/SIZE)')
    parser.add_argument('--download', action='store_true', help='Fetch only missing files via HTTPS')
    args = parser.parse_args()
    directory = args.directory or ROOT / 'models' / args.size
    try:
        path = prepare(directory, args.size, args.download)
    except (ValueError, OSError) as exc:
        parser.exit(1, f'Qwen setup failed. {exc}\n')
    print(f'Qwen2.5 {args.size}B license and all GGUF files verified', file=sys.stderr)
    print(path)


if __name__ == '__main__':
    main()
