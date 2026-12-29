"""Validate Tracewise 1.4.0 CPU weights, optionally fetching missing files."""
import argparse
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import HTTPRedirectHandler, build_opener

from tracewise.qwen14 import BASE, NAME, SHA, verify_weights

LICENSE = "QWEN-LICENSE.txt"
LICENSE_SHA = "832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e"
MODEL_BYTES = 1_117_320_736


class _HTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise ValueError("Downloads require HTTPS.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download(name, path, limit):
    with build_opener(_HTTPSRedirect()).open(BASE + name, timeout=240) as src, path.open("xb") as f:
        if not src.geturl().startswith("https://"):
            raise ValueError("Qwen downloads require HTTPS.")
        for block in iter(lambda: src.read(1024 * 1024), b""):
            if f.tell() + len(block) > limit:
                raise ValueError("Unexpected download size")
            f.write(block)


def _license(path):
    if path.stat().st_size > 65536 or hashlib.sha256(path.read_bytes()).hexdigest() != LICENSE_SHA:
        raise ValueError("Qwen license SHA-256 mismatch")


def prepare(directory, download=False):
    """Check existing files first. Fetch only absent files when explicitly requested."""
    directory = Path(directory).resolve()
    missing = []
    for filename, source, limit, check in (
        (LICENSE, "LICENSE", 65536, _license),
        (NAME, NAME, MODEL_BYTES, verify_weights),
    ):
        dest = directory / filename
        if dest.is_symlink() or (dest.exists() and not dest.is_file()):
            raise ValueError("Model and license must be regular files")
        if dest.is_file():
            check(dest)
        else:
            missing.append((dest, source, limit, check))
    if missing and not download:
        raise FileNotFoundError(f"Missing {missing[0][0].name}. See QWEN.md.")
    if missing:
        directory.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=directory) as tmp:
            for dest, source, limit, check in missing:
                staged = Path(tmp) / dest.name
                _download(source, staged, limit)
                check(staged)
            # A hard link publishes each verified, complete file without overwriting.
            for dest, *_ in missing:
                os.link(Path(tmp) / dest.name, dest)
    return directory / NAME


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", default=Path(__file__).resolve().parent / "models", type=Path)
    p.add_argument("--download", action="store_true", help="Fetch missing model and license from Hugging Face")
    a = p.parse_args()
    try:
        model = prepare(a.directory, a.download)
    except (ValueError, OSError) as exc:
        p.exit(1, f"Qwen setup failed. {exc}\n")
    print(model)
    print("Verified model SHA-256", SHA)
    print("Verified Qwen team Apache 2.0 license SHA-256", LICENSE_SHA)
