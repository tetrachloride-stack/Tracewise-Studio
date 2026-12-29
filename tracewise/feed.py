"""Monitor committed immutable signal IDs. Never accept a path from the web UI."""
from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from .live import recent, diagnose

ROOT = Path(__file__).resolve().parents[1]


class Feed:
    def __init__(self, path, settings, lab=False):
        self.path = Path(path).resolve(strict=True)
        self.settings = settings
        self.lab = lab
        self.lock = threading.Lock()
        self.ready = {}
        self.failures = set()
        self.items = []
        self.warning = ""
        self.stop = threading.Event()

    def refresh(self):
        labels = recent(self.path)
        ids = {s["id"] for s in labels}
        with self.lock:
            self.items = labels
            self.ready = {k: v for k, v in self.ready.items() if k in ids}
            self.failures.intersection_update(ids)
            self.warning = ""
        # IDs are immutable. Prefer new incidents, with bounded memory.
        for item in labels:
            key = item["id"]
            if self.stop.is_set():
                return
            with self.lock:
                if key in self.ready or key in self.failures:
                    continue
            try:
                result = diagnose(self.path, key, **self.settings)
            except (ValueError, TypeError, OverflowError, OSError, RuntimeError, RecursionError):
                with self.lock:
                    self.failures.add(key)
            else:
                with self.lock:
                    self.ready[key] = result

    def watch(self):
        while not self.stop.wait(2):
            try:
                self.refresh()
            except (ValueError, OSError, TypeError, OverflowError, RecursionError):
                with self.lock:
                    self.warning = "Telemetry unavailable. Showing the last completed investigations."

    def index(self):
        with self.lock:
            labels = []
            for item in self.items:
                key = item["id"]
                if key in self.ready:
                    r = self.ready[key]
                    labels.append(dict(id=key, title=item["title"].split(" | ")[0] + " · " + key[-4:] +
                                       " | " + r["summary"]))
                elif key in self.failures:
                    labels.append(dict(id=key, title=item["title"] + " | Check failed"))
            return {"cases": labels, "live": True, "lab": self.lab, "warning": self.warning,
                    "pending": len(self.items) - len(labels)}

    def get(self, key):
        with self.lock:
            if key in self.failures:
                return 503, {"error": "Evidence, model or verification check failed. No diagnosis released."}
            if key not in self.ready:
                return 404, {"error": "Signal unavailable. Choose a recent incident."}
            return 200, self.ready[key]


@contextmanager
def laboratory(integrated=False):
    """Launch only a disposable data source. Its path is never user-supplied."""
    with tempfile.TemporaryDirectory(prefix="tracewise-lab-") as folder:
        path = Path(folder) / "parcels.sqlite"
        cmd = [sys.executable, "-m", "lab.pipeline", "--db", str(path), "--scenario", "cycle"]
        if integrated:
            cmd = [sys.executable, "-m", "lab.integrated", "--root", folder, "--scenario", "cycle"]
        kwargs = dict(cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        # A full cycle makes each control available immediately. Subsequent runs
        # continue independently while the dashboard is being inspected.
        subprocess.run(cmd + ["--count", "7"], check=True, timeout=45, **kwargs)
        producer = subprocess.Popen(cmd + ["--interval", "18"], **kwargs)
        try:
            deadline = time.monotonic() + 10
            while len(recent(path)) < 8 and time.monotonic() < deadline:
                if producer.poll() is not None:
                    raise RuntimeError("Laboratory process failed to start.")
                time.sleep(0.05)
            yield path, producer
        finally:
            if producer.poll() is None:
                producer.terminate()
            producer.wait(timeout=10)


def serve_live(port, settings, db=None, integrated=False):
    from .server import serve

    def connect(path, producer=None):
        feed = Feed(path, settings, lab=producer is not None)
        feed.refresh()
        thread = threading.Thread(target=feed.watch, name="Tracewise reader", daemon=True)
        thread.start()
        try:
            serve(port, settings, feed)
        finally:
            feed.stop.set()
            thread.join(timeout=12)

    if db is not None:
        connect(db)
    else:
        with laboratory(integrated) as (path, proc):
            if integrated:
                root = path.parent
                settings = dict(settings, logs=root / "events.jsonl", config=root / "config.jsonl", repo=root / "repo")
            connect(path, proc)
