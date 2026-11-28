"""Shared helpers for the fixture checks."""
import os
import pathlib
import sys
import time

import requests

BASE = os.environ.get("API_URL", "http://localhost:8000")
FAST_DONE = ("fast_done", "deep_queued", "deep_running", "done", "failed")


def api_key() -> str:
    if os.environ.get("API_KEY"):
        return os.environ["API_KEY"]
    key = ""
    env = pathlib.Path(".env")
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("API_KEY="):
                key = line.split("=", 1)[1].strip()   # the last one wins, like docker compose
    return key


def headers() -> dict:
    k = api_key()
    return {"Authorization": f"Bearer {k}"} if k else {}


def upload_and_wait(path: str, timeout_s: int = 360, until=FAST_DONE) -> dict:
    p = pathlib.Path(path)
    if not p.exists():
        sys.exit(f"{p} is missing: build the fixture first")
    with p.open("rb") as f:
        r = requests.post(f"{BASE}/jobs", files={"firmware": (p.name, f)}, headers=headers(), timeout=60)
    r.raise_for_status()
    job_id = r.json()["id"]
    print("job:", job_id)
    d, started, last = {}, time.time(), None
    deadline = started + timeout_s
    while time.time() < deadline:
        d = requests.get(f"{BASE}/jobs/{job_id}", headers=headers(), timeout=30).json()
        if d["job"]["status"] != last:
            last = d["job"]["status"]
            print(f"  [{int(time.time() - started):>4}s] status: {last}", flush=True)
        if d["job"]["status"] in until:
            break
        time.sleep(3)
    return d


def findings(d: dict) -> dict:
    return {f["agent"]: f["data"] for f in d["findings"]}


def report(checks) -> int:
    failed = 0
    for name, ok in checks:
        print(("PASS  " if ok else "FAIL  ") + name)
        failed += not ok
    return 1 if failed else 0
