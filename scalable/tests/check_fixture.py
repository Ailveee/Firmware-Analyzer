"""Upload the synthetic fixture and assert the pipeline's findings.
Run from scalable/ with the stack up:  bash tests/make_fixture.sh && python tests/check_fixture.py"""
import os
import pathlib
import sys
import time

import requests

BASE = os.environ.get("API_URL", "http://localhost:8000")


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


headers = {"Authorization": f"Bearer {api_key()}"} if api_key() else {}
path = pathlib.Path("firmware/fixture.sqfs")
if not path.exists():
    sys.exit("firmware/fixture.sqfs missing: run bash tests/make_fixture.sh first")

with path.open("rb") as f:
    r = requests.post(f"{BASE}/jobs", files={"firmware": (path.name, f)}, headers=headers, timeout=60)
r.raise_for_status()
job_id = r.json()["id"]
print("job:", job_id)

d = {}
for _ in range(120):
    d = requests.get(f"{BASE}/jobs/{job_id}", headers=headers, timeout=30).json()
    if d["job"]["status"] in ("fast_done", "deep_queued", "deep_running", "done", "failed"):
        break
    time.sleep(3)

data = {f["agent"]: f["data"] for f in d["findings"]}
fs, sv, hd, cve = (data.get(k, {}) for k in ("filesystem", "services", "hardening", "cve"))
tel = next((s for s in sv.get("services", []) if s["service"] == "telnetd"), {})
chains = d["exploit_chains"]
versions = cve.get("software_versions", {})
hs = hd.get("summary", {})

checks = [
    ("job finished", d["job"]["status"] in ("fast_done", "deep_queued", "deep_running", "done")),
    ("text-file credential found", any(c["file"] == "etc/router.conf" for c in fs.get("hardcoded_creds", []))),
    ("text-file private key found", "etc/ssl/server.key" in fs.get("private_keys_found", [])),
    ("empty-password account flagged, shadowed one not", [a["user"] for a in fs.get("weak_accounts", [])] == ["root"]),
    ("telnetd start confirmed from init script", tel.get("startup_evidence") == "configured"),
    ("telnetd port taken from its arguments", tel.get("port") == 2323 and tel.get("port_source") == "argument"),
    ("busybox 1.19.4 detected", versions.get("busybox") == "1.19.4"),
    ("dnsmasq 2.78 detected", versions.get("dnsmasq") == "2.78"),
    ("hardened binary scored as hardened", hs.get("executables") == 1 and hs.get("no_canary") == 0 and hs.get("relro_full") == 1),
    ("high chain cites startup evidence", any(c["severity"] == "high" and "Startup evidence" in c["statement"] for c in chains)),
    ("no hardening chain for a hardened image", not any("hardening" in c["statement"].lower() for c in chains)),
    ("every chain carries evidence", bool(chains) and all(c.get("evidence") for c in chains)),
    ("startup evidence cites the init script", any("etc/init.d/rcS" in e["text"] for c in chains for e in (c.get("evidence") or []))),
]
failed = 0
for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
    failed += not ok
if failed:
    print("\njob error:", d["job"].get("error"))
    print("filesystem:", {k: v for k, v in fs.items() if k != "notes"})
    print("telnetd:", tel)
    print("versions:", versions, "| hardening:", hs)
sys.exit(1 if failed else 0)
