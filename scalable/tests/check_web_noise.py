"""Regression for the first real vendor image: password-like names in web UI code are not credentials.
Run from scalable/:  bash tests/make_fixture4.sh && python3 tests/check_web_noise.py"""
import sys

from common import findings, report, upload_and_wait

d = upload_and_wait("firmware/fixture-web.bin")
fs = findings(d).get("filesystem", {})
chains = d["exploit_chains"]
checks = [
    ("job finished", d["job"]["status"] in ("fast_done", "deep_queued", "deep_running", "done")),
    ("password-like names in HTML/JS are not credentials", fs.get("hardcoded_creds") == []),
    ("both web files are counted as ignored", fs.get("web_assets_skipped") == 2),
    ("no chain claims weak or hardcoded credentials", not any("weak/hardcoded" in c["statement"] for c in chains)),
    ("dropbear is described as an SSH server, low severity",
     any(c["statement"].startswith("SSH server (dropbear) present") and c["severity"] == "low" for c in chains)),
    ("the chain cites the init script",
     any("etc/init.d/rcS" in e["text"] for c in chains for e in (c.get("evidence") or []))),
]
code = report(checks)
if code:
    print("\nfilesystem:", {k: v for k, v in fs.items() if k != "notes"})
    print("chains:", [(c["severity"], c["statement"][:90]) for c in chains])
sys.exit(code)
