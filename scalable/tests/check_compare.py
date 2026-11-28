"""Compare the two fixtures' latest analyses and assert the diff.
Run after check_fixture.py and check_cpio_fixture.py:  python tests/check_compare.py"""
import sys

import requests

from common import BASE, headers, report

jobs = requests.get(f"{BASE}/jobs", headers=headers(), timeout=30).json()["jobs"]


def latest(name):
    return next((j["id"] for j in jobs if j["firmware_filename"] == name and j["status"] in ("fast_done", "deep_queued", "deep_running", "done")), None)


a, b = latest("fixture.sqfs"), latest("fixture-cpio.bin")
if not (a and b):
    sys.exit("run check_fixture.py and check_cpio_fixture.py first (a finished job is needed for each)")


def compare(x, y):
    r = requests.get(f"{BASE}/jobs/{x}/compare/{y}", headers=headers(), timeout=30)
    r.raise_for_status()
    return r.json()


c, same = compare(a, b), compare(a, a)
names = lambda items: {i["name"] for i in items}
checks = [
    ("busybox and dnsmasq only in the baseline", {"busybox", "dnsmasq"} <= names(c["components"]["removed"])),
    ("dropbear only in the newer image", "dropbear" in names(c["components"]["added"])),
    ("hardening goes from 1 to 2 executables",
     bool(c["hardening"]) and c["hardening"]["old"]["executables"] == 1 and c["hardening"]["new"]["executables"] == 2),
    ("weak account moved from passwd to shadow",
     c["secrets"]["weak_accounts"] == {"added": ["root in etc/shadow"], "removed": ["root in etc/passwd"]}),
    ("chains differ", bool(c["chains"]["added"]) and bool(c["chains"]["removed"])),
    ("images are not identical", c["identical_image"] is False),
    ("an analysis compared with itself has no differences", same["total_changes"] == 0 and same["identical_image"] is True),
]
sys.exit(report(checks))
