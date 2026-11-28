"""Run the deep tier on the first fixture and assert what comes back (the stack needs DEEP_TIER=1).
Run from scalable/:  python3 tests/check_deep.py"""
import sys

from common import report, upload_and_wait

d = upload_and_wait("firmware/fixture.sqfs", timeout_s=1500, until=("done", "failed"))
g = next((f for f in d["findings"] if f["agent"] == "ghidra"), None)
data = (g or {}).get("data") or {}
analyzed = data.get("analyzed", [])

checks = [
    ("job reached done", d["job"]["status"] == "done"),
    ("ghidra finding stored in the deep tier", bool(g) and g["tier"] == "deep"),
    ("no deep-tier error", bool(g) and "error" not in data),
    ("at least one binary analyzed", len(analyzed) >= 1),
    ("Ghidra found functions in every analyzed binary", bool(analyzed) and all(a.get("functions", 0) > 0 for a in analyzed)),
    ("selection reasons recorded", bool(analyzed) and all(a.get("reasons") for a in analyzed)),
    ("Ghidra version reported", bool(data.get("ghidra_version"))),
]
code = report(checks)
if code:
    print("\njob:", d["job"])
    print("deep finding:", str(data)[:1500])
sys.exit(code)
