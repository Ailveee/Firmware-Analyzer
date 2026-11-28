"""Deep tier positive control: a toy network daemon that calls strcpy, sprintf and system.
Run from scalable/ with DEEP_TIER=1 after:  bash tests/make_fixture3.sh && python3 tests/check_deep_fixture.py"""
import sys

from common import findings, report, upload_and_wait

d = upload_and_wait("firmware/fixture-deep.bin", timeout_s=1500, until=("done", "failed"))
g = findings(d).get("ghidra", {})
demod = next((a for a in g.get("analyzed", []) if a["file"] == "usr/sbin/demod"), {})
risky = {r["callee"]: r for r in demod.get("risky", [])}
chains = d["exploit_chains"]
evidence = lambda c: " ".join(e["text"] for e in (c.get("evidence") or []))
in_main = lambda name: any(s.get("caller") == "main" for s in risky.get(name, {}).get("sites", []))

checks = [
    ("job reached done", d["job"]["status"] == "done"),
    ("demod was selected and analyzed", bool(demod)),
    ("selected because it imports socket functions", any("socket" in r for r in demod.get("reasons", []))),
    ("network-facing with the expected imports",
     demod.get("network_facing") is True
     and {"socket", "bind", "listen", "accept", "recv"} <= set(demod.get("network_imports", []))),
    ("strcpy, sprintf and system referenced once each",
     all(risky.get(n, {}).get("count") == 1 for n in ("strcpy", "sprintf", "system"))),
    ("every call site is in main", all(in_main(n) for n in ("strcpy", "sprintf", "system"))),
    ("categories are right",
     risky.get("strcpy", {}).get("category") == "unbounded_copy" and risky.get("system", {}).get("category") == "command_exec"),
    ("unbounded-copy chain with evidence",
     any("unbounded string functions" in c["statement"] and c["severity"] == "medium" and "usr/sbin/demod" in evidence(c) for c in chains)),
    ("command-execution chain with evidence",
     any("command-execution functions" in c["statement"] and "usr/sbin/demod" in evidence(c) for c in chains)),
]
code = report(checks)
if code:
    print("\njob:", d["job"])
    print("demod:", demod)
    print("analyzed files:", [a["file"] for a in g.get("analyzed", [])], "| skipped:", g.get("skipped"), "| error:", g.get("error"))
sys.exit(code)
