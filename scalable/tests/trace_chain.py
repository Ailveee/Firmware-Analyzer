"""Trace one exploit chain back to the raw agent output behind each piece of its evidence.
Usage (from scalable/):  python3 tests/trace_chain.py <job_id> [chain_number]"""
import json
import re
import sys

import requests

from common import BASE, headers

if len(sys.argv) < 2:
    sys.exit(__doc__)
job_id = sys.argv[1]
n = int(sys.argv[2]) if len(sys.argv) > 2 else 1

d = requests.get(f"{BASE}/jobs/{job_id}", headers=headers(), timeout=30).json()
if "job" not in d:
    sys.exit(f"job not found: {d}")
chains = d["exploit_chains"]
if not chains or not 1 <= n <= len(chains):
    sys.exit(f"this job has {len(chains)} chains; pick a number between 1 and {len(chains)}")
chain = chains[n - 1]
raw = {f["agent"]: f["data"] for f in d["findings"]}

print(f"job {job_id}  |  {d['job']['firmware_filename']}  |  status {d['job']['status']}")
print(f"\nCHAIN {n} of {len(chains)}  [{chain['severity']}]")
print(f"  {chain['statement']}")
print("\n(stored in the exploit_chains table: statement, severity, evidence as JSON)")

evidence = chain.get("evidence") or []
if not evidence:
    print("\nthis chain carries no evidence (it was stored before evidence existed, or it is the 'no chain' note)")
for i, e in enumerate(evidence, 1):
    print(f"\n--- evidence {i}: from the '{e['source']}' agent")
    print(f"    {e['text']}")
    data = raw.get(e["source"])
    if data is None:
        print("    (no stored finding for that agent)")
        continue
    tokens = set(re.findall(r"[\w.\-]+/[\w./\-]+", e["text"])) | set(re.findall(r"CVE-\d+-\d+", e["text"]))
    lines = json.dumps(data, indent=1).splitlines()
    hits = [(k, l) for k, l in enumerate(lines, 1) if any(t in l for t in tokens)] if tokens else []
    if hits:
        print(f"    raw finding ('{e['source']}' row in the findings table), lines that mention it:")
        for k, l in hits[:4]:
            print(f"      line {k:>4}: {l.strip()[:150]}")
    else:
        print(f"    no path or CVE id to search for; the finding's top-level keys are: {list(data)[:8]}")
