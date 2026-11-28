"""Upload the cpio fixture and assert the findings.
Run from scalable/ with the stack up:  bash tests/make_fixture2.sh && python tests/check_cpio_fixture.py"""
import sys

from common import findings, report, upload_and_wait

d = upload_and_wait("firmware/fixture-cpio.bin")
data = findings(d)
ex, fs, sv, hd, cve = (data.get(k, {}) for k in ("extraction", "filesystem", "services", "hardening", "cve"))
hs = hd.get("summary", {})
drop = next((s for s in sv.get("services", []) if s["service"] == "dropbear"), {})
chains = d["exploit_chains"]
versions = cve.get("software_versions", {})

checks = [
    ("job finished", d["job"]["status"] in ("fast_done", "deep_queued", "deep_running", "done")),
    ("cpio extracted to a filesystem root", "cpio" in (ex.get("filesystem_root") or "")),
    ("two executables scored, one ARM and one MIPS",
     hs.get("executables") == 2 and set(hs.get("architectures", {})) == {"EM_ARM", "EM_MIPS"}),
    ("NX marker present only on the ARM binary", hs.get("no_nx") == 1),
    ("neither binary is PIE or has a canary", hs.get("no_pie") == 2 and hs.get("no_canary") == 2),
    ("MD5-hash account flagged", [a["user"] for a in fs.get("weak_accounts", [])] == ["root"]),
    ("dropbear 2019.78 detected", versions.get("dropbear") == "2019.78"),
    ("dropbear present with no startup evidence",
     drop.get("startup_evidence") == "none" and not sv.get("startup_files_checked")),
    ("debug chain is medium and says startup is not confirmed",
     any(c["statement"].startswith("Debug service") and c["severity"] == "medium"
         and "not confirmed" in c["statement"] for c in chains)),
]
code = report(checks)
if code:
    print("\njob error:", d["job"].get("error"))
    print("extraction root:", ex.get("filesystem_root"), "| stderr tail:", (ex.get("extraction_stderr_tail") or "")[-300:])
    print("hardening:", hd.get("summary") or hd)
    print("filesystem:", {k: v for k, v in fs.items() if k != "notes"})
    print("services:", sv.get("services"), "| startup files:", sv.get("startup_files_checked"))
    print("versions:", versions)
sys.exit(code)
