"""Exploit-chain correlation: a deterministic function of the findings, no LLM involved."""

RANK = {"high": 0, "medium": 1, "low": 2}


def _startup_note(services) -> str:
    """One sentence on whether the debug service is known to start at boot."""
    if not isinstance(services, dict) or "services" not in services:
        return ""
    debug = [s for s in services["services"] if s.get("debug")]
    configured = [s for s in debug if s.get("startup_evidence") == "configured"]
    if configured:
        s = configured[0]
        return f"Startup evidence: {s['service']} is launched from {s['evidence'][0]['file']}."
    weak = [s for s in debug if s.get("startup_evidence") == "weak"]
    if weak:
        s = weak[0]
        return (f"Weak evidence: {s['service']} is referenced inside {s['evidence'][0]['file']}; "
                f"confirm manually that it starts at boot.")

    files = list(dict.fromkeys(r["file"] for s in debug for r in s.get("referenced_by", [])))[:3]
    ref_note = (f" Other files that mention it (possible launchers, unconfirmed): {', '.join(files)}."
                if files else "")
    if services.get("startup_files_checked"):
        return "Note: no startup script launches it, so it may only run when started manually." + ref_note
    return ("Note: no startup scripts were found in this image, so whether it starts at boot "
            "is not confirmed." + ref_note)


def _debug_configured(services) -> bool:
    if not isinstance(services, dict):
        return False
    return any(s.get("debug") and s.get("startup_evidence") == "configured"
               for s in services.get("services", []))


def build_chain_scored(fs_findings: dict, cve_findings: list, services=None, hardening=None) -> list:
    """Return (statement, severity) pairs, highest severity first."""
    chains = []

    has_weak_account = bool(fs_findings.get("weak_accounts"))
    has_debug_service = bool(fs_findings.get("debug_services"))
    has_hardcoded_creds = bool(fs_findings.get("hardcoded_creds"))
    has_keys = bool(fs_findings.get("private_keys_found"))

    if has_debug_service and (has_weak_account or has_hardcoded_creds):
        statement = (
            "Debug service (telnet/dropbear) present + weak/hardcoded credentials "
            "=> potential unauthenticated or trivially-authenticated remote shell access if it is enabled."
        )
        chains.append((f"{statement} {_startup_note(services)}".strip(),
                       "high" if _debug_configured(services) else "medium"))
    elif has_debug_service:
        chains.append((
            "Debug service (telnet/dropbear) present: a cleartext or weakly-protected remote shell "
            "if it is enabled. No credentials were found in text files. "
            + _startup_note(services).strip(),
            "low",
        ))
    if has_keys:
        chains.append((
            "Embedded private key found in filesystem => if reused across devices of the "
            "same model, compromises SSH/TLS trust for the whole product line.",
            "medium",
        ))
    for cve in cve_findings:
        candidates = [c for c in cve.get("candidate_cves", []) if c.get("cvss")]
        top = [c for c in candidates if c["cvss"] >= 7.0][:3]
        if not top:
            continue
        total = cve.get("total_matches", len(candidates))
        listed = ", ".join(f"{c['id']} (CVSS {c['cvss']})" for c in top)
        chains.append((
            f"{cve['component']} {cve['version']} falls in the affected range of {total} known CVEs; "
            f"highest-scored candidates: {listed}. Indicative only: vendors often backport "
            f"fixes without changing the version string.",
            "high" if top[0]["cvss"] >= 9.0 else "medium",
        ))

    summary = hardening.get("summary") if isinstance(hardening, dict) else None
    if summary and summary.get("executables") and (
            summary["no_canary"] or summary["no_nx"] or summary["no_pie"] or summary["relro_none"]):
        n = summary["executables"]
        parts = [f"{summary['no_canary']} of {n} have no stack canary",
                 f"{summary['no_nx']} have no NX marker",
                 f"{summary['no_pie']} are not PIE", f"{summary['relro_none']} have no RELRO"]
        chains.append((
            "Binary hardening is weak across the image: " + ", ".join(parts) +
            " => memory-corruption bugs in these binaries (such as the CVE candidates above) "
            "are easier to turn into code execution.",
            "medium" if summary["no_canary"] / n >= 0.8 else "low",
        ))

    if not chains:
        chains.append((
            "No high-confidence chain identified from this pass — findings below are still worth manual review.",
            "low",
        ))
    chains.sort(key=lambda c: RANK[c[1]])
    return chains


def build_chain(fs_findings: dict, cve_findings: list) -> list:
    """Statements only (the original interface)."""
    return [statement for statement, _ in build_chain_scored(fs_findings, cve_findings)]
