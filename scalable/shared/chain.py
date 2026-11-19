"""Exploit-chain correlation: a deterministic function of the findings, no LLM involved."""


def build_chain_scored(fs_findings: dict, cve_findings: list) -> list:
    """Return (statement, severity) pairs. Severity is 'high' | 'medium' | 'low'."""
    chains = []

    has_weak_account = bool(fs_findings.get("weak_accounts"))
    has_debug_service = bool(fs_findings.get("debug_services"))
    has_hardcoded_creds = bool(fs_findings.get("hardcoded_creds"))
    has_keys = bool(fs_findings.get("private_keys_found"))

    if has_debug_service and (has_weak_account or has_hardcoded_creds):
        chains.append((
            "Debug service (telnet/dropbear) reachable + weak/hardcoded credentials "
            "=> likely unauthenticated or trivially-authenticated remote shell access.",
            "high",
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
    if not chains:
        chains.append((
            "No high-confidence chain identified from this pass — findings below are still worth manual review.",
            "low",
        ))
    return chains


def build_chain(fs_findings: dict, cve_findings: list) -> list:
    """Statements only (the original interface)."""
    return [statement for statement, _ in build_chain_scored(fs_findings, cve_findings)]
