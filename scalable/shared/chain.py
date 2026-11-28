"""Exploit-chain correlation: a deterministic function of the findings, no LLM involved.
Every chain carries an evidence list pointing at the exact findings it was built from."""

RANK = {"high": 0, "medium": 1, "low": 2}


def _ev(source: str, text: str) -> dict:
    return {"source": source, "text": text}


def _debug_services(services) -> list:
    if not isinstance(services, dict):
        return []
    return [s for s in services.get("services", []) if s.get("debug")]


def _debug_configured(services) -> bool:
    return any(s.get("startup_evidence") == "configured" for s in _debug_services(services))


def _configured(services, name) -> bool:
    return any(s["service"] == name and s.get("startup_evidence") == "configured" for s in _debug_services(services))


def _startup_note(services) -> str:
    """One sentence on whether the debug service is known to start at boot."""
    if not isinstance(services, dict) or "services" not in services:
        return ""
    debug = _debug_services(services)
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


def _startup_evidence(services) -> list:
    out = []
    for s in _debug_services(services):
        name, status = s["service"], s.get("startup_evidence")
        ev = (s.get("evidence") or [None])[0]
        if status == "configured" and ev:
            where = f"{ev['file']}:{ev['lineno']}" if ev.get("lineno") else ev["file"]
            line = f" — {ev['line']}" if ev.get("line") else ""
            out.append(_ev("services", f"{name} launched from {where}{line}"))
        elif status == "weak" and ev:
            out.append(_ev("services", f"{name} name appears inside {ev['file']} (weak evidence)"))
        else:
            where = (s.get("binary_paths") or ["unknown path"])[0]
            out.append(_ev("services", f"{name} present at {where}; no startup evidence found"))
    return out


def build_chain_scored(fs_findings: dict, cve_findings: list, services=None, hardening=None) -> list:
    """Return (statement, severity, evidence) triples, highest severity first."""
    chains = []

    creds = fs_findings.get("hardcoded_creds", [])
    weak = fs_findings.get("weak_accounts", [])
    keys = fs_findings.get("private_keys_found", [])
    debug_files = fs_findings.get("debug_services", [])

    debug_ev = [_ev("filesystem", f"debug service file: {f}") for f in debug_files[:3]]

    if debug_files and (weak or creds):
        statement = (
            "Debug service (telnet/dropbear) present + weak/hardcoded credentials "
            "=> potential unauthenticated or trivially-authenticated remote shell access if it is enabled."
        )
        evidence = list(debug_ev)
        evidence += [_ev("filesystem", f"credential pattern in text file {c['file']}: {c['match_context']}")
                     for c in creds[:3]]
        evidence += [_ev("filesystem", f"account '{a['user']}' in {a['file']} (password field: {a['field']})")
                     for a in weak[:3]]
        evidence += _startup_evidence(services)
        chains.append((
            f"{statement} {_startup_note(services)}".strip(),
            "high" if _debug_configured(services) else "medium",
            evidence,
        ))
    elif debug_files:
        telnet = any("telnetd" in f.lower() for f in debug_files)
        kind = ("Telnet daemon present: a cleartext remote shell if it is enabled."
                if telnet else
                "SSH server (dropbear) present: remote access if it is enabled; check for default or weak credentials.")
        chains.append((
            kind + " No credentials were found in text files. " + _startup_note(services).strip(),
            "medium" if telnet and _configured(services, "telnetd") else "low",
            debug_ev + _startup_evidence(services),
        ))

    if keys:
        chains.append((
            "Embedded private key found in filesystem => if reused across devices of the "
            "same model, compromises SSH/TLS trust for the whole product line.",
            "medium",
            [_ev("filesystem", f"private key marker in text file: {k}") for k in keys[:3]],
        ))

    for cve in cve_findings:
        candidates = [c for c in cve.get("candidate_cves", []) if c.get("cvss")]
        top = [c for c in candidates if c["cvss"] >= 7.0][:3]
        if not top:
            continue
        total = cve.get("total_matches", len(candidates))
        listed = ", ".join(f"{c['id']} (CVSS {c['cvss']})" for c in top)
        found = f" in {cve['found_in']}" if cve.get("found_in") else ""
        evidence = [
            _ev("cve", f"{cve['component']} {cve['version']} detected{found}"),
            _ev("cve", f"NVD {cve.get('match_method', 'unknown')} lookup: {total} matching CVEs"),
        ] + [_ev("cve", f"{c['id']} (CVSS {c['cvss']}): {(c.get('summary') or '')[:140]}") for c in top]
        chains.append((
            f"{cve['component']} {cve['version']} falls in the affected range of {total} known CVEs; "
            f"highest-scored candidates: {listed}. Indicative only: vendors often backport "
            f"fixes without changing the version string.",
            "medium",   # version-range candidates are unconfirmed; high is reserved for confirmed exposure
            evidence,
        ))

    summary = hardening.get("summary") if isinstance(hardening, dict) else None
    if summary and summary.get("executables") and (
            summary["no_canary"] or summary["no_nx"] or summary["no_pie"] or summary["relro_none"]):
        n = summary["executables"]
        arch = ", ".join(f"{k} ×{v}" for k, v in summary.get("architectures", {}).items())
        parts = [f"{summary['no_canary']} of {n} have no stack canary",
                 f"{summary['no_nx']} have no NX marker",
                 f"{summary['no_pie']} are not PIE", f"{summary['relro_none']} have no RELRO"]
        chains.append((
            "Binary hardening is weak across the image: " + ", ".join(parts) +
            " => memory-corruption bugs in these binaries (such as the CVE candidates above) "
            "are easier to turn into code execution.",
            "medium" if summary["no_canary"] / n >= 0.8 else "low",
            [_ev("hardening", f"{n} ELF executables analyzed ({arch}); "
                              f"{summary.get('shared_objects', 0)} shared libraries not scored"),
             _ev("hardening", f"{summary['no_canary']} without stack canary, {summary['no_nx']} without "
                              f"NX marker, {summary['no_pie']} not PIE, {summary['relro_none']} without RELRO")],
        ))

    if not chains:
        chains.append((
            "No high-confidence chain identified from this pass — findings below are still worth manual review.",
            "low",
            [],
        ))
    chains.sort(key=lambda c: RANK[c[1]])
    return chains


def build_chain(fs_findings: dict, cve_findings: list) -> list:
    """Statements only (the original interface)."""
    return [c[0] for c in build_chain_scored(fs_findings, cve_findings)]


def build_deep_chains(ghidra) -> list:
    """Chains from the Ghidra agent's output. They are review leads, never confirmed vulnerabilities."""
    if not isinstance(ghidra, dict) or not ghidra.get("analyzed"):
        return []
    copy_hits, exec_hits = [], []
    for a in ghidra["analyzed"]:
        if not a.get("network_facing"):
            continue
        for r in a.get("risky", []):
            (copy_hits if r["category"] == "unbounded_copy" else exec_hits).append((a["file"], r))
    analyzed = f"{len(ghidra['analyzed'])} of {ghidra.get('candidates_considered', '?')} executables analyzed"
    chains = []
    for hits, kind, lead in ((copy_hits, "unbounded string functions", "classic memory-corruption review leads"),
                             (exec_hits, "command-execution functions", "command-injection review leads")):
        if not hits:
            continue
        by_file = {}
        for f, r in hits:
            by_file.setdefault(f, []).append(f"{r['callee']} ×{r['count']}")
        def tag(f):
            base = f.rsplit("/", 1)[-1]
            return " [multi-call binary: only some applets run]" if ("busybox" in base or "multi" in base) else ""

        listed = "; ".join(f"{f}{tag(f)} ({', '.join(c)})" for f, c in sorted(by_file.items()))
        evidence = [_ev("ghidra", analyzed)]
        for f, r in hits[:6]:
            site = (r.get("sites") or [{}])[0]
            where = f" (e.g. {site['caller']} at {site['address']})" if site.get("caller") else ""
            evidence.append(_ev("ghidra", f"{f}: {r['callee']} referenced {r['count']} times{where}"))
        chains.append((
            f"Network-facing binaries reference {kind}: {listed} => {lead}, not confirmed vulnerabilities. "
            f"Static references only; nothing was executed.",
            "medium", evidence,
        ))
    return chains
