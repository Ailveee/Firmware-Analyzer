"""
Orchestrator
Connects to the three MCP agents (extraction, filesystem, cve) over stdio,
runs them in sequence against a firmware image, and builds a simple
exploit-chain narrative from the combined findings.

Usage:
    python orchestrator.py /path/to/firmware.bin

Requires: pip install mcp requests
"""
import asyncio
import json
import sys
from contextlib import AsyncExitStack

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def call_agent(script_name: str, tool_name: str, args: dict):
    params = StdioServerParameters(command=sys.executable, args=[script_name])
    async with AsyncExitStack() as stack:
        read, write = await stack.enter_async_context(stdio_client(params))
        session = await stack.enter_async_context(ClientSession(read, write))
        await session.initialize()
        result = await session.call_tool(tool_name, args)
        # result.content is a list of content blocks; grab text and parse JSON
        text = result.content[0].text if result.content else "{}"
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw": text}


def build_chain(fs_findings: dict, cve_findings: list) -> list:
    """Stitch findings into plain-English exploit chain statements."""
    chains = []

    has_weak_account = bool(fs_findings.get("weak_accounts"))
    has_debug_service = bool(fs_findings.get("debug_services"))
    has_hardcoded_creds = bool(fs_findings.get("hardcoded_creds"))
    has_keys = bool(fs_findings.get("private_keys_found"))

    if has_debug_service and (has_weak_account or has_hardcoded_creds):
        chains.append(
            "Debug service (telnet/dropbear) reachable + weak/hardcoded credentials "
            "=> likely unauthenticated or trivially-authenticated remote shell access."
        )
    if has_keys:
        chains.append(
            "Embedded private key found in filesystem => if reused across devices of the "
            "same model, compromises SSH/TLS trust for the whole product line."
        )
    for cve in cve_findings:
        for c in cve.get("candidate_cves", []):
            if c.get("cvss") and c["cvss"] >= 7.0:
                chains.append(
                    f"{cve['component']} {cve['version']} has candidate CVE {c['id']} "
                    f"(CVSS {c['cvss']}) — combined with local filesystem access, this "
                    f"raises the severity of any exposed service running it."
                )
    if not chains:
        chains.append("No high-confidence chain identified from this pass — findings below are still worth manual review.")
    return chains


async def main():
    if len(sys.argv) < 2:
        print("Usage: python orchestrator.py /path/to/firmware.bin")
        sys.exit(1)

    firmware_path = sys.argv[1]

    print("=" * 60)
    print("MULTI-AGENT FIRMWARE ANALYZER")
    print("=" * 60)

    print("\n[1/3] Extraction Agent: extracting firmware...")
    extraction = await call_agent("extraction_agent.py", "extract_firmware", {"firmware_path": firmware_path})
    if "error" in extraction:
        print(f"      !! Extraction agent error: {extraction['error']}")
        return
    fs_root = extraction.get("filesystem_root")
    print(f"      -> filesystem root: {fs_root}")
    if not fs_root:
        print("      !! binwalk ran but no filesystem was extracted.")
        stderr = extraction.get("extraction_stderr_tail", "")
        if stderr.strip():
            print("      -- extraction stderr --")
            print(stderr)
        print("      -- signature scan --")
        print(extraction.get("signature_scan", "")[-1000:])
        return

    print("\n[2/3] Filesystem Agent: scanning for creds, keys, debug services...")
    fs_findings = await call_agent("filesystem_agent.py", "scan_filesystem", {"root": fs_root})
    print(f"      -> hardcoded creds: {len(fs_findings.get('hardcoded_creds', []))}")
    print(f"      -> weak accounts:   {len(fs_findings.get('weak_accounts', []))}")
    print(f"      -> private keys:    {len(fs_findings.get('private_keys_found', []))}")
    print(f"      -> debug services:  {len(fs_findings.get('debug_services', []))}")

    print("\n[3/3] CVE Agent: identifying software versions + matching CVEs...")
    versions = await call_agent("cve_agent.py", "find_software_versions", {"root": fs_root})
    cve_results = []
    for component, version in versions.get("versions_found", {}).items():
        print(f"      -> found {component} {version}, querying NVD...")
        match = await call_agent("cve_agent.py", "match_cve", {"component": component, "version": version})
        cve_results.append(match)

    print("\n" + "=" * 60)
    print("EXPLOIT CHAIN ANALYSIS")
    print("=" * 60)
    for i, chain in enumerate(build_chain(fs_findings, cve_results), 1):
        print(f"  {i}. {chain}")

    print("\n" + "=" * 60)
    print("FULL FINDINGS (JSON)")
    print("=" * 60)
    report = {
        "firmware": firmware_path,
        "filesystem_root": fs_root,
        "filesystem_findings": fs_findings,
        "software_versions": versions.get("versions_found", {}),
        "cve_matches": cve_results,
    }
    out_path = "report.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"Full report written to {out_path}")


if __name__ == "__main__":
    asyncio.run(main())
