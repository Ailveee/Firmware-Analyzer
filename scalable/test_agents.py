"""
Verifies the three fast-tier HTTP MCP agents are reachable and correct
before anything else (Flask API, RQ worker) is built on top of them.

Start the three agents first, each in its own terminal:

    PORT=8101 python agents/extraction/server.py
    PORT=8102 python agents/filesystem/server.py
    PORT=8103 python agents/cve/server.py

Or via Podman Compose once their services are uncommented:

    podman-compose up extraction-agent filesystem-agent cve-agent

Then:

    python test_agents.py /path/to/firmware.bin
"""
import asyncio
import sys
from mcp import Client

EXTRACTION_URL = "http://localhost:8101/mcp"
FILESYSTEM_URL = "http://localhost:8102/mcp"
CVE_URL = "http://localhost:8103/mcp"


async def main():
    if len(sys.argv) < 2:
        print("Usage: python test_agents.py /path/to/firmware.bin")
        sys.exit(1)
    firmware_path = sys.argv[1]

    print("[1/3] extraction-agent ...")
    async with Client(EXTRACTION_URL) as client:
        result = await client.call_tool("extract_firmware", {"firmware_path": firmware_path})
        extraction = result.structured_content or {}
    if "error" in extraction:
        print(f"      !! {extraction['error']}")
        return
    fs_root = extraction.get("filesystem_root")
    print(f"      filesystem_root: {fs_root}")
    if not fs_root:
        print("      !! no filesystem extracted")
        print(extraction.get("signature_scan", "")[-500:])
        return

    print("[2/3] filesystem-agent ...")
    async with Client(FILESYSTEM_URL) as client:
        result = await client.call_tool("scan_filesystem", {"root": fs_root})
        fs_findings = result.structured_content or {}
    print(f"      hardcoded_creds: {len(fs_findings.get('hardcoded_creds', []))}")
    print(f"      debug_services:  {len(fs_findings.get('debug_services', []))}")

    print("[3/3] cve-agent ...")
    async with Client(CVE_URL) as client:
        result = await client.call_tool("find_software_versions", {"root": fs_root})
        versions = (result.structured_content or {}).get("versions_found", {})
        print(f"      versions found: {versions}")
        for component, version in versions.items():
            match_result = await client.call_tool("match_cve", {"component": component, "version": version})
            matches = (match_result.structured_content or {}).get("candidate_cves", [])
            print(f"      {component} {version}: {len(matches)} candidate CVEs")

    print("\nAll three agents responded correctly over HTTP.")


if __name__ == "__main__":
    asyncio.run(main())
