"""Run extract -> scan -> versions -> CVEs against the agents over HTTP."""
import asyncio, json, sys
from mcp import Client

PORTS = {"extract": 8101, "scan": 8102, "cve": 8103}

async def call(port, tool, args):
    async with Client(f"http://localhost:{port}/mcp") as c:
        r = await c.call_tool(tool, args)
        return json.loads(r.content[0].text)

async def main(firmware_path):
    ex = await call(PORTS["extract"], "extract_firmware", {"firmware_path": firmware_path})
    if "error" in ex:
        sys.exit(f"extraction failed: {ex['error']}")
    root = ex["filesystem_root"]
    print("filesystem_root:", root)

    fs = await call(PORTS["scan"], "scan_filesystem", {"root": root})
    print("credential hits:", [h["file"] for h in fs["hardcoded_creds"]])
    print("private keys:   ", fs["private_keys_found"])
    print("debug services: ", fs["debug_services"])

    vers = (await call(PORTS["cve"], "find_software_versions", {"root": root}))["versions_found"]
    print("versions:", vers)
    for comp, ver in vers.items():
        res = await call(PORTS["cve"], "match_cve", {"component": comp, "version": ver})
        print(f"  {comp} {ver}:", [(c["id"], c["cvss"]) for c in res.get("candidate_cves", [])] or res)

asyncio.run(main(sys.argv[1]))
