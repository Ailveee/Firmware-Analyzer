"""
CVE Matcher Agent — HTTP MCP server (mcp v2, streamable-http transport).

Same tool logic as the stdio demo version (../../../cve_agent.py);
only the transport changed. Postgres-backed caching (cve_cache table)
is planned but not yet wired in here — still queries NVD on every call.

Run standalone:

    PORT=8103 python server.py

Then reachable at http://localhost:8103/mcp
"""
import os
import re
import time
import requests
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("cve-agent")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

VERSION_PATTERNS = {
    "busybox": re.compile(r'[Bb]us[yY]?[Bb]ox\s+v?(\d+\.\d+(\.\d+)?)'),
    "dropbear": re.compile(r'[Dd]ropbear[_\s]v?(\d+\.\d+)'),
    "openssl": re.compile(r'OpenSSL\s+(\d+\.\d+\.\d+)'),
    "uclibc": re.compile(r'uClibc\s+(\d+\.\d+\.\d+)'),
}


@mcp.tool()
def find_software_versions(root: str) -> dict:
    """
    Scan binaries/configs under root for recognizable software version
    strings (busybox, dropbear, openssl, uclibc).
    """
    found = {}
    if not root or not os.path.isdir(root):
        return {"error": f"Not a valid directory: {root}"}

    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                if os.path.getsize(fpath) > 2_000_000:
                    continue
                with open(fpath, "rb") as f:
                    blob = f.read().decode("latin-1", errors="ignore")
            except Exception:
                continue

            for component, pattern in VERSION_PATTERNS.items():
                if component in found:
                    continue
                m = pattern.search(blob)
                if m:
                    found[component] = m.group(1)

        if len(found) == len(VERSION_PATTERNS):
            break

    return {"versions_found": found}


@mcp.tool()
def match_cve(component: str, version: str) -> dict:
    """
    Query the NVD API for CVEs matching a component name and version.
    Returns up to 5 candidate CVEs with id, summary, and severity.
    Results are indicative, not confirmed exploitability.
    """
    params = {"keywordSearch": f"{component} {version}", "resultsPerPage": 5}
    try:
        resp = requests.get(NVD_API, params=params, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        return {"component": component, "version": version, "error": str(e)}

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        descriptions = cve.get("descriptions", [])
        summary = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        severity = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                severity = metrics[key][0]["cvssData"].get("baseScore")
                break
        results.append({"id": cve_id, "summary": summary[:200], "cvss": severity})

    time.sleep(1)
    return {"component": component, "version": version, "candidate_cves": results}


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8103))
    mcp.run(transport="streamable-http", host="0.0.0.0", port=port)
