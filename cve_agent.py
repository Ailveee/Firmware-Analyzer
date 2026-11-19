"""
CVE Matcher Agent (MCP server)
Extracts recognizable software/version strings from the filesystem
(busybox, dropbear, openssl, uclibc, etc.) and queries the NVD API
for matching CVEs. Flags results as "indicative" rather than confirmed,
since version strings in firmware are often vendor-patched.

Run standalone to test:
    python cve_agent.py

Note: needs outbound internet access to services.nvd.nist.gov
"""
import os
import re
import time
import requests
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("cve-agent")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Lightweight, high-signal patterns for common embedded-Linux components.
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
    strings (busybox, dropbear, openssl, uclibc). Returns a dict of
    component -> version found.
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

    time.sleep(1)  # be polite to the public NVD rate limit
    return {"component": component, "version": version, "candidate_cves": results}


if __name__ == "__main__":
    mcp.run(transport="stdio")