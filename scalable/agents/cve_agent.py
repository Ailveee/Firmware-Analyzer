"""
CVE Matcher Agent (MCP server)
Extracts recognizable software/version strings from the filesystem and queries
the NVD API for matching CVEs. Results are "indicative", not confirmed, since
version strings in firmware are often vendor-patched.
"""
import os
import re
import threading
import time
import requests
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("cve-agent")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))

# Sync tools run on worker threads in mcp v2, so NVD pacing must be shared.
MIN_INTERVAL = 0.6 if NVD_API_KEY else 6.0
_nvd_lock = threading.Lock()
_last_call = 0.0

VERSION_PATTERNS = {
    "busybox": re.compile(r'[Bb]us[yY]?[Bb]ox\s+v?(\d+\.\d+(\.\d+)?)'),
    "dropbear": re.compile(r'[Dd]ropbear[_\s]v?(\d+\.\d+)'),
    "openssl": re.compile(r'OpenSSL\s+(\d+\.\d+\.\d+)'),
    "uclibc": re.compile(r'uClibc\s+(\d+\.\d+\.\d+)'),
    "lighttpd": re.compile(r'lighttpd[/\s-](\d+\.\d+\.\d+)'),
    "dnsmasq": re.compile(r'[Dd]nsmasq(?:[- ]version)?[- ](\d+\.\d+)'),
    "curl": re.compile(r'curl/(\d+\.\d+\.\d+)'),
    "miniupnpd": re.compile(r'[Mm]ini[Uu][Pp][Nn][Pp]d[/\s](\d+\.\d+(?:\.\d+)?)'),
    "zlib": re.compile(r'(?:inflate|deflate) (\d+\.\d+\.\d+(?:\.\d+)?) Copyright'),
    "openssh": re.compile(r'OpenSSH_(\d+\.\d+)'),
}


def _nvd_get(params: dict) -> requests.Response:
    global _last_call
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    with _nvd_lock:
        wait = MIN_INTERVAL - (time.monotonic() - _last_call)
        if wait > 0:
            time.sleep(wait)
        try:
            return requests.get(NVD_API, params=params, headers=headers, timeout=15)
        finally:
            _last_call = time.monotonic()


@mcp.tool()
def find_software_versions(root: str) -> dict:
    """
    Scan binaries/configs under root for recognizable software version
    strings (busybox, dropbear, openssl, uclibc). Returns component -> version.
    """
    real = os.path.realpath(root) if root else ""
    if not real or not os.path.isdir(real) or os.path.commonpath([real, WORK_ROOT]) != WORK_ROOT:
        return {"error": f"Not a valid directory under {WORK_ROOT}: {root}"}

    found, where = {}, {}
    for dirpath, _, filenames in os.walk(real):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                if os.path.islink(fpath) or os.path.getsize(fpath) > 2_000_000:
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
                    where[component] = os.path.relpath(fpath, real)

        if len(found) == len(VERSION_PATTERNS):
            break

    cpes = {
        c: f"cpe:2.3:a:{CPE_NAMES[c][0]}:{CPE_NAMES[c][1]}:{v}:*:*:*:*:*:*:*"
        for c, v in found.items() if c in CPE_NAMES
    }
    return {"versions_found": found, "cpes": cpes, "found_in": where}


# NVD vendor/product names for the components we detect.
CPE_NAMES = {
    "busybox": ("busybox", "busybox"),
    "dropbear": ("matt_johnston", "dropbear_ssh_server"),
    "openssl": ("openssl", "openssl"),
    "uclibc": ("uclibc", "uclibc"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
    "curl": ("haxx", "curl"),
    "miniupnpd": ("miniupnp_project", "miniupnpd"),
    "zlib": ("zlib", "zlib"),
    "openssh": ("openbsd", "openssh"),
}


def _base_score(cve: dict):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            return metrics[key][0]["cvssData"].get("baseScore")
    return None


def _summarize(vulnerabilities: list) -> list:
    results = []
    for item in vulnerabilities:
        cve = item.get("cve", {})
        summary = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        results.append({"id": cve.get("id"), "summary": summary[:200], "cvss": _base_score(cve)})
    return results


@mcp.tool()
def match_cve(component: str, version: str) -> dict:
    """
    Query the NVD API for CVEs matching a component and version. Tries a
    structured CPE lookup first, then falls back to a keyword search.
    Returns the 5 highest-scoring candidates plus which method matched.
    Results are indicative, not confirmed exploitability.
    """
    attempts = []
    if component in CPE_NAMES:
        vendor, product = CPE_NAMES[component]
        attempts.append(("cpe", {
            "cpeName": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*",
            "resultsPerPage": 200,
        }))
    attempts.append(("keyword", {"keywordSearch": f"{component} {version}", "resultsPerPage": 20}))

    last_error = None
    for method, params in attempts:
        try:
            resp = _nvd_get(params)
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:
            last_error = f"{method}: {e}"
            continue
        results = _summarize(data.get("vulnerabilities", []))
        if results:
            results.sort(key=lambda c: c["cvss"] or 0, reverse=True)
            return {
                "component": component, "version": version,
                "match_method": method,
                "total_matches": data.get("totalResults", len(results)),
                "candidate_cves": results[:5],
            }

    if last_error:
        return {"component": component, "version": version, "error": last_error}
    return {"component": component, "version": version, "match_method": "none",
            "candidate_cves": []}


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8003")),
    )
