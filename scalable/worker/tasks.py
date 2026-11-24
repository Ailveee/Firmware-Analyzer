"""
Fast-tier RQ task: extraction -> filesystem scan -> (boot services | hardening | CVE match
concurrently) -> exploit chain. RQ tasks are sync, but the MCP client is async, so the agent
calls run inside asyncio.run() (a known seam; see CONTEXT.md).
"""
import asyncio
import json
import os

import psycopg
from mcp import Client
from psycopg.types.json import Jsonb

from shared.chain import build_chain_scored

DATABASE_URL = os.environ["DATABASE_URL"]
EXTRACTION_URL = os.environ.get("EXTRACTION_AGENT_URL", "http://extraction-agent:8101/mcp")
FILESYSTEM_URL = os.environ.get("FILESYSTEM_AGENT_URL", "http://filesystem-agent:8102/mcp")
CVE_URL = os.environ.get("CVE_AGENT_URL", "http://cve-agent:8103/mcp")
HARDENING_URL = os.environ.get("HARDENING_AGENT_URL", "http://hardening-agent:8104/mcp")
SERVICES_URL = os.environ.get("SERVICES_AGENT_URL", "http://services-agent:8105/mcp")
FIRMWARE_DIR = os.environ.get("FIRMWARE_DIR", "/firmware")
CACHE_TTL_DAYS = int(os.environ.get("CVE_CACHE_TTL_DAYS", "30"))


class PipelineError(Exception):
    pass


async def _call(url: str, tool: str, args: dict) -> dict:
    async with Client(url) as client:
        result = await client.call_tool(tool, args)
        text = result.content[0].text if result.content else "{}"
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw": text}


def _save_finding(conn, job_id: str, agent: str, data: dict) -> None:
    conn.execute(
        "INSERT INTO findings (job_id, tier, agent, data) VALUES (%s, 'fast', %s, %s)",
        (job_id, agent, Jsonb(data)),
    )


def _cache_get(conn, component: str, version: str):
    row = conn.execute(
        "SELECT response FROM cve_cache WHERE component = %s AND version = %s "
        "AND fetched_at > now() - make_interval(days => %s)",
        (component, version, CACHE_TTL_DAYS),
    ).fetchone()
    return row[0] if row else None


def _cache_put(conn, component: str, version: str, response: dict) -> None:
    conn.execute(
        "INSERT INTO cve_cache (component, version, response) VALUES (%s, %s, %s) "
        "ON CONFLICT (component, version) DO UPDATE "
        "SET response = EXCLUDED.response, fetched_at = now()",
        (component, version, Jsonb(response)),
    )


async def _optional_stage(conn, job_id: str, agent: str, url: str, tool: str, root: str) -> dict:
    """A stage whose failure is recorded as a finding but does not fail the job."""
    try:
        data = await _call(url, tool, {"root": root})
    except Exception as e:
        data = {"error": f"{type(e).__name__}: {e}"[:500]}
    _save_finding(conn, job_id, agent, data)
    return data


async def _cve_stage(conn, job_id: str, fs_root: str) -> list:
    versions_resp = await _call(CVE_URL, "find_software_versions", {"root": fs_root})
    if "error" in versions_resp:
        raise PipelineError(f"version scan: {versions_resp['error']}")
    versions = versions_resp.get("versions_found", {})

    cve_results = []
    for component, version in versions.items():
        match = _cache_get(conn, component, version)
        if match is None:
            match = await _call(CVE_URL, "match_cve", {"component": component, "version": version})
            # Only cache real, non-empty answers: an NVD error or an empty search
            # shouldn't stick for 30 days.
            if "error" not in match and match.get("candidate_cves"):
                _cache_put(conn, component, version, match)
        cve_results.append({**match, "found_in": versions_resp.get("found_in", {}).get(component)})
    _save_finding(conn, job_id, "cve", {
        "software_versions": versions,
        "cpes": versions_resp.get("cpes", {}),
        "cve_matches": cve_results,
    })
    return cve_results


async def _pipeline(conn, job_id: str) -> None:
    firmware_path = os.path.join(FIRMWARE_DIR, f"{job_id}.bin")

    extraction = await _call(EXTRACTION_URL, "extract_firmware",
                             {"firmware_path": firmware_path, "job_id": job_id})
    if "error" in extraction:
        raise PipelineError(f"extraction: {extraction['error']}")
    _save_finding(conn, job_id, "extraction", extraction)
    fs_root = extraction.get("filesystem_root")
    if not fs_root:
        raise PipelineError("binwalk ran but no filesystem was extracted")

    fs_findings = await _call(FILESYSTEM_URL, "scan_filesystem", {"root": fs_root})
    if "error" in fs_findings:
        raise PipelineError(f"filesystem scan: {fs_findings['error']}")
    _save_finding(conn, job_id, "filesystem", fs_findings)

    # These three are independent; each saves its own finding as soon as it finishes.
    services, hardening, cve_results = await asyncio.gather(
        _optional_stage(conn, job_id, "services", SERVICES_URL, "find_boot_services", fs_root),
        _optional_stage(conn, job_id, "hardening", HARDENING_URL, "check_hardening", fs_root),
        _cve_stage(conn, job_id, fs_root),
    )

    for statement, severity, evidence in build_chain_scored(fs_findings, cve_results, services, hardening):
        conn.execute(
            "INSERT INTO exploit_chains (job_id, statement, severity, evidence) VALUES (%s, %s, %s, %s)",
            (job_id, statement, severity, Jsonb(evidence)),
        )
    conn.execute(
        "UPDATE jobs SET status = 'fast_done', fast_tier_completed_at = now() WHERE id = %s",
        (job_id,),
    )


def run_fast_tier(job_id: str) -> None:
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        conn.execute("UPDATE jobs SET status = 'fast_running' WHERE id = %s", (job_id,))
        try:
            asyncio.run(_pipeline(conn, job_id))
        except Exception as e:
            conn.execute(
                "UPDATE jobs SET status = 'failed', error = %s WHERE id = %s",
                (f"{type(e).__name__}: {e}"[:2000], job_id),
            )
