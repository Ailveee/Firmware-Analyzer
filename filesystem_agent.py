"""
Filesystem Agent (MCP server)
Scans an extracted firmware filesystem for classic IoT weaknesses:
hardcoded credentials, weak /etc/passwd hashes, private keys,
and debug services (telnet/dropbear) left enabled.

Run standalone to test:
    python filesystem_agent.py
"""
import os
import re
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("filesystem-agent")

CRED_PATTERNS = [
    re.compile(r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?[^"\'\s]{3,}'),
    re.compile(r'(?i)(api[_-]?key|secret|token)\s*[:=]\s*["\']?[A-Za-z0-9+/_\-]{8,}'),
]
PASSWD_LINE = re.compile(r'^([^:]+):([^:]*):(\d+):(\d+):')
KEY_MARKERS = ["-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----",
               "-----BEGIN DSA PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----"]
DEBUG_SERVICE_FILES = ["inetd.conf", "xinetd.conf", "telnetd", "dropbear"]


@mcp.tool()
def scan_filesystem(root: str) -> dict:
    """
    Walk the extracted firmware filesystem and report credential exposure,
    weak/no-password accounts, embedded private keys, and debug services
    (telnet/dropbear) referenced in init/config files.
    """
    if not root or not os.path.isdir(root):
        return {"error": f"Not a valid directory: {root}"}

    findings = {
        "hardcoded_creds": [],
        "weak_accounts": [],
        "private_keys_found": [],
        "debug_services": [],
    }

    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            rel = os.path.relpath(fpath, root)

            # /etc/passwd and /etc/shadow style checks
            if fname in ("passwd", "shadow"):
                try:
                    with open(fpath, "r", errors="ignore") as f:
                        for line in f:
                            m = PASSWD_LINE.match(line.strip())
                            if m:
                                user, pwfield = m.group(1), m.group(2)
                                if pwfield in ("", "x") or pwfield.startswith("$1$") or len(pwfield) < 13:
                                    findings["weak_accounts"].append(
                                        {"file": rel, "user": user, "field": pwfield or "<empty>"}
                                    )
                except Exception:
                    pass

            # debug service references
            if any(marker in fname.lower() for marker in DEBUG_SERVICE_FILES):
                findings["debug_services"].append(rel)

            # skip huge/binary files for text scans
            try:
                size = os.path.getsize(fpath)
            except OSError:
                continue
            if size > 300_000:
                continue

            try:
                with open(fpath, "r", errors="ignore") as f:
                    content = f.read()
            except Exception:
                continue

            for marker in KEY_MARKERS:
                if marker in content:
                    findings["private_keys_found"].append(rel)
                    break

            for pattern in CRED_PATTERNS:
                for match in pattern.findall(content):
                    findings["hardcoded_creds"].append({"file": rel, "match_context": pattern.search(content).group(0)[:120]})
                    break  # one hit per file is enough for the report

    return findings


if __name__ == "__main__":
    mcp.run(transport="stdio")
