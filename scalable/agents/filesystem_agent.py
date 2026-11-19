"""
Filesystem Agent (MCP server)
Scans an extracted firmware filesystem for classic IoT weaknesses:
hardcoded credentials, weak /etc/passwd hashes, private keys,
and debug services (telnet/dropbear) left enabled.
Only reads paths under WORK_ROOT; credential hits are pattern flags
for manual review, not confirmed secrets.
"""
import os
import re
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("filesystem-agent")

WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))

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
    real = os.path.realpath(root) if root else ""
    if not real or not os.path.isdir(real) or os.path.commonpath([real, WORK_ROOT]) != WORK_ROOT:
        return {"error": f"Not a valid directory under {WORK_ROOT}: {root}"}
    root = real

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

            # Extracted firmware can contain symlinks pointing outside the
            # tree (e.g. /etc/passwd -> the container's own); never follow them.
            if os.path.islink(fpath):
                # still record debug-service names (telnetd is usually a
                # symlink to busybox), but never read through the link
                if any(marker in fname.lower() for marker in DEBUG_SERVICE_FILES):
                    findings["debug_services"].append(rel)
                continue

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
                m = pattern.search(content)
                if m:
                    findings["hardcoded_creds"].append(
                        {"file": rel, "match_context": m.group(0).replace("\x00", " ")[:120]}
                    )
                    break  # one hit per file is enough for the report

    return findings


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8002")),
    )
