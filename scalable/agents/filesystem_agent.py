"""
Filesystem Agent (MCP server)
Scans an extracted firmware filesystem for classic IoT weaknesses: hardcoded credentials,
weak /etc/passwd hashes, private keys, and debug services (telnet/dropbear).

Findings are split by file type. Matches in text files (configs, scripts) are candidate secrets.
Matches inside compiled binaries are almost always prompts, format strings or key-parsing code,
so they are reported separately and should not be read as secrets.
Only reads paths under WORK_ROOT; never follows symlinks.
"""
import os
import re
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("filesystem-agent")

WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))

CRED_PATTERNS = [
    re.compile(r'(?i)(?:password|passwd|pwd)\s*[:=]\s*["\']?(?P<val>[^"\'\s]{3,})'),
    re.compile(r'(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*["\']?(?P<val>[A-Za-z0-9+/_\-]{8,})'),
]
PLACEHOLDER_START = ("%", "$", "<", "{", "@", "*", "(", "[")   # format strings, variables, templates
PASSWD_LINE = re.compile(r'^([^:]+):([^:]*):(\d+):(\d+):')
KEY_MARKERS = ["-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----",
               "-----BEGIN DSA PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----"]
DEBUG_SERVICE_FILES = ["inetd.conf", "xinetd.conf", "telnetd", "dropbear"]
MAX_FILE_BYTES = 300_000
MAX_BINARY_HITS = 40
# Router web UIs are full of password-like variable names (pwd:"Ping", Password=wlanObj.X, ...); in
# HTML/JS/CSS those are code, not secrets, so they are not scanned for credentials (they are counted instead).
WEB_ASSET_EXT = (".htm", ".html", ".js", ".css", ".map", ".svg")
WEB_HINT = re.compile(r'(?i)(?:password|passwd|pwd)\s*[:=]')
CODE_CHARS = "(){}[]<>;"   # a real value does not contain these; code does


def _first_cred(content: str):
    for pattern in CRED_PATTERNS:
        for m in pattern.finditer(content):
            val = m.group("val")
            if not val.startswith(PLACEHOLDER_START) and not any(ch in CODE_CHARS for ch in val):
                return m
    return None


def _is_debug_name(fname: str) -> bool:
    return any(marker in fname.lower() for marker in DEBUG_SERVICE_FILES)


@mcp.tool()
def scan_filesystem(root: str) -> dict:
    """
    Walk the extracted firmware filesystem and report credential exposure, weak/no-password
    accounts, embedded private keys, and debug services. Text-file findings and
    compiled-binary string matches are reported separately.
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
        "credential_strings_in_binaries": [],
        "key_markers_in_binaries": [],
        "web_assets_skipped": 0,
        "notes": [
            "hardcoded_creds and private_keys_found come from text files only and are candidates "
            "for manual review, not confirmed secrets.",
            "*_in_binaries lists matches inside compiled files; these are usually prompts, "
            "format strings or key-parsing code and do not feed the exploit chains.",
        ],
    }

    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            rel = os.path.relpath(fpath, root)

            # Extracted firmware can contain symlinks pointing outside the tree; never follow
            # them. Record debug-service names first (telnetd is usually a symlink to busybox).
            if os.path.islink(fpath):
                if _is_debug_name(fname):
                    findings["debug_services"].append(rel)
                continue

            if fname in ("passwd", "shadow"):
                try:
                    with open(fpath, "r", errors="ignore") as f:
                        for line in f:
                            m = PASSWD_LINE.match(line.strip())
                            if m:
                                user, pwfield = m.group(1), m.group(2)
                                if pwfield == "" or pwfield.startswith("$1$") or (len(pwfield) == 13 and not pwfield.startswith("$")):
                                    findings["weak_accounts"].append(
                                        {"file": rel, "user": user, "field": (pwfield[:4] + "...") if pwfield else "<empty>"}
                                    )
                except Exception:
                    pass

            if _is_debug_name(fname):
                findings["debug_services"].append(rel)

            try:
                if os.path.getsize(fpath) > MAX_FILE_BYTES:
                    continue
                with open(fpath, "rb") as f:
                    raw = f.read()
            except OSError:
                continue

            is_binary = b"\x00" in raw[:4096]
            content = raw.decode("latin-1")
            has_key = any(marker in content for marker in KEY_MARKERS)
            if fname.lower().endswith(WEB_ASSET_EXT) and not is_binary:
                if WEB_HINT.search(content):
                    findings["web_assets_skipped"] += 1
                cred = None
            else:
                cred = _first_cred(content)
            ctx = cred.group(0).replace("\x00", " ")[:120] if cred else None

            if is_binary:
                if has_key:
                    findings["key_markers_in_binaries"].append(rel)
                if cred and len(findings["credential_strings_in_binaries"]) < MAX_BINARY_HITS:
                    findings["credential_strings_in_binaries"].append({"file": rel, "match_context": ctx})
            else:
                if has_key:
                    findings["private_keys_found"].append(rel)
                if cred:
                    findings["hardcoded_creds"].append({"file": rel, "match_context": ctx})

    return findings


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8102")),
    )
