"""
Services Agent (MCP server)
Finds network services present in an extracted firmware tree and looks for
evidence that they start at boot: init scripts, inittab and inetd/xinetd
configs (strong evidence), or a service name inside a compiled init binary
(weak evidence). Static text analysis only; nothing is executed.
"""
import os
import re

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("services-agent")

WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))

SERVICES = {  # name -> default port (None if there isn't one)
    "telnetd": 23, "dropbear": 22, "sshd": 22, "lighttpd": 80, "httpd": 80,
    "uhttpd": 80, "boa": 80, "mini_httpd": 80, "thttpd": 80, "smbd": 445,
    "nmbd": 137, "miniupnpd": 1900, "upnpd": 1900, "snmpd": 161, "ftpd": 21,
    "vsftpd": 21, "proftpd": 21, "tftpd": 69, "dnsmasq": 53,
}
DEBUG_SERVICES = {"telnetd", "dropbear"}

_names = "|".join(sorted(SERVICES, key=len, reverse=True))
NAME_RE = re.compile(r"(?<![\w.-])(" + _names + r")(?![\w-])")
NAME_RE_B = re.compile(rb"(?<![\w.-])(" + _names.encode() + rb")(?![\w-])")
PORT_RE = re.compile(r"(?:^|\s)(?:-p|-P|--port)[\s=]*(\d{1,5})\b")
STOP_RE = re.compile(r"^\s*(?:killall|pkill|kill)\b")
DISABLED_RE = re.compile(r"^\s*disable\s*=\s*yes\b", re.M | re.I)

STARTUP_FILES = ("etc/inittab", "etc/rc", "etc/rcS", "etc/rc.local",
                 "etc/inetd.conf", "etc/xinetd.conf")
STARTUP_DIRS = ("etc/init.d", "etc/rc.d", "etc/xinetd.d", "etc/init",
                "etc/rcS.d", "etc/rc3.d", "etc/rc5.d")
INIT_BINARIES = ("sbin/rc", "sbin/init", "bin/init", "usr/sbin/rc", "bin/rc", "sbin/rcS")
KIND_RANK = {"script": 0, "inittab": 1, "inetd": 2, "init-binary-string": 3, "disabled": 4}


def _inside(root: str, path: str) -> bool:
    real = os.path.realpath(path)
    return real == root or real.startswith(root + os.sep)


def _read(root: str, rel: str, limit: int):
    path = os.path.join(root, rel)
    try:
        if (os.path.islink(path) or not os.path.isfile(path)
                or not _inside(root, path) or os.path.getsize(path) > limit):
            return None
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _kind(rel: str) -> str:
    if rel == "etc/inittab":
        return "inittab"
    if "inetd" in rel:
        return "inetd"
    return "script"


def _startup_files(root: str) -> list:
    found = set()
    for rel in STARTUP_FILES:
        path = os.path.join(root, rel)
        if os.path.isfile(path) and not os.path.islink(path) and _inside(root, path):
            found.add(rel)
    for d in STARTUP_DIRS:
        base = os.path.join(root, d)
        if not os.path.isdir(base) or os.path.islink(base) or not _inside(root, base):
            continue
        for dirpath, _, names in os.walk(base):
            for n in names:
                path = os.path.join(dirpath, n)
                if os.path.isfile(path) and not os.path.islink(path):
                    found.add(os.path.relpath(path, root))
    return sorted(found)


MAX_REF_FILE = 4_000_000
MAX_REF_BUDGET = 150_000_000


def _cross_references(root: str, skip: set) -> dict:
    """service name -> other files that mention it (busybox and already-cited evidence files excluded)."""
    refs, budget = {}, MAX_REF_BUDGET
    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            path = os.path.join(dirpath, fname)
            rel = os.path.relpath(path, root)
            if rel in skip:
                continue
            try:
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                size = os.path.getsize(path)
                if size == 0 or size > MAX_REF_FILE or size > budget:
                    continue
                with open(path, "rb") as f:
                    raw = f.read()
            except OSError:
                continue
            budget -= size
            if b"BusyBox v" in raw:
                continue
            names = {m.decode() for m in NAME_RE_B.findall(raw)} - {fname}
            if not names:
                continue
            kind = "binary" if b"\x00" in raw[:4096] else "text"
            for name in names:
                refs.setdefault(name, []).append({"file": rel, "kind": kind})
    for name in refs:
        refs[name].sort(key=lambda r: (r["kind"] != "text", r["file"]))
    return refs


@mcp.tool()
def find_boot_services(root: str) -> dict:
    """
    Report network services present in the firmware and the evidence (if any)
    that they are started at boot. Evidence lines are raw and meant for review.
    """
    real = os.path.realpath(root) if root else ""
    if not real or not os.path.isdir(real) or os.path.commonpath([real, WORK_ROOT]) != WORK_ROOT:
        return {"error": f"Not a valid directory under {WORK_ROOT}: {root}"}

    present = {}
    for dirpath, _, filenames in os.walk(real):
        for fname in filenames:
            if fname in SERVICES:
                present.setdefault(fname, []).append(os.path.relpath(os.path.join(dirpath, fname), real))

    files = _startup_files(real)
    hits = {}
    for rel in files:
        raw = _read(real, rel, 200_000)
        if raw is None:
            continue
        text = raw.decode("latin-1")
        kind = _kind(rel)
        disabled = kind == "inetd" and bool(DISABLED_RE.search(text))
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or STOP_RE.match(stripped):
                continue
            for name in set(NAME_RE.findall(stripped)):
                hits.setdefault(name, []).append({
                    "kind": "disabled" if disabled else kind,
                    "file": rel, "lineno": lineno, "line": stripped[:160],
                })

    init_checked = []
    for rel in INIT_BINARIES:
        raw = _read(real, rel, 4_000_000)
        if raw is None or b"BusyBox v" in raw:   # busybox contains every applet name
            continue
        init_checked.append(rel)
        for name in {m.decode() for m in NAME_RE_B.findall(raw)}:
            hits.setdefault(name, []).append({"kind": "init-binary-string", "file": rel})

    refs = _cross_references(real, set(files) | set(init_checked))
    out = []
    for name in sorted(set(present) | set(hits)):
        ev = sorted(hits.get(name, []), key=lambda e: KIND_RANK[e["kind"]])
        kinds = {e["kind"] for e in ev}
        if kinds & {"script", "inittab", "inetd"}:
            status = "configured"
        elif "init-binary-string" in kinds:
            status = "weak"
        elif "disabled" in kinds:
            status = "disabled"
        else:
            status = "none"
        port, source = SERVICES.get(name), "default"
        for e in ev:
            m = PORT_RE.search(e.get("line", ""))
            if m:
                port, source = int(m.group(1)), "argument"
                break
        out.append({
            "service": name, "debug": name in DEBUG_SERVICES,
            "binary_paths": present.get(name, []), "startup_evidence": status,
            "evidence": ev[:5], "port": port, "port_source": source,
            "referenced_by": refs.get(name, [])[:8], "reference_count": len(refs.get(name, [])),
        })

    return {
        "startup_files_checked": files,
        "init_binaries_checked": init_checked,
        "services": out,
        "notes": [
            "'configured' = a startup script, inittab or inetd entry launches the service; "
            "'weak' = the name appears inside a compiled init binary; 'none' = the binary "
            "is present but no evidence was found (not proof it is off).",
            "'referenced_by' lists other files that mention the service name; they may launch it, but that is unconfirmed.",
        ],
    }


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8105")),
    )
