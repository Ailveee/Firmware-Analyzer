"""
Ghidra Agent (MCP server): deep static analysis of a few network-facing executables.
Nothing from the firmware is executed. pyelftools parses ELF headers to pick candidates, Ghidra's headless
analyzer disassembles them, and a read-only script lists references to risky imported functions.
Analyses run in a background thread: callers start one and poll for the result, so no HTTP call stays open for minutes.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from collections import OrderedDict

from elftools.elf.elffile import ELFFile
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("ghidra-agent")

WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))
GHIDRA_HOME = os.environ.get("GHIDRA_HOME", "/opt/ghidra")
SCRIPT_DIR = os.environ.get("FWA_SCRIPT_DIR", "/opt/fwa-scripts")
MAX_BINARIES = int(os.environ.get("DEEP_MAX_BINARIES", "5"))
PER_FILE_TIMEOUT = int(os.environ.get("DEEP_PER_FILE_SECONDS", "240"))
MAX_BINARY_BYTES = int(os.environ.get("DEEP_MAX_BINARY_MB", "20")) * 1024 * 1024

NETWORK = {"socket", "bind", "listen", "accept", "accept4", "recv", "recvfrom", "recvmsg"}
RISKY = {"strcpy", "strcat", "sprintf", "vsprintf", "gets", "stpcpy",
         "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"}

_runs = OrderedDict()
_lock = threading.Lock()
_slot = threading.Semaphore(1)       # one Ghidra analysis at a time keeps memory bounded


def _set(run_id, **state):
    with _lock:
        _runs.setdefault(run_id, {}).update(state)
        while len(_runs) > 20:
            _runs.popitem(last=False)


def _ghidra_version():
    try:
        with open(os.path.join(GHIDRA_HOME, "Ghidra", "application.properties")) as f:
            m = re.search(r"^application\.version=(.+)$", f.read(), re.M)
        return m.group(1).strip() if m else None
    except OSError:
        return None


def _elf_info(path):
    """(architecture, imported symbol names) for ELF executables, else None."""
    with open(path, "rb") as f:
        if f.read(4) != b"\x7fELF":
            return None
        f.seek(0)
        elf = ELFFile(f)
        segments = list(elf.iter_segments())
        ptypes = {s["p_type"] for s in segments}
        etype = elf.header["e_type"]
        if not (etype == "ET_EXEC" or (etype == "ET_DYN" and "PT_INTERP" in ptypes)):
            return None
        names = set()
        sources = [s for s in segments if s["p_type"] == "PT_DYNAMIC"] + [elf.get_section_by_name(".dynsym")]
        for src in sources:
            if src is None or not hasattr(src, "iter_symbols"):
                continue
            try:
                for sym in src.iter_symbols():
                    if sym["st_shndx"] == "SHN_UNDEF" and sym.name:
                        names.add(sym.name.split("@")[0])
                if names:
                    break
            except Exception:
                continue
        return elf.header["e_machine"], names


def _select(root, hints):
    """Pick up to MAX_BINARIES network-facing executables; returns (chosen, executables considered)."""
    cands = []
    for dirpath, _, files in os.walk(root):
        for fn in files:
            p = os.path.join(dirpath, fn)
            try:
                if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > MAX_BINARY_BYTES:
                    continue
                info = _elf_info(p)
            except Exception:
                continue
            if info is None:
                continue
            arch, imps = info
            rel = os.path.relpath(p, root)
            net, bad = sorted(imps & NETWORK), sorted(imps & RISKY)
            reasons = []
            if rel in hints:
                reasons.append("network service binary (boot-services agent)")
            if net:
                reasons.append("imports " + ", ".join(net))
            if bad:
                reasons.append("imports risky functions: " + ", ".join(bad))
            cands.append({"file": rel, "path": p, "arch": arch, "network": bool(net) or rel in hints,
                          "score": (10 if net else 0) + len(bad) + (5 if rel in hints else 0),
                          "reasons": reasons, "size": os.path.getsize(p)})
    chosen = sorted((c for c in cands if c["network"]), key=lambda c: (-c["score"], c["file"]))[:MAX_BINARIES]
    if not chosen and cands:
        c = max(cands, key=lambda c: c["size"])
        c["reasons"].append("fallback: largest executable (no network-facing binary found)")
        chosen = [c]
    return chosen, len(cands)


def _run_one(candidate, workdir):
    program, out = candidate["program"], os.path.join(workdir, "out")
    proj = os.path.join(workdir, "proj-" + program)
    os.makedirs(proj)
    os.makedirs(out, exist_ok=True)
    cmd = [os.path.join(GHIDRA_HOME, "support", "analyzeHeadless"), proj, "fwa",
           "-import", candidate["copy"], "-scriptPath", SCRIPT_DIR, "-postScript", "FwaRiskyCalls.java", out,
           "-analysisTimeoutPerFile", str(PER_FILE_TIMEOUT), "-deleteProject"]
    limit = 180 + PER_FILE_TIMEOUT
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    try:
        log, _ = proc.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        return None, f"timed out after {limit}s"
    path = os.path.join(out, program + ".json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f), None
    return None, f"Ghidra exited with {proc.returncode} and produced no result: " + (log or "")[-700:]


def _analysis(run_id, root, hints):
    with _slot:
        _set(run_id, status="running")
        try:
            chosen, considered = _select(root, hints)
            workdir = tempfile.mkdtemp(prefix="ghidra-", dir="/tmp")
            analyzed, skipped = [], []
            try:
                indir = os.path.join(workdir, "in")
                os.makedirs(indir)
                for i, c in enumerate(chosen):
                    c["program"] = f"{i}_" + re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(c["path"]))
                    c["copy"] = os.path.join(indir, c["program"])
                    shutil.copyfile(c["path"], c["copy"])
                    began = time.time()
                    result, err = _run_one(c, workdir)
                    if result is None:
                        skipped.append({"file": c["file"], "reason": err})
                        continue
                    analyzed.append({
                        "file": c["file"], "arch": c["arch"], "reasons": c["reasons"], "network_facing": c["network"],
                        "language": result.get("language"), "functions": result.get("functions", 0),
                        "network_imports": result.get("network_imports", []), "risky": result.get("risky", []),
                        "seconds": round(time.time() - began, 1),
                    })
            finally:
                shutil.rmtree(workdir, ignore_errors=True)
            if chosen and not analyzed:
                raise RuntimeError("Ghidra produced no results: " + skipped[0]["reason"])
            _set(run_id, status="done", result={
                "ghidra_version": _ghidra_version(), "candidates_considered": considered,
                "selected": [{"file": c["file"], "arch": c["arch"], "reasons": c["reasons"]} for c in chosen],
                "analyzed": analyzed, "skipped": skipped,
                "notes": ["Static analysis only; nothing from the firmware is executed.",
                          "References to risky imported functions are review leads, not confirmed vulnerabilities."],
            })
        except Exception as e:
            _set(run_id, status="error", error=f"{type(e).__name__}: {e}"[:900])


@mcp.tool()
def start_analysis(root: str, hints: list[str] | None = None) -> dict:
    """Start a deep analysis of the extracted tree under root. Returns a run_id to poll with get_analysis."""
    real = os.path.realpath(root) if root else ""
    if not real or not os.path.isdir(real) or os.path.commonpath([real, WORK_ROOT]) != WORK_ROOT:
        return {"error": f"Not a valid directory under {WORK_ROOT}: {root}"}
    run_id = uuid.uuid4().hex
    _set(run_id, status="queued")
    threading.Thread(target=_analysis, args=(run_id, real, set(hints or [])), daemon=True).start()
    return {"run_id": run_id}


@mcp.tool()
def get_analysis(run_id: str) -> dict:
    """Status of a run: queued, running, done (with result) or error (with error)."""
    with _lock:
        return dict(_runs.get(run_id) or {"status": "unknown"})


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8201")),
    )
