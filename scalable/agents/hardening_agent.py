"""
Hardening Agent (MCP server)
Checks ELF executables in an extracted firmware tree for common exploit
mitigations: NX, PIE, RELRO, stack canaries. Static ELF parsing only;
nothing is executed.
"""
import os
from collections import Counter

from elftools.elf.elffile import ELFFile
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("hardening-agent")

WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))
MAX_FILE_BYTES = 20_000_000
MAX_BINARIES = 1500
PF_X = 0x1
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
CANARY_SYMBOLS = {"__stack_chk_fail", "__stack_chk_guard"}


def _has_canary(elf, segments) -> bool:
    # Prefer the dynamic segment (works on stripped binaries without section
    # headers), then fall back to the symbol-table sections.
    sources = [s for s in segments if s["p_type"] == "PT_DYNAMIC"]
    sources += [elf.get_section_by_name(n) for n in (".dynsym", ".symtab")]
    for src in sources:
        if src is None or not hasattr(src, "iter_symbols"):
            continue
        try:
            if any(sym.name in CANARY_SYMBOLS for sym in src.iter_symbols()):
                return True
        except Exception:
            continue
    return False


def _analyze(path: str):
    """Return a dict for executables / shared objects, None for non-ELF or other ELF types."""
    with open(path, "rb") as f:
        if f.read(4) != b"\x7fELF":
            return None
        f.seek(0)
        elf = ELFFile(f)
        etype = elf.header["e_type"]
        arch = elf.header["e_machine"]
        segments = list(elf.iter_segments())
        ptypes = {s["p_type"] for s in segments}

        if etype == "ET_EXEC":
            pie = False
        elif etype == "ET_DYN" and "PT_INTERP" in ptypes:
            pie = True
        elif etype == "ET_DYN":
            return {"kind": "shared_object", "arch": arch}
        else:
            return None

        stack = next((s for s in segments if s["p_type"] == "PT_GNU_STACK"), None)
        nx = stack is not None and not (stack["p_flags"] & PF_X)

        bind_now = False
        dyn = next((s for s in segments if s["p_type"] == "PT_DYNAMIC"), None)
        if dyn is not None and hasattr(dyn, "iter_tags"):
            for tag in dyn.iter_tags():
                t = tag.entry.d_tag
                if t == "DT_BIND_NOW":
                    bind_now = True
                elif t == "DT_FLAGS" and tag.entry.d_val & DF_BIND_NOW:
                    bind_now = True
                elif t == "DT_FLAGS_1" and tag.entry.d_val & DF_1_NOW:
                    bind_now = True
        has_relro = "PT_GNU_RELRO" in ptypes
        relro = "full" if has_relro and bind_now else "partial" if has_relro else "none"

        return {"kind": "executable", "arch": arch, "nx": bool(nx), "pie": pie,
                "relro": relro, "canary": _has_canary(elf, segments)}


@mcp.tool()
def check_hardening(root: str) -> dict:
    """
    Walk an extracted firmware filesystem and report NX / PIE / RELRO / stack
    canary status for every ELF executable (shared libraries are counted, not scored).
    """
    real = os.path.realpath(root) if root else ""
    if not real or not os.path.isdir(real) or os.path.commonpath([real, WORK_ROOT]) != WORK_ROOT:
        return {"error": f"Not a valid directory under {WORK_ROOT}: {root}"}

    binaries, shared, unparseable, arches = [], 0, 0, Counter()
    for dirpath, _, filenames in os.walk(real):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                if os.path.islink(fpath) or not os.path.isfile(fpath) or os.path.getsize(fpath) > MAX_FILE_BYTES:
                    continue
                info = _analyze(fpath)
            except Exception:
                unparseable += 1
                continue
            if info is None:
                continue
            arches[info["arch"]] += 1
            if info["kind"] == "shared_object":
                shared += 1
            elif len(binaries) < MAX_BINARIES:
                info["file"] = os.path.relpath(fpath, real)
                binaries.append(info)

    n = len(binaries)
    summary = {
        "executables": n,
        "shared_objects": shared,
        "unparseable_files": unparseable,
        "architectures": dict(arches),
        "no_nx": sum(1 for b in binaries if not b["nx"]),
        "no_pie": sum(1 for b in binaries if not b["pie"]),
        "no_canary": sum(1 for b in binaries if not b["canary"]),
        "relro_none": sum(1 for b in binaries if b["relro"] == "none"),
        "relro_partial": sum(1 for b in binaries if b["relro"] == "partial"),
        "relro_full": sum(1 for b in binaries if b["relro"] == "full"),
    }
    return {
        "summary": summary,
        "binaries": binaries,
        "notes": [
            "NX is reported as missing when an executable has no PT_GNU_STACK segment "
            "(older toolchains: the stack is assumed executable).",
            "Canary detection looks for __stack_chk_fail; statically linked or heavily "
            "stripped binaries may be under-reported.",
            "Symlinks are not followed, so a link such as telnetd -> busybox is scored once, as busybox.",
        ],
    }


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8104")),
    )
