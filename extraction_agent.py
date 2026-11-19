"""
Extraction Agent (MCP server)
Wraps binwalk to extract a firmware image's filesystem.

Run standalone to test:
    python extraction_agent.py

Requires: pip install mcp
System requirement: binwalk installed and on PATH
    (sudo apt install binwalk   OR   pip install binwalk + extractors)
"""
import glob
import subprocess
import os
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("extraction-agent")


@mcp.tool()
def extract_firmware(firmware_path: str) -> dict:
    """
    Extract a firmware image using binwalk.
    Returns the path to the extracted filesystem root and a summary
    of what binwalk found (signatures, offsets, file types).
    """
    if not os.path.isfile(firmware_path):
        return {"error": f"File not found: {firmware_path}"}

    # Run binwalk's signature scan (for the report)
    scan = subprocess.run(
        ["binwalk", firmware_path],
        capture_output=True, text=True
    )

    # Run extraction (-e) with cwd set to the firmware's own directory,
    # matching binwalk's default layout exactly (no --directory flag,
    # which changes where/how output is laid out).
    target_dir = os.path.dirname(os.path.abspath(firmware_path)) or "."
    extract = subprocess.run(
        ["binwalk", "-e", os.path.basename(firmware_path)],
        cwd=target_dir,
        capture_output=True, text=True
    )

    # binwalk names the extraction dir "_<basename>.extracted" (leading
    # underscore) and suffixes it (-2, -3, ...) if one already exists from
    # a prior run, so glob for every variant and take the newest match.
    dirname = os.path.dirname(os.path.abspath(firmware_path)) or "."
    basename = os.path.basename(firmware_path)
    patterns = [
        os.path.join(dirname, f"_{basename}.extracted"),
        os.path.join(dirname, f"_{basename}.extracted-*"),
        os.path.join(dirname, f"{basename}.extracted"),
        os.path.join(dirname, f"{basename}.extracted-*"),
    ]
    candidates = sorted(
        (p for pattern in patterns for p in glob.glob(pattern)),
        key=os.path.getmtime,
        reverse=True,
    )
    extracted_dir = candidates[0] if candidates else None
    found_fs_root = None
    if extracted_dir and os.path.isdir(extracted_dir):
        # binwalk usually nests a squashfs-root / cpio-root / jffs2-root dir
        for name in os.listdir(extracted_dir):
            candidate = os.path.join(extracted_dir, name)
            if os.path.isdir(candidate) and ("root" in name or "squashfs" in name or "cpio" in name or "jffs2" in name):
                found_fs_root = candidate
                break
        if not found_fs_root:
            found_fs_root = extracted_dir

    return {
        "signature_scan": scan.stdout[-4000:],  # trim for context size
        "extracted_dir": extracted_dir,
        "filesystem_root": found_fs_root,
        "extraction_log_tail": extract.stdout[-1500:],
        "extraction_stderr_tail": extract.stderr[-1500:],
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")