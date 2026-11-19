"""
Extraction Agent (MCP server)
Copies a firmware image into a per-job work directory and runs binwalk there.
Firmware volume is read-only; all output goes under WORK_ROOT/<job_id>/.
"""
import glob
import os
import re
import shutil
import subprocess
import uuid
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("extraction-agent")

FIRMWARE_ROOT = os.path.realpath(os.environ.get("FIRMWARE_ROOT", "/firmware"))
WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))
BINWALK_TIMEOUT = int(os.environ.get("BINWALK_TIMEOUT", "600"))
JOB_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _under(path: str, root: str) -> bool:
    return os.path.commonpath([path, root]) == root


@mcp.tool()
def extract_firmware(firmware_path: str, job_id: str = "") -> dict:
    """
    Extract a firmware image using binwalk into WORK_ROOT/<job_id>/.
    Returns the extracted filesystem root and a summary of what binwalk found.
    """
    real = os.path.realpath(firmware_path)
    if not _under(real, FIRMWARE_ROOT) or not os.path.isfile(real):
        return {"error": f"Not a readable file under {FIRMWARE_ROOT}: {firmware_path}"}

    if not job_id:
        job_id = uuid.uuid4().hex
    elif not JOB_ID_RE.fullmatch(job_id):
        return {"error": "Invalid job_id"}

    workdir = os.path.join(WORK_ROOT, job_id)
    os.makedirs(workdir, exist_ok=True)
    basename = os.path.basename(real)
    local_copy = os.path.join(workdir, basename)
    shutil.copy2(real, local_copy)

    try:
        scan = subprocess.run(
            ["binwalk", basename], cwd=workdir,
            capture_output=True, text=True, timeout=BINWALK_TIMEOUT,
        )
        # cwd set to the image's directory, bare filename, no --directory
        # (see CONTEXT.md gotchas 2 and 3).
        extract = subprocess.run(
            ["binwalk", "-e", basename], cwd=workdir,
            capture_output=True, text=True, timeout=BINWALK_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"binwalk timed out after {BINWALK_TIMEOUT}s", "job_id": job_id}

    patterns = [
        os.path.join(workdir, f"_{basename}.extracted"),
        os.path.join(workdir, f"_{basename}.extracted-*"),
        os.path.join(workdir, f"{basename}.extracted"),
        os.path.join(workdir, f"{basename}.extracted-*"),
    ]
    candidates = sorted(
        (p for pattern in patterns for p in glob.glob(pattern)),
        key=os.path.getmtime,
        reverse=True,
    )
    extracted_dir = candidates[0] if candidates else None
    found_fs_root = None
    if extracted_dir and os.path.isdir(extracted_dir):
        for name in os.listdir(extracted_dir):
            candidate = os.path.join(extracted_dir, name)
            if os.path.isdir(candidate) and any(
                k in name for k in ("root", "squashfs", "cpio", "jffs2")
            ):
                found_fs_root = candidate
                break
        if not found_fs_root:
            found_fs_root = extracted_dir

    return {
        "job_id": job_id,
        "signature_scan": scan.stdout[-4000:],
        "extracted_dir": extracted_dir,
        "filesystem_root": found_fs_root,
        "extraction_log_tail": extract.stdout[-1500:],
        "extraction_stderr_tail": extract.stderr[-1500:],
    }


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8001")),
    )
