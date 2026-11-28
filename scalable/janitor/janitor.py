"""
Janitor: expires old uploads and extracted trees, and optionally old job records.
  FILE_RETENTION_DAYS    delete /firmware/<job>.bin and /work/<job>/ for finished jobs older than this
  RECORD_RETENTION_DAYS  delete finished job rows (findings/chains cascade) older than this; 0 keeps them
Run with --once for a single pass (testing); otherwise loops every JANITOR_INTERVAL seconds.
"""
import os
import re
import shutil
import sys
import time

import psycopg

DATABASE_URL = os.environ["DATABASE_URL"]
FIRMWARE_DIR = os.path.realpath(os.environ.get("FIRMWARE_DIR", "/firmware"))
WORK_DIR = os.path.realpath(os.environ.get("WORK_DIR", "/work"))
FILE_DAYS = int(os.environ.get("FILE_RETENTION_DAYS", "7"))
RECORD_DAYS = int(os.environ.get("RECORD_RETENTION_DAYS", "90"))
INTERVAL = int(os.environ.get("JANITOR_INTERVAL", "3600"))
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
FINISHED = ["fast_done", "done", "failed", "deep_queued", "deep_running"]


def _unstick(func, path, exc):
    """Extracted firmware can contain read-only or mode-000 directories; relax and retry."""
    try:
        if not os.path.islink(path):
            os.chmod(os.path.dirname(path), 0o700)
            os.chmod(path, 0o700)
        func(path)
    except OSError:
        pass


def remove_job_files(job_id: str) -> bool:
    if not UUID_RE.match(job_id):
        return False
    removed = False
    fw = os.path.join(FIRMWARE_DIR, f"{job_id}.bin")
    if os.path.isfile(fw) and not os.path.islink(fw):
        os.remove(fw)
        removed = True
    work = os.path.join(WORK_DIR, job_id)
    if os.path.isdir(work) and not os.path.islink(work):
        shutil.rmtree(work, onexc=_unstick)
        removed = True
    return removed


def sweep() -> None:
    jobs_cleaned = orphans = records = 0
    cutoff = time.time() - FILE_DAYS * 86400
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        old = conn.execute(
            "SELECT id FROM jobs WHERE status = ANY(%s) AND submitted_at < now() - make_interval(days => %s)",
            (FINISHED, FILE_DAYS),
        ).fetchall()
        for (job_id,) in old:
            if remove_job_files(str(job_id)):
                jobs_cleaned += 1

        known = {str(r[0]) for r in conn.execute("SELECT id FROM jobs").fetchall()}
        for base in (WORK_DIR, FIRMWARE_DIR):
            for name in os.listdir(base):
                job_id = name[:-4] if name.endswith(".bin") else name
                path = os.path.join(base, name)
                if not UUID_RE.match(job_id) or job_id in known or os.path.islink(path):
                    continue
                if os.path.getmtime(path) <= cutoff and remove_job_files(job_id):
                    orphans += 1

        if RECORD_DAYS > 0:
            cur = conn.execute(
                "DELETE FROM jobs WHERE status = ANY(%s) AND submitted_at < now() - make_interval(days => %s)",
                (FINISHED, RECORD_DAYS),
            )
            records = cur.rowcount
    print(f"janitor: cleaned files for {jobs_cleaned} jobs, {orphans} orphans, deleted {records} records", flush=True)


if __name__ == "__main__":
    once = "--once" in sys.argv
    while True:
        try:
            sweep()
        except Exception as e:
            print("janitor error:", e, flush=True)
        if once:
            break
        time.sleep(INTERVAL)
