"""Flask API: accept a firmware upload, queue the fast-tier job, report status/results."""
import hashlib
import hmac
import time
from datetime import datetime, timezone
import os
import uuid

import psycopg
from flask import Flask, jsonify, request, send_from_directory
from psycopg.rows import dict_row
from redis import Redis
from rq import Queue

from diff import compare

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("MAX_UPLOAD_MB", "256")) * 1024 * 1024

DATABASE_URL = os.environ["DATABASE_URL"]
REDIS_URL = os.environ["REDIS_URL"]
FIRMWARE_DIR = os.environ.get("FIRMWARE_DIR", "/firmware")
queue = Queue("fast", connection=Redis.from_url(REDIS_URL))
API_KEY = os.environ.get("API_KEY", "")


def ensure_schema(retries: int = 30) -> None:
    """Idempotent migration for databases created before exploit_chains.evidence existed."""
    for _ in range(retries):
        try:
            with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
                conn.execute("ALTER TABLE exploit_chains ADD COLUMN IF NOT EXISTS evidence JSONB")
            return
        except psycopg.OperationalError:
            time.sleep(2)
    raise RuntimeError("database unavailable")


ensure_schema()


@app.after_request
def security_headers(resp):
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    )
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


@app.before_request
def require_key():
    """If API_KEY is set, every /jobs route needs 'Authorization: Bearer <key>'."""
    if not API_KEY or not request.path.startswith("/jobs"):
        return None
    supplied = request.headers.get("Authorization", "").encode()
    if not hmac.compare_digest(supplied, f"Bearer {API_KEY}".encode()):
        return jsonify(error="unauthorized"), 401
    return None


@app.get("/")
def dashboard():
    return send_from_directory(os.path.join(os.path.dirname(__file__), "static"), "index.html")


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/jobs")
def list_jobs():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        rows = conn.execute(
            "SELECT id, firmware_filename, firmware_sha256, status, submitted_at "
            "FROM jobs ORDER BY submitted_at DESC LIMIT 20"
        ).fetchall()
    return jsonify(jobs=rows)


@app.post("/jobs")
def create_job():
    upload = request.files.get("firmware")
    if upload is None or not upload.filename:
        return jsonify(error="send the image as multipart field 'firmware'"), 400

    job_id = str(uuid.uuid4())
    path = os.path.join(FIRMWARE_DIR, f"{job_id}.bin")
    digest = hashlib.sha256()
    with open(path, "wb") as out:
        while chunk := upload.stream.read(1 << 20):
            digest.update(chunk)
            out.write(chunk)

    filename = os.path.basename(upload.filename)[:255]
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO jobs (id, firmware_filename, firmware_sha256) VALUES (%s, %s, %s)",
            (job_id, filename, digest.hexdigest()),
        )
        try:
            queue.enqueue("tasks.run_fast_tier", job_id, job_timeout=1800)
        except Exception as e:
            conn.execute("UPDATE jobs SET status = 'failed', error = %s WHERE id = %s",
                         (f"could not queue job: {e}"[:2000], job_id))
            return jsonify(error="queue unavailable", id=job_id), 503

    return jsonify(id=job_id, status="queued"), 202


APPLICATIONS = {"busybox", "dropbear", "lighttpd", "dnsmasq", "miniupnpd", "openssh"}


@app.get("/jobs/<job_id>/sbom")
def get_sbom(job_id):
    try:
        uuid.UUID(job_id)
    except ValueError:
        return jsonify(error="not found"), 404

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        job = conn.execute(
            "SELECT id, firmware_filename, firmware_sha256 FROM jobs WHERE id = %s", (job_id,)
        ).fetchone()
        if job is None:
            return jsonify(error="not found"), 404
        row = conn.execute(
            "SELECT data FROM findings WHERE job_id = %s AND agent = 'cve' ORDER BY id DESC LIMIT 1",
            (job_id,),
        ).fetchone()
    if row is None:
        return jsonify(error="software inventory not available yet"), 409

    versions = row["data"].get("software_versions", {})
    cpes = row["data"].get("cpes", {})
    components = []
    for name, version in sorted(versions.items()):
        comp = {
            "type": "application" if name in APPLICATIONS else "library",
            "bom-ref": f"{name}@{version}",
            "name": name,
            "version": version,
            "purl": f"pkg:generic/{name}@{version}",
            "properties": [{
                "name": "firmware-analyzer:detection",
                "value": "version string found in a binary or config; not verified against the build",
            }],
        }
        if name in cpes:
            comp["cpe"] = cpes[name]
        components.append(comp)

    firmware = {"type": "firmware", "name": job["firmware_filename"]}
    if job["firmware_sha256"]:
        firmware["hashes"] = [{"alg": "SHA-256", "content": job["firmware_sha256"]}]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "serialNumber": f"urn:uuid:{job_id}",
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "firmware-analyzer"}]},
            "component": firmware,
        },
        "components": components,
    }
    resp = jsonify(bom)
    resp.headers["Content-Disposition"] = f'attachment; filename="sbom-{job_id[:8]}.cdx.json"'
    return resp


COMPARABLE = ("fast_done", "deep_queued", "deep_running", "done")


def _load_detail(conn, job_id):
    job = conn.execute(
        "SELECT id, firmware_filename, firmware_sha256, status, submitted_at FROM jobs WHERE id = %s", (job_id,)
    ).fetchone()
    if job is None:
        return None
    findings = conn.execute(
        "SELECT agent, data FROM findings WHERE job_id = %s ORDER BY id", (job_id,)
    ).fetchall()
    chains = conn.execute(
        "SELECT statement, severity FROM exploit_chains WHERE job_id = %s ORDER BY id", (job_id,)
    ).fetchall()
    return {"job": job, "findings": findings, "exploit_chains": chains}


@app.get("/jobs/<old_id>/compare/<new_id>")
def compare_jobs(old_id, new_id):
    try:
        uuid.UUID(old_id)
        uuid.UUID(new_id)
    except ValueError:
        return jsonify(error="not found"), 404
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        old, new = _load_detail(conn, old_id), _load_detail(conn, new_id)
    if old is None or new is None:
        return jsonify(error="not found"), 404
    if old["job"]["status"] not in COMPARABLE or new["job"]["status"] not in COMPARABLE:
        return jsonify(error="both analyses must be finished"), 409
    return jsonify(compare(old, new))


@app.get("/jobs/<job_id>")
def get_job(job_id):
    try:
        uuid.UUID(job_id)
    except ValueError:
        return jsonify(error="not found"), 404

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        job = conn.execute(
            "SELECT id, firmware_filename, firmware_sha256, status, submitted_at, "
            "fast_tier_completed_at, deep_tier_completed_at, error FROM jobs WHERE id = %s",
            (job_id,),
        ).fetchone()
        if job is None:
            return jsonify(error="not found"), 404
        findings = conn.execute(
            "SELECT tier, agent, data FROM findings WHERE job_id = %s ORDER BY id", (job_id,)
        ).fetchall()
        chains = conn.execute(
            "SELECT statement, severity, evidence FROM exploit_chains WHERE job_id = %s ORDER BY id", (job_id,)
        ).fetchall()

    return jsonify(job=job, findings=findings, exploit_chains=chains)
