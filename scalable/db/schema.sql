-- Firmware Analyzer — Postgres schema
-- Postgres is the only system of record. Redis (via RQ) is just the
-- job broker — nothing durable lives there.

CREATE EXTENSION IF NOT EXISTS pgcrypto; -- for gen_random_uuid()

CREATE TABLE jobs (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    firmware_filename       TEXT NOT NULL,
    firmware_sha256         TEXT,
    status                  TEXT NOT NULL DEFAULT 'queued'
                            CHECK (status IN (
                                'queued', 'fast_running', 'fast_done',
                                'deep_queued', 'deep_running', 'done', 'failed'
                            )),
    submitted_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    fast_tier_completed_at  TIMESTAMPTZ,
    deep_tier_completed_at  TIMESTAMPTZ,
    error                   TEXT
);

-- One row per agent call. `tier` separates what's available quickly
-- (fast) from what arrives later (deep), so the API/dashboard can
-- show partial results honestly instead of a single binary status.
CREATE TABLE findings (
    id          SERIAL PRIMARY KEY,
    job_id      UUID NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    tier        TEXT NOT NULL CHECK (tier IN ('fast', 'deep')),
    agent       TEXT NOT NULL,          -- 'extraction' | 'filesystem' | 'cve' | 'ghidra' | 'qemu'
    data        JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE exploit_chains (
    id          SERIAL PRIMARY KEY,
    job_id      UUID NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    statement   TEXT NOT NULL,
    severity    TEXT,                   -- 'high' | 'medium' | 'low', nullable
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Keyed by component+version so repeated analysis of firmware from the
-- same vendor family doesn't re-hit NVD's rate-limited public API.
-- `fetched_at` lets the CVE agent decide when a cached entry is stale
-- enough to refresh (TTL logic lives in the agent, not the schema).
CREATE TABLE cve_cache (
    component   TEXT NOT NULL,
    version     TEXT NOT NULL,
    fetched_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    response    JSONB NOT NULL,
    PRIMARY KEY (component, version)
);

CREATE INDEX idx_findings_job_id ON findings(job_id);
CREATE INDEX idx_exploit_chains_job_id ON exploit_chains(job_id);
CREATE INDEX idx_jobs_status ON jobs(status);
