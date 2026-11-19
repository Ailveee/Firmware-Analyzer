# Firmware Analyzer — Architecture

## Why

The working demo (`../extraction_agent.py`, `../orchestrator.py`, etc.)
runs one firmware image start-to-finish in a single blocking script,
spawning a fresh subprocess per agent call. That's correct for a
live demo and wrong for anything meant to handle more than one
firmware image, or agents heavy enough to take minutes (Ghidra,
QEMU) rather than seconds.

This version exists to fix that: agents become long-running services
instead of spawned scripts, work is queued instead of run inline,
and findings persist instead of living in a single `report.json`.

## How

**Stack:** Flask + RQ + PostgreSQL + Podman Compose — the same stack
as Sentinel Proxy, for the same reasons: RQ is the natural sync
pairing for a Flask app (no asyncio bridging in the request/response
path), and reusing one stack across projects means one set of
operational quirks to know instead of three.

**Agent transport:** the three fast-tier agents (extraction,
filesystem, CVE) move from stdio-per-call to long-running HTTP MCP
servers. A pool of already-running agents can serve multiple
concurrent jobs; a spawned-per-call subprocess cannot.

**Fast tier / deep tier split:** extraction, filesystem scan, and CVE
matching run synchronously inside one RQ job (seconds). Ghidra and
QEMU run as a second, separately-queued job (minutes, can hang or
crash on malformed firmware) — so a job's status is honestly
two-phase: fast findings arrive quickly, deep findings arrive later,
and the API/dashboard represent that instead of showing one binary
"done" state.

**System of record:** PostgreSQL only. Redis holds nothing durable —
it's purely the RQ job broker.

**Isolation:** the deep tier runs with `network_mode: none` and (once
built) resource/time limits. Ghidra and QEMU process untrusted,
arbitrary vendor firmware — that's the actual job, not a
hypothetical risk, so the containers that do it get no network
egress by default.

Each async MCP agent call inside an RQ task is wrapped in
`asyncio.run()` — a known, workable pattern for calling async code
from otherwise-sync task functions, not a clean abstraction. Worth
naming plainly rather than hiding it.

## What

- `db/schema.sql` — jobs, findings, exploit_chains, cve_cache tables.
  `cve_cache` is keyed by component+version so repeated analysis of
  firmware from the same vendor family doesn't re-hit NVD's
  rate-limited public API.
- `docker-compose.yml` — Postgres and Redis are live now; the full
  target topology (agents, API, both RQ workers, Ghidra/QEMU) is
  stubbed in as comments showing exactly what each service will run
  and depend on.
- `agents/` — one directory per agent, each becoming its own
  container once converted from the stdio scripts in the top-level
  demo folder.
- `api/`, `worker/` — not yet built. Flask app and RQ task definitions.
- `dashboard/` — not yet wired to the live API; currently the static
  `report.json`-reading page from the demo.

## Open question

Whether Ghidra and QEMU run as one container each, or share an
isolated sandbox. They have different isolation needs — QEMU
actually executes untrusted code, Ghidra only needs CPU and disk for
static analysis — so this deserves a deliberate answer rather than
sharing a container by default for convenience.
