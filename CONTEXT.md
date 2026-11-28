# Firmware / IoT Security Analyzer — Project Context

Full context for working on this project. Feed this document in at
the start of a session to pick up where things left off without
re-deriving decisions or re-hitting already-solved bugs.

---

## Why

Firmware security analysis has a repeatable shape: pull the image
apart, hunt the filesystem for hardcoded creds and exposed debug
services, match embedded software versions against known CVEs, and
chain whatever's found into a plausible attack path. That shape is
still done largely by hand, re-derived from scratch on every image.

This project automates it — deliberately as a set of small,
inspectable agents rather than one black-box pass. Each agent does
one job, can be run and tested on its own, and produces output a
human can check. Nothing here is an opaque LLM judgment call; the
"exploit chain" is a deterministic correlation of findings, not a
model's guess. Auditable at every step, not impressive because it's
inscrutable — that's the actual design goal, not a side effect.

## How — architecture decisions

**Agents over autonomy.** Extraction, filesystem scanning, and CVE
matching are bounded, deterministic tools, not an LLM deciding what
to do next. Reliability over cleverness — especially for something
meant to run against untrusted firmware.

**MCP as the seam between agents.** Each agent is a standalone MCP
server with one job. An orchestrating layer calls them and combines
results. This is what the "multi-agent" framing actually buys: no
agent needs to know how any other agent works, and each is
independently testable.

**Agent transport is moving from stdio-per-call to long-running HTTP
MCP servers.** The original demo spawns a fresh subprocess + stdio
session per tool call — fine for one script run, wrong for serving
multiple concurrent jobs. Long-running agents, reachable over HTTP,
let a pool of agents serve many jobs without per-call process
startup cost.

**Fast tier / deep tier split.** Extraction, filesystem scan, and CVE
matching run synchronously inside one job (seconds). Ghidra static
analysis and QEMU-based emulation/fuzzing — both much slower, both
executing or disassembling untrusted code — run as a second,
separately-queued job. A job's status is honestly two-phase: fast
findings arrive quickly, deep findings arrive later. Nothing should
force a fast analysis to wait on a slow or crashed deep-tier run.

**Isolation is a first-class constraint.** The deep tier runs with no
network egress by default (`network_mode: none`), with resource/time
limits once built. This tool's job is poking at vendor code it has
no reason to trust — that's the actual threat model, not a
hypothetical.

**System of record: PostgreSQL only.** Redis holds nothing durable —
it's purely the RQ job broker. No split-brain between two stores
with different consistency guarantees.

**Stack: Flask + RQ + PostgreSQL + Podman Compose** — matching
Sentinel Proxy's stack, so there's one set of operational patterns
across projects instead of a different one per repo. RQ (not `arq`)
specifically because it's the natural sync pairing for Flask — `arq`
is asyncio-only and was only under consideration when FastAPI was. The
agents' own MCP tool calls are still async internally (the MCP client
SDK requires it), so each RQ task wraps its agent calls in
`asyncio.run()`. Worth naming plainly as a seam, not a clean
abstraction.

**Working conventions for this project specifically:**
- Documentation in Why/How/What format, no timeline or academic
  framing, narrative over metrics-heavy — matching Sentinel Proxy's
  documentation style.
- Podman Compose, not Docker Compose (though the compose file syntax
  is compatible with either).
- The original demo (root-level files) stays functional and untouched
  while the production rebuild (`scalable/`) is built alongside it —
  never break the working thing to build the better thing.

---

## Components — interfaces

### `extraction_agent.py` (MCP server, tool: `extraction-agent`)
- `extract_firmware(firmware_path: str) -> dict`
  Returns `signature_scan`, `extracted_dir`, `filesystem_root`,
  `extraction_log_tail`, `extraction_stderr_tail`. Runs `binwalk` for
  the signature scan, then `binwalk -e <basename>` with `cwd` set to
  the firmware's own directory (see gotchas below for why not
  `--directory`). Globs for the extracted directory since binwalk
  prefixes it with an underscore and suffixes `-2`, `-3`, ... if one
  already exists.

### `filesystem_agent.py` (MCP server, tool: `filesystem-agent`)
- `scan_filesystem(root: str) -> dict`
  Returns `hardcoded_creds`, `weak_accounts`, `private_keys_found`,
  `debug_services`. Regex-based: credential/key-pattern matching,
  `/etc/passwd`+`/etc/shadow` weak-field checks, private-key PEM
  markers, debug-service filename matching (telnetd, dropbear,
  inetd/xinetd configs). Credential hits are pattern flags for manual
  review, not confirmed secrets — stated explicitly in the dashboard UI.

### `cve_agent.py` (MCP server, tool: `cve-agent`)
- `find_software_versions(root: str) -> dict`
  Regex-scans binaries/configs for busybox/dropbear/openssl/uclibc
  version strings.
- `match_cve(component: str, version: str) -> dict`
  Queries the public NVD API (`services.nvd.nist.gov`), returns up to
  5 candidate CVEs with id/summary/CVSS. Sleeps 1s between calls to
  stay under the unauthenticated rate limit. An `NVD_API_KEY` env var
  support is planned but not yet wired in.

### `orchestrator.py` (MCP client, stdio)
Connects to the three agents above via `StdioServerParameters` +
`stdio_client`, runs them in sequence against one firmware image,
builds the exploit chain (`build_chain()`), writes `report.json`.
This is the piece being replaced by the Flask API + RQ worker in
`scalable/` — the chain-building logic (`build_chain`) is duplicated
client-side in JS in `dashboard.html` and should eventually live in
one place only.

### `dashboard.html`
Published as a Claude artifact and also exists as a standalone file.
Dark slate-blue theme (IBM Plex Sans/Mono), reads an uploaded
`report.json` via `FileReader`, recomputes the exploit chain
client-side (mirrors `build_chain()` in JS), renders findings with
CVSS-colored severity bars. Ships with the actual DVRF run embedded
as default data. Will move to polling a live API once one exists,
replacing the upload-based flow.

### `scalable/db/schema.sql`
```sql
jobs            -- id, firmware_filename, firmware_sha256, status
                --   (queued/fast_running/fast_done/deep_queued/
                --   deep_running/done/failed), timestamps, error
findings        -- job_id, tier ('fast'|'deep'), agent, data (jsonb)
exploit_chains  -- job_id, statement, severity
cve_cache       -- component+version PK, fetched_at, response (jsonb)
                --   — avoids re-hitting NVD for repeat vendor families
```

### `scalable/docker-compose.yml`
Postgres and Redis are live services today. Every later service
(extraction/filesystem/cve agents as HTTP MCP servers, Flask `api`,
`worker-fast` and `worker-deep` as RQ workers, isolated `ghidra-agent`
and `qemu-agent` with `network_mode: none`) is stubbed in as comments
showing exact build paths, ports, env vars, and `depends_on` — the
file is a map of the target topology, not just what's running.

### `scalable/agents/`, `scalable/api/`, `scalable/worker/`, `scalable/dashboard/`
Directory scaffolding exists; no code yet. Next actual build step.

---

## Current state

The fast-tier pipeline (`orchestrator.py` + the three stdio agents)
runs end-to-end against real firmware. Tested against **DVRF**
(Damn Vulnerable Router Firmware, Linksys E1550 base) — source:
`github.com/b1ack0wl/DVRF` (the original `praetorian-inc/DVRF` is
archived), image at `DVRF/Firmware/DVRF_v05.bin`. That run found:
`telnetd` as an exposed debug service, credential-pattern hits in
`smbpasswd`/`ez-ipupdate`/`pppoecd`/`pppd`, a private-key reference in
`libpolarssl.so`, and busybox 1.7.2 + openssl 0.9.6 — the openssl
match returned real CVEs including **CVE-2002-0656** (buffer
overflow, CVSS 7.5), which is a genuine, defensible finding.

The production rebuild (`scalable/`) has its database schema and
infrastructure skeleton in place. **Next step: convert the three
fast-tier agents from stdio scripts into long-running HTTP MCP
servers** — everything else in `scalable/` (the Flask API, the RQ
workers) depends on that being done first.

## Open decisions

- **Ghidra/QEMU: one container each, or a shared isolated sandbox?**
  They have different isolation needs — QEMU actually executes
  untrusted code (higher risk), Ghidra only needs CPU/disk for static
  analysis. Leaning toward separate containers but not committed.
- **NVD API key wiring** — planned (`.env.example` already has the
  slot), not yet implemented in `cve_agent.py`.
- **Where `build_chain()` should live once the API exists** — right
  now it's duplicated in Python (`orchestrator.py`) and JS
  (`dashboard.html`); the RQ worker will need its own copy or a
  shared source of truth.

---

## Gotchas already solved (don't rediscover these)

1. **`mcp` package v2.x renamed `FastMCP` → `MCPServer`**, moved from
   `mcp.server.fastmcp` to `mcp.server.mcpserver`. This postdates my
   training data — confirmed against the official migration guide at
   `py.sdk.modelcontextprotocol.io/v2/migration/`. Client-side
   (`ClientSession`, `StdioServerParameters`, `stdio_client`) kept
   their v1 import paths and call shapes in v2, so the orchestrator
   needed no changes — only the three agent files did.

2. **binwalk's `-e` extraction directory naming**: it prefixes the
   output directory with an underscore — `_<basename>.extracted`, not
   `<basename>.extracted` — and appends `-2`, `-3`, ... if a directory
   of that name already exists from a prior run. `extraction_agent.py`
   globs for all variants (`_<basename>.extracted`,
   `_<basename>.extracted-*`, and the no-underscore forms for safety)
   and takes the most recently modified match.

3. **Don't pass `--directory` to `binwalk -e`.** It changes the output
   layout in a way that broke the glob logic above. Instead, set
   `cwd` to the firmware's own directory in the subprocess call and
   run `binwalk -e <basename>` with a bare filename — this exactly
   matches binwalk's default behavior when run manually from that
   directory.

4. **Old TRX-style SquashFS ("non-standard signature", common on
   Broadcom/Linksys firmware like DVRF) needs `sasquatch`**, not
   standard `squashfs-tools`/`unsquashfs`. Install the maintained fork:
   `onekey-sec/sasquatch` — prebuilt `.deb` releases are available, no
   compiling needed. `apt`'s `squashfs-tools` alone silently can't
   extract this format.

5. **NVD's public API is rate-limited without a key.**
   `cve_agent.py` sleeps 1s between calls to stay under it; an API key
   (free, from `nvd.nist.gov/developers/request-an-api-key`) raises
   the limit substantially but isn't wired in yet.

6. **When pasting multi-line file replacements into a terminal,
   prefer a full heredoc overwrite (`cat > file << 'EOF' ... EOF`)
   over asking for a re-download.** Re-downloads from the chat
   interface repeatedly failed to actually overwrite the local files
   during this project's early debugging — several turns were lost to
   "the fix is right but you're still running the old file." Heredocs
   sidestep that entirely.

---

## Update, 2026-11-19 (supersedes anything above that conflicts)

**Done.** The scalable fast tier works end to end: three HTTP MCP agents,
Flask API serving the dashboard at `/`, RQ `worker-fast`, Postgres
findings/chains/`cve_cache`. Verified by uploading a firmware image over
HTTP and getting findings and chains back.

**Changed from earlier notes.**
- Runtime is Docker Compose, not Podman. Compose ports 8101-8103 for the
  agents (agents read `AGENT_PORT`), API on 8000.
- Agents live in `scalable/agents/` as `*_agent.py` with
  `Containerfile.*`; the root-level agents stay stdio for the demo.
- Volumes: `firmware` (API writes, extraction reads, read-only there) and
  `work` (extraction writes per-job dirs, other agents read-only).
  Agents refuse paths outside those roots and never follow symlinks.
- `build_chain()` now lives in `scalable/shared/chain.py`, returns
  severities (`build_chain_scored`), and emits one statement per
  component CVE summary instead of one per CVE. The dashboard no longer
  recomputes chains. The root `orchestrator.py` keeps its own copy.
- CVE matching tries an NVD CPE lookup first, then keyword search; the
  result records `match_method` and `total_matches`. NVD calls share one
  rate limiter (needed because MCP v2 runs sync tools on threads). The
  worker checks `cve_cache` and only caches non-empty answers.
- The DVRF image in the clone is `DVRF_v03.bin`, not v05.

**Gotchas added.**
- Don't edit the root-level agents' transport: `orchestrator.py` expects
  stdio; an HTTP `mcp.run(...)` makes it hang silently.
- Symlink-skip in the filesystem agent must come after the debug-service
  filename check (telnetd is usually a symlink to busybox).
- Docker named volumes take their owner from the image: the extraction
  image pre-creates `/work` and `/firmware` owned by uid 10001.
- Unset placeholder text like `<filesystem_root>` in shell commands is
  parsed as a redirect; substitute the real path.

**Still open.** Deep tier (Ghidra/QEMU, one container each vs shared
sandbox), authentication, work-directory retention, more component
patterns, hardening checks, SBOM export.

---

## Update, 2026-11-21

**Added.** Two agents (`scalable/agents/`): `hardening_agent.py` (ELF NX/PIE/RELRO/canary via
pyelftools, port 8104) and `services_agent.py` (network services plus evidence they start at
boot, port 8105). Worker runs services, hardening and CVE concurrently after the filesystem scan;
each saves its own finding; services/hardening failures are recorded as findings but don't fail
the job. `GET /jobs/<id>/sbom` returns CycloneDX 1.5 built from the CVE finding (the CVE agent now
also returns CPE names). `build_chain_scored(fs, cve, services, hardening)` adds startup evidence
to the debug-service chain, a hardening chain, and sorts chains by severity.

**Verified on DVRF_v03.** 89 MIPS executables, none with canaries; no startup scripts, so services
are only weakly evidenced via `sbin/rc` strings; telnetd binary present, no startup evidence found.

**Known limits.** NX is judged from PT_GNU_STACK only (unreliable on old MIPS toolchains). Weak
evidence from init-binary strings is noisy. The SBOM covers only the four detectable components.
Positive control for hardening: `docker compose exec hardening-agent python -c "import
hardening_agent as h; print(h._analyze('/bin/ls'))"` should show nx/pie/canary true, relro full.

---

## Update, 2026-11-21 (later)

**Added.** Services agent cross-references (`referenced_by`: other files that mention a service
name; unconfirmed leads, busybox and cited evidence files excluded; feeds the debug-service chain
sentence). CVE agent detects lighttpd, dnsmasq, curl, miniupnpd, zlib, OpenSSH in addition to the
original four (CPE vendor names for these are best-effort; a wrong one falls back to keyword search).
`janitor` service: hourly, deletes /firmware/<job>.bin and /work/<job>/ for finished jobs older than
FILE_RETENTION_DAYS (7), job rows older than RECORD_RETENTION_DAYS (90, 0 = keep), and orphaned
dirs. Optional API-key auth: set API_KEY in scalable/.env; all /jobs routes then need
`Authorization: Bearer <key>`; dashboard prompts and keeps it in sessionStorage.

**Testing the janitor.** `docker compose run --rm -e FILE_RETENTION_DAYS=0 janitor python
janitor.py --once` deletes files of every finished job (DB records stay).

---

## Update, 2026-11-21 (evidence fix)

On DVRF_v03 the original "credential hits" were prompts/format strings inside compiled binaries
(smbpasswd, pppd, pppoecd, ez-ipupdate) and the "private key" was the PEM header string inside
libpolarssl.so. The filesystem agent now separates text-file findings (`hardcoded_creds`,
`private_keys_found`; placeholder values like %s, <hidden>, $VAR are skipped) from compiled-binary
matches (`credential_strings_in_binaries`, `key_markers_in_binaries`), which do not feed chains.
Chain severities: debug service + real credentials is high only if startup is confirmed, else
medium; debug service alone is a low-severity chain. A real key stored as a DER/binary blob would
not be flagged (known gap).

---

## Update, 2026-11-21 (dashboard redesign, evidence, docs)

Dashboard rewritten (`api/static/index.html`): light/dark theme, history sidebar, drag-and-drop upload, five-stage
strip, KPI tiles, six tabs, evidence per chain, print/PDF layout, system fonts only. API now sets a
Content-Security-Policy and other security headers. Chains carry an `evidence` list (new JSONB column
`exploit_chains.evidence`, added idempotently by the API on startup; jobs analyzed earlier have none).
`build_chain_scored` returns (statement, severity, evidence). The CVE agent also returns `found_in`
(file where each version string was found). Docs in `docs/`. Fixture checker has 13 assertions.

---

## Update, 2026-11-26 (isolation, second fixture, comparison)

Compose rewritten with two networks: `backend` (internal, no route out) for all services, `edge` (egress) joined
only by the API and the CVE agent. Postgres/Redis and the agent ports are no longer published to the host (they
were on all interfaces before); smoke_test.py/pipeline_test.py can no longer reach agents from the host.
Second fixture (`tests/make_fixture2.sh`, `check_cpio_fixture.py`, shared `tests/common.py`): cpio image with
hand-assembled ARM LE and MIPS BE ELF binaries. Comparison: `GET /jobs/<old>/compare/<new>` (`api/diff.py`) and a
Changes tab in the dashboard; `tests/check_compare.py`. Deep tier still unbuilt; it will add statuses
deep_queued/deep_running/done, which the checkers, dashboard polling and janitor must handle.

---

## Update, 2026-11-27 (deep tier: Ghidra)

Optional deep tier (off by default; `DEEP_TIER=1` and `COMPOSE_PROFILES=deep` in scalable/.env). `ghidra-agent`
(Ghidra 12.1.4 pinned with SHA-256 verified at image build; JDK 21; internal network only, /work read-only, caps
dropped, 3 GB / 2 CPU / 512 PIDs) exposes `start_analysis` / `get_analysis` (start-and-poll, so no long HTTP call);
`worker-deep` consumes the `deep` queue. Job statuses: fast tier sets `deep_queued` (instead of `fast_done`), deep
worker sets `deep_running` then `done`; deep failure is a finding with `error`, job still `done`. Ghidra script
`agents/ghidra_scripts/FwaRiskyCalls.java` lists references to risky imports (unbounded copy, command exec) with caller
and address; `build_deep_chains` turns network-facing hits into medium "review lead" chains. Dashboard: Deep analysis
tab and sixth stage; polling continues until `done`. Ghidra 12.2 (JDK 25) is out; moving needs a JDK 25 base image.
Removed stale scaffolding: scalable/agents/{cve,extraction,filesystem}, scalable/ARCHITECTURE.md.

---

## Update, 2026-11-27 (deep tier verified)

Deep tier verified end to end: fixture job went queued -> fast_running -> deep_queued -> deep_running -> done (146 s);
Ghidra 12.1.4 analyzed bin/ls (x86-64, 524 functions) in about 110 s. Positive control: tests/make_fixture3.sh
compiles tests/deep_fixture/demod.c in a throwaway ubuntu container (the binary is git-ignored) and
check_deep_fixture.py asserts network imports, one reference each to strcpy/sprintf/system in main, and both
deep chains. Gotcha: `docker compose up -d` does NOT rebuild images of services that already exist; always use
`docker compose up -d --build` after changing code. With DEEP_TIER=1 every upload takes at least ~2.5 minutes to
reach `done` (fast results appear after ~10 s; DEEP_MAX_BINARIES defaults to 5).

---

## Update, 2026-11-28 (first real vendor image)

TP-Link WR841N and Tenda AC15 images through the full pipeline and the Changes tab. Found: 17 "credential hits" were
all password-like names in web UI HTML/JS. Fix: filesystem agent skips .htm/.html/.js/.css/.map/.svg for
credentials (counted in `web_assets_skipped`), and rejects values containing code characters `(){}[]<>;`.
Chains: dropbear (SSH) is no longer called a cleartext shell; the no-credentials debug chain is medium only for a
telnetd that is confirmed at boot, otherwise low. Deep chains tag multi-call binaries (busybox, *multi*).
Regression: tests/make_fixture4.sh + check_web_noise.py. Dashboard tab labels shortened.
