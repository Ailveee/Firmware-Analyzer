# Firmware / IoT Security Analyzer

A multi-agent pipeline that extracts, analyzes, and hunts for
vulnerabilities in router/camera/IoT firmware images, built as a set of
independent agents coordinated through MCP rather than one monolithic
analysis script. Upload an image, watch the stages complete, and get a
findings report where every claim can be traced back to the tool that
produced it.

## Why

Firmware security analysis has a repeatable shape: pull the image
apart, hunt the filesystem for hardcoded creds and exposed debug
services, match embedded software versions against known CVEs, and
chain whatever's found into a plausible attack path. That shape is
still done largely by hand, re-derived from scratch on every image.

This project automates it, deliberately as a set of small, inspectable
agents rather than one black-box pass. Each agent does one job, can be
run and tested on its own, and produces output a human can check.
Nothing here is an opaque LLM judgment call; the "exploit chain" is a
deterministic correlation of findings, not a model's guess. That's
intentional: the goal is a tool that's auditable at every step, not one
that's impressive because it's inscrutable.

## How

**Agents over autonomy.** Extraction (binwalk), filesystem scanning
(creds, keys, debug services), and CVE matching are bounded,
deterministic tools, not an LLM deciding what to do next. Reliability
over cleverness, especially for something that handles untrusted
firmware.

**MCP as the seam between agents.** Each agent is a standalone MCP
server with one job. A worker calls them in order and combines the
results, so no agent needs to know how any other works, and each is
independently testable and swappable.

**A job service around the agents.** A Flask API accepts an upload and
queues a job; an RQ worker runs the three agents and writes findings
and exploit chains to PostgreSQL (the only system of record; Redis is
just the broker). Job status is honestly staged, so partial results show
up as each agent finishes.

**Honest about uncertainty.** Credential hits are pattern flags for
manual review, not confirmed secrets. CVE matches are version-range
candidates, not confirmed exploitability: vendors often patch without
changing a version string, and the report says so next to the numbers.
The dashboard also shows each agent's raw output.

**Fast tier / deep tier (deep tier optional).**
Extraction, scanning and CVE matching take seconds. Ghidra static
analysis takes minutes and disassembles untrusted code, so it runs as a
separately queued phase in a locked-down container (internal network only,
read-only access to the extracted files, no capabilities, resource limits).
A slow or crashed deep-tier run never blocks or invalidates the fast
results. It reports call sites of risky functions in network-facing
binaries as review leads, not confirmed vulnerabilities. QEMU emulation is
not built.

**Stack.** Flask + RQ + PostgreSQL + Docker Compose.

## What

- `scalable/`: the containerized service. Five HTTP MCP agents (extraction,
  filesystem, CVE, binary hardening, boot services)
  (`agents/`), a Flask API with a built-in dashboard (`api/`), the RQ
  worker (`worker/`), the exploit-chain logic (`shared/chain.py`) and
  the Postgres schema (`db/`) and a janitor that expires old uploads
  and extracted files (`janitor/`).
- Root-level `extraction_agent.py`, `filesystem_agent.py`,
  `cve_agent.py`, `orchestrator.py`: the original single-firmware demo
  (stdio agents, sequential, no persistence), still working on its own.
  Setup in `SETUP.md`.
- `dashboard.html`: the original standalone viewer for the demo's
  `report.json`.

### Results on a real image

Run against DVRF (Damn Vulnerable Router Firmware, Linksys E1550 base),
the pipeline finds: `telnetd` present as a debug service (whether it starts at boot is not confirmed),
credential-like strings and a PEM header string inside compiled
binaries (`smbpasswd`, `pppd`, `libpolarssl.so` and others), which on
inspection are prompts and key-parsing code and not secrets, so they are
listed separately and do not drive exploit chains, and the embedded
software busybox 1.7.2 and openssl 0.9.6, matched against 17 and 86
candidate CVEs respectively. The hardening agent scores its 89 MIPS
executables: none have stack canaries, none carry a non-executable-stack
marker, and 80 are not PIE. The boot-services agent finds no startup
scripts (DVRF launches services from a compiled `rc` binary), so it
reports service names inside `sbin/rc` as weak evidence only. A
CycloneDX SBOM of the detected components can be exported.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): components, data flow, permissions, how to add an agent
- [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md): why it is built this way, what it finds, what it got wrong and fixed
- [`docs/DEMO.md`](docs/DEMO.md): a six-minute demo script and the questions to expect
- [`docs/FUTURE_WORK.md`](docs/FUTURE_WORK.md): scope decisions (why nothing is emulated) and planned work
- [`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md): a guided tour of one chain from file to screen, with questions and answers

## Run it

Requires Docker with Compose. From the repo root:

```bash
cd scalable/agents
# sasquatch is needed to extract old Broadcom/Linksys SquashFS images
curl -L -o sasquatch.deb https://github.com/onekey-sec/sasquatch/releases/download/sasquatch-v4.5.1-6/sasquatch_1.0_amd64.deb
cd ..
docker compose up -d --build
```

Open http://localhost:8000 and upload a firmware image. A sample is
DVRF: https://github.com/b1ack0wl/DVRF (the original
praetorian-inc/DVRF is archived). Set `NVD_API_KEY` in `scalable/.env`
(see `.env.example`) for a higher NVD rate limit.

To enable the optional Ghidra deep tier, add `DEEP_TIER=1` and `COMPOSE_PROFILES=deep` to
`scalable/.env` and rebuild; the build downloads Ghidra and verifies its SHA-256.

The API binds to localhost only. Set `API_KEY` in `scalable/.env` to require
`Authorization: Bearer <key>` on every `/jobs` route (the dashboard prompts
for it once per session). It is a shared secret over plain HTTP, not user
accounts, so put it behind TLS before exposing it beyond localhost. A
`janitor` service deletes uploads and extracted files after 7 days and job
records after 90 (`FILE_RETENTION_DAYS`, `RECORD_RETENTION_DAYS`).

## Test fixture

`scalable/tests/make_fixture.sh` builds a tiny synthetic firmware with planted
findings (an empty-password account, a text-file credential, a fake PEM key,
a `telnetd` started from an init script, two component version strings, one
hardened binary). `python tests/check_fixture.py` uploads it and asserts what
comes back, so the detection paths that DVRF does not exercise are tested too.
`tests/make_fixture2.sh` and `tests/check_cpio_fixture.py` do the same for a cpio image with hand-assembled
ARM and big-endian MIPS binaries, and `tests/check_compare.py` checks the version comparison.
`tests/make_fixture3.sh` and `tests/check_deep_fixture.py` compile a toy C network daemon (it calls `strcpy`,
`sprintf` and `system`) and check that the Ghidra deep tier finds those call sites (needs `DEEP_TIER=1`).

## Roadmap

See [`docs/FUTURE_WORK.md`](docs/FUTURE_WORK.md): emulation is out of scope on purpose (nothing from a firmware
image is executed), plus per-user accounts with TLS and more detection patterns.

## License

MIT, see [`LICENSE`](LICENSE).
