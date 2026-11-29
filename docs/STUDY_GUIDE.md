# Study guide: understanding the analyzer

## How to use this

1. Run `python3 tests/check_fixture.py` (or upload any image) and note the job id.
2. Run `python3 tests/trace_chain.py <job id> 1`. It follows the first chain back to the raw agent output behind
   each piece of its evidence.
3. Read the stops below in order. At each stop, open the file and find the function named.
4. Cover the answer key at the bottom and try to answer the questions out loud.

## The tour: one chain, from file to screen

The chain: "Debug service present + weak/hardcoded credentials => potential remote shell if it is enabled.
Startup evidence: telnetd is launched from etc/init.d/rcS." (the first synthetic fixture).

**Stop 1, the input.** The image holds three facts. `etc/init.d/rcS` runs `telnetd -l /bin/sh -p 2323 &`.
`etc/router.conf` contains `admin_password=hunter2`. `usr/sbin/telnetd` is a symlink to busybox. Everything below
is derived from those three facts.

**Stop 2, extraction** (`agents/extraction_agent.py`, `extract_firmware`). Copies the image into `/work/<job>/`,
runs binwalk in that directory, and returns `filesystem_root`. Every later agent reads that tree read-only.
Question to ask: why copy the image instead of unpacking it where it lies?

**Stop 3, filesystem scan** (`agents/filesystem_agent.py`, `scan_filesystem`). `telnetd` is found by file name:
the symlink is recorded *before* it is skipped (`_is_debug_name`), because telnetd is almost always a symlink.
The password comes from `_first_cred`, which rejects placeholder values and code-like values. HTML/JS files and
compiled binaries are not counted as credentials at all. Output keys: `debug_services`, `hardcoded_creds`.

**Stop 4, boot services** (`agents/services_agent.py`, `find_boot_services`). Finds service binaries by name, reads
the startup files (`_startup_files`: inittab, init.d, inetd), matches service names with `NAME_RE`, and takes the
port from `-p 2323`. The result carries `startup_evidence: configured` plus the exact line. The other levels are
`weak` (name inside a compiled init binary), `disabled` and `none`.

**Stop 5, the worker** (`worker/tasks.py`, `_pipeline`). Runs extraction, then the filesystem scan, then services,
hardening and CVE matching at the same time (`asyncio.gather`). Each stage saves a row in `findings` as soon as it
finishes. Extraction, filesystem and CVE are required: a failure fails the job. Services and hardening are optional:
a failure is stored as a finding with an `error` field.

**Stop 6, correlation** (`shared/chain.py`, `build_chain_scored`). A pure function with no model and no network:
debug files plus (weak account or credential) produce the chain. `_debug_configured` decides high versus medium,
`_startup_evidence` builds the evidence list, and the result is sorted by severity.

**Stop 7, storage and delivery** (`db/schema.sql`, `api/app.py`). The chain becomes an `exploit_chains` row
(statement, severity, evidence JSONB). `GET /jobs/<id>` returns the job, its findings and its chains.

**Stop 8, the screen** (`api/static/index.html`, `renderChains`, `chainCard`). Every string is HTML-escaped,
because firmware content is untrusted. Evidence sits behind a toggle.

**The other tour, the deep tier.** `worker/tasks.py` `_finish_fast_tier` sets `deep_queued` and enqueues on the
`deep` queue. `run_deep_tier` asks the Ghidra agent to start an analysis and polls it (`agents/ghidra_agent.py`).
Ghidra runs `agents/ghidra_scripts/FwaRiskyCalls.java`. `build_deep_chains` turns network-facing hits into medium
"review lead" chains.

## Questions

1. Why are the exploit chains deterministic instead of written by a model?
2. What does "high" mean in this tool, and what does it not mean?
3. Why does the filesystem agent ignore HTML/JS files and strings inside binaries when looking for credentials?
4. What is the difference between `configured`, `weak` and `none` for a service?
5. If the hardening agent crashes, what happens to the job? What if the CVE agent crashes?
6. Which services have internet access, and why only those?
7. What does `deep_queued` mean, and what happens if the deep stage fails?
8. Why does the Ghidra agent use start-and-poll instead of one long call?
9. Why does the CVE cache skip empty answers?
10. Name three things the analyzer cannot tell you.
11. Why does the janitor leave directories that don't look like job ids alone?
12. Why `docker compose up -d --build` and not just `up -d`?

## Answer key

1. So every claim can be checked. A reviewer can follow a chain to a file, a line or an NVD entry, and the same
   input always gives the same output.
2. Something the tool confirmed, for example a service that starts at boot together with a real credential. It
   does not mean "has a high CVSS candidate": version-range CVE matches are unconfirmed, so they cap at medium.
3. In UI code and compiled files, password-like text is a variable name, a prompt or a format string, not a secret.
   Counting them produced seventeen false "credentials" on the first real router image. They are counted and shown
   separately so nothing is hidden, but they feed no chain.
4. `configured`: a startup script, inittab or inetd entry launches it. `weak`: its name appears inside a compiled
   init binary. `none`: the binary exists with no evidence either way, which is not proof it is off.
5. Hardening is optional, so its error is stored as a finding and the job completes. The CVE stage is required,
   so a crash there fails the job.
6. The API (so you can reach it on localhost) and the CVE agent (NVD lookups). Everything else sits on an
   internal network with no route out, so a compromised extractor cannot phone home.
7. The fast results are complete and the Ghidra stage is waiting for its worker. A deep failure is recorded as a
   finding with an error and the job still finishes as `done` with its fast results intact.
8. Ghidra takes minutes per binary, and one HTTP call held open that long is fragile. The agent returns a run id
   immediately and the worker polls for the result.
9. An NVD error or an empty keyword search should not stick for 30 days. Only real, non-empty answers are cached.
10. Whether anything is exploitable; whether a service really starts when a compiled init binary launches it;
    private keys stored as binary blobs; components without a version string; and NX on old MIPS toolchains, which
    often omit the marker.
11. It only deletes things it can prove it owns: a UUID-named upload or work directory. Anything else is left alone.
12. Plain `up -d` only builds images that don't exist yet, so it silently keeps old code for services that are
    already running.

## The two-minute explanation

Firmware analysis follows a repeatable shape, and I automated it as small agents that each do one job and return
output you can read. A queue hands an uploaded image to a worker, which calls an extraction agent and then scans the
filesystem, boot configuration, binary hardening and embedded components against NVD. Exploit chains are a fixed
correlation of those findings, and each one lists the exact evidence it rests on. I care more about being right
than being alarming: severity follows evidence, so a version match on its own never goes above medium, and the first
real router image showed me my own false positives, which I fixed and covered with a regression test. An optional
deep tier runs Ghidra in a locked-down container to find call sites worth reviewing. Nothing from a firmware image is
ever executed, which is what lets it analyze hostile images safely.
