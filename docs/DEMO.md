# Demo script (about 6 minutes)

## Before you start

- Stack is up: `docker compose up -d` in `scalable/`, then open http://localhost:8000.
- If an API key is set, have it ready (it is in `scalable/.env`).
- Have `firmware/DVRF_v03.bin` ready to drop on the page. As a backup, `firmware/fixture.sqfs` finishes quickly
  and has planted findings (`bash tests/make_fixture.sh` rebuilds it).
- NVD lookups take longer without an API key. Do one run beforehand so the CVE cache is warm.

## The walkthrough

1. **State the problem (30 s).** Firmware analysis follows a repeatable shape and is usually done by hand.
   This tool automates that shape as small, inspectable agents, and nothing in it is an LLM guess.
2. **Upload DVRF (30 s).** Drag the file onto the page. Point at the progress strip: extraction and the
   filesystem scan run first, then boot services, hardening and CVE matching run together.
3. **Exploit chains tab (90 s).** Open one chain and expand its Evidence. Say: every chain lists exactly what it
   is built from. Read the telnetd sentence aloud: it says "present", and that startup is not confirmed.
4. **Components & CVEs (45 s).** Show the match counts and the "indicative only" note. Say why the numbers are
   large: version ranges, and vendors backport fixes.
5. **Boot services (45 s).** Show "not confirmed" versus "possible", and the note about the compiled init binary.
6. **Hardening (30 s).** The bars show no canaries, no PIE, weak RELRO across 89 MIPS executables.
7. **Secrets tab (45 s).** Show the section for strings inside compiled binaries and explain why they are kept
   out of the chains. This is the part to dwell on: the tool corrects its own false positives.
8. **Export (30 s).** Download the SBOM, or print the report to PDF.
9. **Changes tab (45 s).** Upload a second image (the fixtures work) and compare it with the first: components,
   chains, hardening and exposures that changed.
10. **Deep analysis tab (45 s, if enabled).** Show a network-facing binary and its risky call sites, and read the
    wording: review leads, not vulnerabilities. A run took about two minutes for a single binary on a laptop, so
    start it before you begin talking.

## Questions to expect

**Why not use an LLM for the analysis?** Every finding needs to be checkable. The agents are deterministic and
the chains are a fixed correlation, so a reviewer can follow each claim to a file, a line or an NVD entry.

**Is telnetd actually exploitable?** The tool does not claim that. It found the binary and found no evidence that
it starts at boot. Confirming would need emulation or manual review, which is what the planned deep tier is for.

**Why so many CVEs?** They are version-range matches from NVD. The report ranks them by CVSS, says they are
indicative, and notes that patched firmware often keeps the old version string.

**How does it scale?** Jobs go through a queue to stateless agents, so more workers can be added. It has not been
load tested, and the public NVD API is rate limited, which is why lookups are cached and paced.

**What about false negatives?** Detection is pattern based. Keys stored as binary blobs, services started by
compiled init code and components without version strings can be missed. The README and the report state this.

**How safe is it to analyze hostile firmware?** Nothing is executed. Agents are non-root, read-only on the
extracted tree, path-guarded and symlink-safe. Everything except the CVE lookup runs on an internal Docker network with no route out, so a compromised
extractor cannot phone home. Extraction still parses untrusted data, which is why it is the component to isolate hardest.

## If something goes wrong

- Stuck at "Running" for the CVE stage: the NVD API is slow or rate limiting. Wait, or set `NVD_API_KEY`.
- 401 in the browser: enter the API key from `.env` when prompted.
- Nothing to show: upload `firmware/fixture.sqfs`, which is small and has planted findings.
