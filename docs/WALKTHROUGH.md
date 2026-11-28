# Firmware / IoT Security Analyzer: walkthrough

## Why

Looking at a firmware image has a repeatable shape: unpack it, look through the filesystem for credentials and
debug services, find out which components it carries and what is publicly known about them, and ask how those
findings combine. That work is usually redone by hand for each image, and a script that does it in one opaque
pass is hard to trust.

This project automates the shape without hiding it. Each step is a small agent that does one job and returns
output a person can read. The exploit chains are a deterministic correlation of those outputs, not a model's
guess, and each one lists the evidence it was built from.

## How

**Small agents over one big pass.** Extraction, filesystem scanning, CVE matching, binary hardening and boot
services are separate MCP servers. A worker calls them and combines the results. Any agent can be run, tested or
replaced without touching the others, and the dashboard can show exactly what each returned.

**Evidence tiers instead of confident claims.** The report says how sure it is. A service that a startup script
launches is "starts at boot"; a name found inside a compiled init binary is "possible"; a binary with no
reference anywhere is "not confirmed". CVE results are version-range candidates, and the sentence that reports
them says vendors often backport fixes without changing a version string. Severity follows the evidence: "high" is
reserved for exposure the tool confirmed (for example a service that starts at boot together with real credentials),
so version-range CVE matches are capped at medium.

**Least privilege around untrusted input.** Agents run as a non-root user, mount the extracted tree read-only
(only extraction can write), refuse paths outside their volume and never follow symlinks out of the image.
Nothing from a firmware image is executed.

**A job service, not a script.** A Flask API accepts uploads and a queue hands them to a worker. Results live in
PostgreSQL, CVE lookups are cached, and a janitor expires old files. The slow NVD lookup runs alongside the
other stages instead of after them.

## What it does on a real image

Run on DVRF (Damn Vulnerable Router Firmware, Linksys E1550 base), the pipeline unpacks a Broadcom TRX image with an
old SquashFS filesystem, then finds:

- busybox 1.7.2 and openssl 0.9.6, with 17 and 86 candidate CVEs in their affected ranges;
- 89 MIPS executables, none with a stack canary, none with a non-executable-stack marker, and 80 not position
  independent;
- a `telnetd` binary, with no startup script anywhere in the image (DVRF starts services from a compiled `rc`
  binary), so the report says it is present but not confirmed to start;
- four credential-like strings and one PEM header string, all inside compiled files, which it lists separately
  because they are prompts and key-parsing code, not secrets.

## What it got wrong, and what changed

The first version reported those four strings as credential hits, treated the PEM header inside a crypto library
as a private key, called `telnetd` "exposed", and built a high-severity chain on top. Reading the evidence showed
none of that was supported. Findings are now split by file type, secrets only count when they come from text
files with a real value, `telnetd` is "present", and a debug-service chain is high severity only when something
confirms it starts at boot. On DVRF that removed the dramatic chain, which is the correct result.

The first real vendor image (a TP-Link router) found the same mistake again, one level up: seventeen "credential
hits" that were all variable names in the web UI's HTML and JavaScript, which had also pushed a debug-service chain to
high severity. Web assets are now not scanned for credentials (the report counts how many were ignored), values that
look like code are rejected, and dropbear is described as an SSH server and no longer as a cleartext shell.

Two smaller bugs showed up while designing tests: an `x` in a password field (a shadowed password, normal and
safe) was flagged as weak, and the hardening chain would have fired on a fully hardened image. A small
synthetic firmware with planted findings now tests the detection paths DVRF does not exercise.

## What it does not do

- It does not run or emulate firmware, so it cannot confirm that anything is exploitable.
- Detection is pattern based: a private key stored as a binary blob, a service launched by a compiled init
  binary, or a component without a version string will be missed or only weakly evidenced.
- NX is judged from a `PT_GNU_STACK` marker, which older MIPS toolchains often omit.
- The SBOM covers the ten components the CVE agent can recognize, not everything in the image.

## Where it goes next

Future work is in `FUTURE_WORK.md`: emulation is left out on purpose, because it would execute untrusted code and
break the "nothing from the image is executed" boundary; more component patterns; and per-user accounts with TLS
for the service. An optional deep tier already runs Ghidra static analysis in a locked-down container and reports
call sites of risky functions in network-facing binaries as review leads.
