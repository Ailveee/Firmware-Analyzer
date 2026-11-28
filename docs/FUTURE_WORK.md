# Future work and scope decisions

## Deliberately out of scope: emulation (QEMU)

The analyzer never executes anything from a firmware image. That is a design boundary, not a gap: it is what lets
the tool analyze hostile images without taking on the risk of running them, and it is a sentence the project can
say without qualification. Emulation would break it, so it is left out on purpose.

If it is added later, the safest shape is **QEMU user-mode emulation** (`qemu-user-static`, one apt package that
covers MIPS in both endiannesses, ARM, AArch64 and x86) in its own opt-in compose profile, separate from the
Ghidra deep tier:

- **What it would do:** a short probe of each network-facing binary (`--version`, `-h`, a few seconds), recording
  whether it started, crashed or lacked a library, and any version banner it printed. Banners could feed component
  detection as a third source beside the string scan.
- **What it would not do:** confirm exploitability. Most router daemons need NVRAM, device nodes and kernel
  interfaces that user-mode emulation does not provide, so many would exit immediately. Full-system emulation
  (Firmadyne/FirmAE style) would go further but needs gigabytes of kernels, privileged containers and per-vendor
  tuning, and is notoriously unreliable across vendors.
- **Risk to design for:** user-mode QEMU forwards the program's system calls to the host kernel, so the container is
  the real boundary: internal network only, no capabilities, a read-only copy of the files, CPU, memory and time
  limits, and a restrictive seccomp profile. The documentation would have to state plainly that this tier runs
  untrusted code.

## Other planned work

- **Per-user accounts and TLS.** Today there is one shared API key over plain HTTP on localhost. Both are needed
  before the service runs anywhere shared.
- **More detection patterns.** The kernel version (for example from `/lib/modules/<version>`) and more embedded
  components in the CVE agent, which also widens the SBOM.
- **Ghidra container hardening.** A read-only root filesystem once the write locations are confirmed, and a move to
  Ghidra 12.2 (needs a JDK 25 base image; 12.1.4 on JDK 21 is pinned today).
- **Run-time tuning.** `DEEP_MAX_BINARIES` and the per-binary time limit are environment settings, and a deep run
  takes about two minutes per binary on a laptop.
- **A continuous-integration job** that builds the stack and runs the fixture checks on every push.
