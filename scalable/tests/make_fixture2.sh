#!/usr/bin/env bash
# Builds a tiny cpio firmware with hand-assembled ARM and MIPS ELF binaries (see check_cpio_fixture.py).
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose exec -T extraction-agent python3 - << 'PY'
import os
import shutil
import struct
import subprocess

PT_LOAD, PT_GNU_STACK = 1, 0x6474E551


def elf32(endian, machine, segments, tail=b""):
    e = "<" if endian == "little" else ">"
    ident = b"\x7fELF" + bytes([1, 1 if endian == "little" else 2, 1, 0]) + bytes(8)
    header = ident + struct.pack(e + "HHIIIIIHHHHHH", 2, machine, 1, 0x10000, 52, 0, 0, 52, 32, len(segments), 40, 0, 0)
    phdrs = b"".join(struct.pack(e + "IIIIIIII", ptype, 0, 0x10000, 0x10000, 0, 0, flags, 4) for ptype, flags in segments)
    return header + phdrs + tail


root = "/tmp/fx2"
shutil.rmtree(root, ignore_errors=True)
for d in ("usr/sbin", "bin", "etc"):
    os.makedirs(f"{root}/{d}")

# ARM (EM_ARM=40), little endian, with a non-executable-stack marker; carries a dropbear version string
open(f"{root}/usr/sbin/dropbear", "wb").write(elf32("little", 40, [(PT_LOAD, 5), (PT_GNU_STACK, 6)], b"dropbear_2019.78\0"))
# MIPS (EM_MIPS=8), big endian, no stack marker at all
open(f"{root}/bin/mipsprog", "wb").write(elf32("big", 8, [(PT_LOAD, 5)]))
open(f"{root}/etc/shadow", "w").write("root:$1$abcdefgh$ABCDEFGHIJKLMNOPQRSTUV:19000:0:99999:7:::\n")
for p in ("usr/sbin/dropbear", "bin/mipsprog"):
    os.chmod(f"{root}/{p}", 0o755)

subprocess.run("cd /tmp/fx2 && find . | cpio -o -H newc --quiet > /tmp/fixture2.cpio", shell=True, check=True)
print(os.path.getsize("/tmp/fixture2.cpio"), "bytes")
PY
docker compose cp extraction-agent:/tmp/fixture2.cpio ./firmware/fixture-cpio.bin
echo "wrote firmware/fixture-cpio.bin"
