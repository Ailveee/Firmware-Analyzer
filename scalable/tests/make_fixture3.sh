#!/usr/bin/env bash
# Builds a cpio firmware holding a toy network daemon that calls strcpy, sprintf and system.
# Needs Docker with internet access: the C source is compiled in a throwaway ubuntu container.
set -euo pipefail
cd "$(dirname "$0")/.."
src="$PWD/tests/deep_fixture"
cid=$(docker create ubuntu:24.04 bash -c \
  'apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev >/dev/null && gcc -O0 -U_FORTIFY_SOURCE -fno-stack-protector -no-pie -o /tmp/demod /tmp/demod.c')
docker cp "$src/demod.c" "$cid:/tmp/demod.c"
docker start -a "$cid" > /dev/null
docker cp "$cid:/tmp/demod" "$src/demod"
docker rm "$cid" > /dev/null
docker compose cp "$src/demod" extraction-agent:/tmp/demod
docker compose exec -T extraction-agent bash -c '
set -e
rm -rf /tmp/fx3 && mkdir -p /tmp/fx3/usr/sbin /tmp/fx3/etc
cp /tmp/demod /tmp/fx3/usr/sbin/demod
chmod 755 /tmp/fx3/usr/sbin/demod
printf "wan_proto=dhcp\n" > /tmp/fx3/etc/router.conf
cd /tmp/fx3 && find . | cpio -o -H newc --quiet > /tmp/fixture3.cpio'
docker compose cp extraction-agent:/tmp/fixture3.cpio ./firmware/fixture-deep.bin
echo "wrote firmware/fixture-deep.bin"
