#!/usr/bin/env bash
# Builds a tiny synthetic SquashFS firmware with known, planted findings (see check_fixture.py).
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose exec -T extraction-agent bash -c '
set -e
rm -rf /tmp/fx && mkdir -p /tmp/fx/{bin,etc/init.d,etc/ssl,usr/sbin,usr/lib}
cd /tmp/fx
cp /bin/ls bin/ls
printf -- "BusyBox v1.19.4 multi-call binary\n" > bin/busybox
ln -s ../../bin/busybox usr/sbin/telnetd
printf -- "#!/bin/sh\ntelnetd -l /bin/sh -p 2323 &\n" > etc/init.d/rcS
printf -- "root::0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home/admin:/bin/sh\n" > etc/passwd
printf -- "admin_password=hunter2\nwan_proto=dhcp\n" > etc/router.conf
printf -- "-----BEGIN RSA PRIVATE KEY-----\nFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n-----END RSA PRIVATE KEY-----\n" > etc/ssl/server.key
printf -- "Dnsmasq version 2.78\n" > usr/lib/about.txt
mksquashfs /tmp/fx /tmp/fixture.sqfs -noappend -all-root > /dev/null
ls -l /tmp/fixture.sqfs
'
docker compose cp extraction-agent:/tmp/fixture.sqfs ./firmware/fixture.sqfs
echo "wrote firmware/fixture.sqfs"
