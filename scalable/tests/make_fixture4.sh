#!/usr/bin/env bash
# Builds a cpio firmware shaped like a router web UI: password-like names only in HTML/JS, dropbear started from an init script.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose exec -T extraction-agent bash -c '
set -e
rm -rf /tmp/fx4 && mkdir -p /tmp/fx4/web/main /tmp/fx4/web/js /tmp/fx4/usr/bin /tmp/fx4/etc/init.d
printf "<script>var Pwd = arg; password=password; pwd=wlanObj.X_TP_PreSharedKey}else{if(x){</script>\n" > /tmp/fx4/web/main/password.htm
printf "var str = {pwd:\"Ping\", PASSWORD:\"Passwort\"};\n" > /tmp/fx4/web/js/str.js
printf "stub\n" > /tmp/fx4/usr/bin/dropbear
printf "#!/bin/sh\n/usr/bin/dropbear -p 22 &\n" > /tmp/fx4/etc/init.d/rcS
printf "wan_proto=dhcp\n" > /tmp/fx4/etc/router.conf
cd /tmp/fx4 && find . | cpio -o -H newc --quiet > /tmp/fixture4.cpio'
docker compose cp extraction-agent:/tmp/fixture4.cpio ./firmware/fixture-web.bin
echo "wrote firmware/fixture-web.bin"
