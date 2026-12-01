#!/bin/bash
set -euo pipefail
C=/etc/nightmail-mx
args=(--rm --network mx-scanners --dns 172.29.84.1 --cap-drop NET_RAW --security-opt no-new-privileges
      --log-driver journald --name "mx-$1")
case "$1" in
clamd)
  exec docker run "${args[@]}" -p 127.0.0.1:3310:3310 -v mx-clam-db:/var/lib/clamav \
    -e TZ=UTC -e CLAMD_CONF_TCPAddr=0.0.0.0 -e CLAMD_CONF_StreamMaxLength=100M -e CLAMD_CONF_MaxFileSize=400M \
    -e CLAMD_CONF_MaxScanSize=400M -e CLAMD_CONF_PCREMaxFileSize=400M -e CLAMD_CONF_AlertExceedsMax=yes \
    -e CLAMD_CONF_MaxScanTime=9000 -e FRESHCLAM_CHECKS=12 \
    clamav/clamav-debian:1.5.5@sha256:85f35b3eee903dbd96c5ca250c5aa13d230d97987c0f876f7d46f001f9414239 ;;
rspamd)
  exec docker run "${args[@]}" -p 127.0.0.1:11333:11333 -v "$C/rspamd:/etc/rspamd/override.d:ro" \
    -v "$C/no-bayes.conf:/usr/share/rspamd/config/statistic.conf:ro" -e RSPAMD_MAPS_MIRROR=/nonexistent \
    rspamd/rspamd:4.3.1@sha256:48abfb002120face66eab1f43bd1a22d98cbe058749a412fb3e9403449a022c7 ;;
*) exit 2 ;;
esac
