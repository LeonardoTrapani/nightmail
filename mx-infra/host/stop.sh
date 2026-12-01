#!/bin/bash
set -euo pipefail
# A stopped/crashed container is not a planned drain. Keep container IDs local and tie the marker to this incarnation.
if id=$(docker inspect -f '{{if .State.Running}}{{.Id}}{{end}}' mx-gateway) && [[ "$id" =~ ^[0-9a-f]{64}$ ]]; then
  printf '%s\n' "$id" >/var/lib/nightmail-mx/planned-stop
fi
exec docker stop --time 110 mx-gateway
