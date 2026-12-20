#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() {
  printf '%s watchdog: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
  exit 1
}

log() {
  printf '%s watchdog: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

if [[ $# -gt 1 ]]; then
  die "Usage: watchdog.sh [blue|green]"
fi

if [[ $# -eq 1 ]]; then
  slot=$1
else
  active_file="${ORIGIN_ROOT:-$PWD}/active"
  [[ -f $active_file && -r $active_file && ! -L $active_file ]] || die "Missing or linked active slot file: $active_file"
  IFS= read -r slot <"$active_file" || true
  slot=${slot//[[:space:]]/}
fi

case $slot in
  blue|green) ;;
  *) die "Expected slot blue or green (got '${slot:-}')" ;;
esac

container="nightmail-origin-${slot}-rust-1"
if ! state=$(docker inspect -f '{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container" 2>&1); then
  if [[ $state == *"No such object"* || $state == *"No such container"* ]]; then
    exit 0
  fi
  die "$state"
fi

read -r running health <<<"$state"
if [[ $running == true && $health == unhealthy ]]; then
  liveness_cmd=(docker exec "$container" /nightmail-api --liveness)
  if command -v timeout >/dev/null 2>&1; then
    liveness_cmd=(timeout 10 "${liveness_cmd[@]}")
  fi
  if "${liveness_cmd[@]}" >/dev/null 2>&1; then
    log "skipping restart for $container: readiness unhealthy but HTTP liveness probe passed"
    exit 0
  fi
  log "restarting unresponsive container $container (stop timeout 160s)"
  docker restart -t 160 "$container" >/dev/null
  log "restarted $container"
fi
