#!/bin/bash
set -euo pipefail
export LC_ALL=C
die() { echo "$*" >&2; exit 1; }
[[ $# == 2 ]] || die "Usage: release.sh blue|green config|up|down"
slot=$1 action=$2
case $slot in
  blue)  export RUST_PORT=${RUST_PORT:-8788} NODE_PORT=${NODE_PORT:-8787} GATE_PORT=${GATE_PORT:-8789} BROWSER_PORT=${BROWSER_PORT:-9122} ;;
  green) export RUST_PORT=${RUST_PORT:-8888} NODE_PORT=${NODE_PORT:-8887} GATE_PORT=${GATE_PORT:-8889} BROWSER_PORT=${BROWSER_PORT:-9222} ;;
  *) die "Expected blue or green" ;;
esac
project=nightmail-origin-$slot
case ${ORIGIN_ACTIVE_SLOT:-} in
  ''|blue|green) ;;
  *) die "Expected ORIGIN_ACTIVE_SLOT to be blue or green" ;;
esac
here=$(dirname "$(realpath "$0")")
unset COMPOSE_PROFILES COMPOSE_REMOVE_ORPHANS
compose_args=()
compose() { docker compose --env-file /dev/null -p "$project" -f "$here/compose.yaml" ${compose_args[@]+"${compose_args[@]}"} "$@"; }

# Rollback must work even if the new images or role files are invalid or no longer available.
container() {
  local id
  id=$(docker ps -aq --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$1")
  [[ $id != *$'\n'* ]] || die "More than one $1 container in $slot"
  printf '%s' "$id"
}
drain() {
  local id status
  id=$(container "$1")
  [[ -n $id ]] || return 0
  # No timeout override: Docker stores Compose's per-service stop_grace_period on the container.
  docker stop "$id"
  status=$(docker inspect -f '{{.State.ExitCode}}' "$id")
  docker rm "$id"
  if [[ $status == 137 ]]; then
    echo "$slot $1 was killed before completing its drain" >&2
    drain_failed=1
  fi
}
case $action in
  down)
    [[ ${ORIGIN_ACTIVE_SLOT:-} != "$slot" ]] || die "Move traffic off $slot before down"
    drain_failed=0
    drain gate
    drain rust
    drain browser
    exit "$drain_failed" ;;
  config|up) ;;
  *) die "Unknown release action" ;;
esac

for port in "$RUST_PORT" "$NODE_PORT" "$GATE_PORT" "$BROWSER_PORT"; do
  [[ $port =~ ^[1-9][0-9]{3,4}$ && $port -ge 1024 && $port -le 65535 ]] || die "Invalid port"
done
[[ $RUST_PORT != "$NODE_PORT" && $GATE_PORT != "$RUST_PORT" && $GATE_PORT != "$NODE_PORT" && $BROWSER_PORT != "$RUST_PORT" && $BROWSER_PORT != "$NODE_PORT" && $BROWSER_PORT != "$GATE_PORT" ]] || die "Gate, Rust, Node and Browser need distinct ports"

[[ ${NIGHTMAIL_ORIGIN_MODE:-} =~ ^(reads|owned)$ ]] || die "Expected NIGHTMAIL_ORIGIN_MODE=reads or owned"
[[ ${ENABLE_LIVE_SES:-} =~ ^(true|false)$ ]] || die "Select ENABLE_LIVE_SES=true or false to match the edge"
case ${ORIGIN_ENABLE_BROWSER:-false} in
  false) services=(rust gate) ;;
  true)
    [[ $NIGHTMAIL_ORIGIN_MODE == owned ]] || die "ORIGIN_ENABLE_BROWSER=true requires NIGHTMAIL_ORIGIN_MODE=owned"
    compose_args=(--profile browser)
    services=(rust gate browser) ;;
  *) die "Expected ORIGIN_ENABLE_BROWSER=true or false" ;;
esac

# Require an immutable image reference.
label='[a-z0-9]([a-z0-9-]*[a-z0-9])?'
part='[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*'
pattern="^($label(\\.$label)*(:[1-9][0-9]{0,4})?/)?($part/)*$part@sha256:[0-9a-f]{64}$"
ref=${RUST_IMAGE:?Set RUST_IMAGE}
name=${ref%@*}
[[ ${#name} -le 255 && $ref =~ $pattern ]] || die "Expected an untagged image repository pinned by sha256 digest"
if [[ $name =~ :([0-9]+)/ ]]; then
  [[ ${BASH_REMATCH[1]} -le 65535 ]] || die "Invalid image registry port"
fi
export RUST_REPOSITORY=$name RUST_SHA256=${ref##*:}

root=$(realpath "$here/../..")
[[ ${ORIGIN_ENV_DIR:-} = /* ]] || die "Set ORIGIN_ENV_DIR to an absolute path"
ORIGIN_ENV_DIR=$(realpath "$ORIGIN_ENV_DIR")
[[ $ORIGIN_ENV_DIR/ != "$root/"* ]] || die "Store role files outside the checkout"
export ORIGIN_ENV_DIR
# The raw role file may supply database access and one edge proof only; process
# mode, upstream, listener and stage identity are fixed by the slot.
role=$ORIGIN_ENV_DIR/rust.env
[[ -f $role && -r $role && ! -L $role ]] || die "Missing or linked rust.env"
awk -F= -v mode="$NIGHTMAIL_ORIGIN_MODE" '
  BEGIN {
    fields="DATABASE_URL DEPLOY_SHA MULTI_TENANT AUTH_ALLOWED_SUBJECTS ACCOUNT_ISSUER API_RATE_LIMIT_PER_MINUTE NIGHTMAIL_ORIGIN_TOKEN NIGHTMAIL_SENDERS NIGHTMAIL_MAX_CONNECTIONS NIGHTMAIL_DB_POOL NIGHTMAIL_DB_IDLE_MS NIGHTMAIL_DB_LIFETIME_MS NIGHTMAIL_DB_STATEMENTS"
    if (mode == "owned") {
      fields=fields " PUBLIC_URL PREVIOUS_PUBLIC_URLS SES_FEEDBACK_URL OAUTH_SCOPE_PREFIX NIGHTMAIL_FLOWS NIGHTMAIL_LINK_HOST NIGHTMAIL_LINK_WARMUP NIGHTMAIL_BUILTIN_DOMAIN NIGHTMAIL_BUILTIN_SEND_SCOPE NIGHTMAIL_ROOT_SECRET PREVIOUS_NIGHTMAIL_ROOT_SECRET ENCRYPTION_KEY DISPATCH_DAILY_HEADROOM_PERCENT"
      fields=fields " NIGHTMAIL_DOH_URL NIGHTMAIL_DOH_FALLBACK_URL NIGHTMAIL_MAIL_BUCKET NIGHTMAIL_MAIL_STORE S3_BUCKET S3_ENDPOINT S3_REGION S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY STRIPE_SECRET_KEY STRIPE_WEBHOOK_SECRET STRIPE_AUTOMATIC_TAX STRIPE_API_BASE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_REGION NIGHTMAIL_MX_INBOUND_REGION NIGHTMAIL_RECEIVING_MX NIGHTMAIL_RECEIVING_MX_HOST NIGHTMAIL_RS_WEBHOOKS NIGHTMAIL_RS_PUBLIC_IMAGE_IMPORT NIGHTMAIL_RS_SNS NIGHTMAIL_RS_HOSTED_SENDS NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED NIGHTMAIL_HOSTED_SCREEN NIGHTMAIL_BROWSER_CDP_URL JEVF_API_KEY JEVF_ENDPOINT JEVF_MODEL JEVF_SECONDARY_API_KEY JEVF_SECONDARY_ENDPOINT JEVF_SECONDARY_MODEL JEVF_SCREEN_THRESHOLD JEVF_DEADLINE_MS JEVF_MAX_CONCURRENCY NIGHTMAIL_PLATFORM_AWS_ACCOUNT NIGHTMAIL_CLAIM_FENCE"
    }
    split(fields,keys," ")
    for (i in keys) allowed[keys[i]]=1
  }
  /^#/ || /^$/ { next }
  {
    key=$1; value=substr($0,length(key)+2)
    if (NF < 2 || !(key in allowed) || key in v || /[[:cntrl:]]/ || value ~ /^[[:space:]\047"]/) {
      print "Unexpected or duplicate setting in rust.env at line " FNR; failed=1; exit 1
    }
    v[key]=value
  }
  END {
    if (failed) exit 1
    proof=v["NIGHTMAIL_ORIGIN_TOKEN"]
    if (length(proof) != 64 || proof ~ /[^a-f0-9]/) { print "Invalid edge proof"; exit 1 }
    if (v["DATABASE_URL"] !~ /^postgres(ql)?:\/\/[^\/[:space:]]+\/[^\/?[:space:]]+(\?[^[:space:]]+)?$/) { print "Missing PostgreSQL URL"; exit 1 }
    if (v["MULTI_TENANT"] != "true" || v["NIGHTMAIL_SENDERS"] !~ /^(on|off)$/ || !v["API_RATE_LIMIT_PER_MINUTE"]) { print "Missing hosted reader settings"; exit 1 }
  }
' "$role" >&2

if [[ $action == config ]]; then compose config --quiet; exit; fi

# Never replace a serving process in place. Compose hashes cover the image,
# resolved role file, live flag and listener ports.
for role in "${services[@]}"; do
  id=$(container "$role")
  if [[ -z $id ]]; then
    # With host networking an overlapping port could make the other slot answer our probe.
    case $role in
      rust) port=$RUST_PORT ;;
      gate) port=$GATE_PORT ;;
      browser) port=$BROWSER_PORT ;;
    esac
    if (: <"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then die "Loopback port $port is already in use"; fi
    continue
  fi
  expected=$(compose config --hash="$role" | awk -v role="$role" '$1 == role {print $2}')
  actual=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.config-hash"}}' "$id")
  [[ $expected =~ ^[a-f0-9]{64}$ && $actual == "$expected" ]] || die "The $role configuration changed; use the other slot or drain this one first"
  [[ $(docker inspect -f '{{.State.Status}}' "$id") == running ]] || die "Drain the stopped $role container before reusing $slot"
done
if [[ ${ORIGIN_ENABLE_BROWSER:-false} != true && -n $(container browser) ]]; then
  die "The browser configuration changed; use the other slot or drain this one first"
fi
compose up --no-recreate --wait --wait-timeout 90 "${services[@]}"
gate=$(container gate)
[[ $(docker inspect -f '{{.State.Health.Status}}' "$gate") == healthy ]] || die "Ingress is not ready"
if [[ ${ORIGIN_ENABLE_BROWSER:-false} == true ]]; then
  browser=$(container browser)
  [[ $(docker inspect -f '{{.State.Health.Status}}' "$browser") == healthy ]] || die "Browser is not ready"
fi
docker exec "$gate" wget -q -T 4 -O /dev/null "http://127.0.0.1:$GATE_PORT/readyz" || die "Reader is not ready"
