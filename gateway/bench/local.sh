#!/usr/bin/env bash
# Everything run.sh leaves to its caller, for a loopback Postgres that is EMPTY and disposable (a lab or CI database,
# never a shared one): migrates and seeds it, starts TypeScript on Node and the Rust server (each twice: straight to
# Postgres, and through pgcount for the round-trip count), runs run.sh, then prints each server's CPU and memory.
# Run from the repository root with api/ dependencies installed:
#   DATABASE_URL=postgres://user:password@127.0.0.1:5432/db NIGHTMAIL_API_BIN=/path/nightmail-api BENCH=/path/nightmail-bench bash gateway/bench/local.sh
# Tunables besides run.sh's: SYNC_COMMIT (on), RUST_POOL (10, the Node server's pool size), EMAILS, FLOOR (1: also time
# the TypeScript server's /health, which asks the database nothing, at each rate: what this machine adds by itself).
set -euo pipefail
die() { echo "local.sh: $*" >&2; exit 2; }
ROOT=$PWD
: "${DATABASE_URL:?an empty, disposable Postgres on loopback}" "${NIGHTMAIL_API_BIN:?}" "${BENCH:?}"
# user:password@host:port/database and nothing after it, the host exactly loopback: a URL that merely contains
# "@localhost:" somewhere, or names another host in a query string, does not pass.
PGHOSTPORT=$(printf %s "$DATABASE_URL" | sed -nE 's#^postgres(ql)?://[^/@]+@((127\.0\.0\.1|localhost):[0-9]+)/[^/?@]+$#\2#p')
[ -n "$PGHOSTPORT" ] || die "DATABASE_URL must be postgres://user:password@127.0.0.1:PORT/database"
[ "$(psql "$DATABASE_URL" -XAtc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")" = 0 ] || die "the database is not empty: this script migrates, seeds and changes settings of an empty one only"
DB=$(psql "$DATABASE_URL" -XAtc "SELECT current_database()")
echo "postgres at $PGHOSTPORT; $(nproc) cpus; $(uname -r); node $(node --version)"
psql "$DATABASE_URL" -Xqc "ALTER DATABASE \"$DB\" SET jit = off" -c "ALTER DATABASE \"$DB\" SET synchronous_commit = ${SYNC_COMMIT:-on}"
psql "$DATABASE_URL" -XAtc "SELECT version()"
echo "synchronous_commit=${SYNC_COMMIT:-on} rust pool=${RUST_POOL:-10}"
export NIGHTMAIL_DB_POOL=${RUST_POOL:-10}
export HOST=127.0.0.1 AUTH_ALLOWED_SUBJECTS=acceptance-operator ACCOUNT_REQUIRED_ACR=urn:anomaly:acr:google ACCOUNT_CLIENT_ID=fixture ACCOUNT_CLIENT_PRIVATE_KEY=unused-by-session-fixture
BANE_ROOT_SECRET=$(openssl rand -hex 36); export BANE_ROOT_SECRET
export ENABLE_LIVE_SES=false AWS_EC2_METADATA_DISABLED=true WEBHOOK_ALLOWED_HOSTS=example.com
export S3_ACCESS_KEY_ID=S3RVER S3_SECRET_ACCESS_KEY=S3RVER S3_BUCKET=fixture S3_ENDPOINT=http://127.0.0.1:9 SIMULATED_SES_LATENCY_MS=0 SIMULATED_SES_DELIVERY_DELAY_MS=0
export NIGHTMAIL_HYGIENE_LISTS=off NIGHTMAIL_HYGIENE_DNS=off ACCOUNT_ISSUER=https://127.0.0.1:9787 API_RATE_LIMIT_PER_MINUTE=100000
DIRECT=$DATABASE_URL
via() { printf %s "$DIRECT" | sed -E "s#@[^/@]+/#@127.0.0.1:$1/#"; }
WORK=$(mktemp -d)
cd "$ROOT/api"
node --import tsx src/migrate.ts > "$WORK/migrate.log" 2>&1 || { tail -20 "$WORK/migrate.log"; die "the migration failed"; }
psql "$DIRECT" -X -v ON_ERROR_STOP=1 -v emails="${EMAILS:-100000}" -f "$ROOT/gateway/bench/seed.sql" > "$WORK/seed.log" 2>&1 || { tail -20 "$WORK/seed.log"; die "the seed failed"; }
tail -3 "$WORK/seed.log"
"$NIGHTMAIL_API_BIN" --check-statements || die "the Rust server's statements do not prepare against this schema"
psql "$DIRECT" -XAtc "SHOW synchronous_commit" -c "SHOW fsync" -c "SHOW shared_buffers" | tr '\n' ' '; echo
pids=""
trap 'kill $pids 2>/dev/null || true' EXIT
wait_port() { for _ in $(seq 300); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.2; done; return 1; }
PORT=8787 PUBLIC_URL=http://127.0.0.1:8787 DATABASE_URL=$DIRECT node --import tsx src/server.ts > "$WORK/ts-8787.log" 2>&1 & PID_TS=$!; pids="$pids $PID_TS"
PORT=8788 DATABASE_URL=$DIRECT NIGHTMAIL_TS_UPSTREAM=http://127.0.0.1:8787 "$NIGHTMAIL_API_BIN" > "$WORK/rs-8788.log" 2>&1 & PID_RS=$!; pids="$pids $PID_RS"
# The counting instances start once run.sh has pgcount listening; exec, so that the subshell's pid is the server's.
( wait_port 6541 && PORT=8789 PUBLIC_URL=http://127.0.0.1:8789 DATABASE_URL=$(via 6541) exec node --import tsx src/server.ts > "$WORK/ts-8789.log" 2>&1 ) & pids="$pids $!"
( wait_port 6542 && PORT=8790 DATABASE_URL=$(via 6542) NIGHTMAIL_TS_UPSTREAM=http://127.0.0.1:8787 exec "$NIGHTMAIL_API_BIN" > "$WORK/rs-8790.log" 2>&1 ) & pids="$pids $!"
up=0
for _ in $(seq 150); do
  if curl -fs --max-time 1 http://127.0.0.1:8787/health >/dev/null && curl -fs --max-time 1 http://127.0.0.1:8788/health >/dev/null; then up=1; break; fi
  sleep 0.2
done
[ "$up" = 1 ] || { tail -5 "$WORK/ts-8787.log" "$WORK/rs-8788.log"; die "the servers did not come up"; }
# One read through each server before its CPU is first sampled: the TypeScript server loads the route's code on first use.
token=$(psql "$DIRECT" -XAtc "SELECT 'nm_' || encode(sha256(convert_to('nightmail-bench-key-1', 'UTF8')), 'hex')")
for origin in http://127.0.0.1:8787 http://127.0.0.1:8788; do
  for _ in $(seq 20); do curl -s -o /dev/null --max-time 5 -H "Authorization: Bearer $token" "$origin/v1/emails/em_00000000000000000000000000000001"; done
done
cpu() { awk '{print ($14+$15)/100}' "/proc/$1/stat" 2>/dev/null || echo 0; }
rss() { awk '/VmHWM/ {print $2/1024 " MiB peak"} /VmRSS/ {print $2/1024 " MiB now"}' "/proc/$1/status" 2>/dev/null | tr '\n' ' '; }
ts0=$(cpu "$PID_TS"); rs0=$(cpu "$PID_RS")
cd "$ROOT/gateway/bench"
rc=0
DATABASE_URL=$DIRECT TS_URL=http://127.0.0.1:8787 RS_URL=http://127.0.0.1:8788 TS_COUNT_URL=http://127.0.0.1:8789 RS_COUNT_URL=http://127.0.0.1:8790 \
  PG_ADDR=$PGHOSTPORT OUT="$WORK/out" bash run.sh || rc=$?
echo "run.sh exit=$rc"
# From here on only reporting: a missing file or a server that already exited must not stop it.
set +e +o pipefail
echo "cpu seconds over the whole run: typescript $(awk -v a="$ts0" -v b="$(cpu "$PID_TS")" 'BEGIN{print b-a}'), rust $(awk -v a="$rs0" -v b="$(cpu "$PID_RS")" 'BEGIN{print b-a}')"
echo "memory: typescript $(rss "$PID_TS")| rust $(rss "$PID_RS")"
for f in "$WORK"/out/load-*.json; do [ -f "$f" ] || continue; echo "$(basename "$f") $(jq -c '{rate_achieved, requests, status, transport_errors, warmup_p50_us, latency_us, sources: (.sources // {} | length)}' "$f")"; done
if [ "${FLOOR:-1}" = 1 ] && [ "$rc" -eq 0 ]; then
  # What this machine adds by itself: the TypeScript server's /health asks the database nothing.
  bind=""; [ -z "${BIND_FROM:-}" ] || bind="--bind-from $BIND_FROM --bind-count ${BIND_COUNT:-1}"
  for rate in ${RATES:-1 50 500}; do
    # shellcheck disable=SC2086
    echo "floor /health typescript rate $rate: $("$BENCH" load --url http://127.0.0.1:8787 --path /health --rate "$rate" --seconds 10 --warmup 2 --connections "${CONNECTIONS:-32}" $bind | jq -c '{requests, transport_errors, p50_us: .latency_us.p50, p90_us: .latency_us.p90, p99_us: .latency_us.p99}' || true)"
  done
fi
if [ "$rc" -ne 0 ]; then tail -n 5 "$WORK"/ts-8787.log "$WORK"/rs-8788.log "$WORK"/ts-8789.log "$WORK"/rs-8790.log "$WORK"/out/pgcount-*.err 2>/dev/null | cut -c1-300; fi
psql "$DIRECT" -XAtc "SELECT status, count(*) FROM sending_emails GROUP BY 1 ORDER BY 1" | tr '\n' ' '; echo
echo "logs and raw reports: $WORK"
exit "$rc"
