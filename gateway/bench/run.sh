#!/usr/bin/env bash
# Latency at each rate and Postgres round trips per request for one route on the TypeScript and Rust servers,
# printed as a Markdown table. It starts and stops nothing but pgcount. See README.md for what the caller sets up.
set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true  # bash 4.4 and later

: "${DATABASE_URL:?the seeded fixture database, for psql}"
: "${TS_URL:?TypeScript origin connected straight to Postgres, e.g. http://127.0.0.1:8787}"
: "${RS_URL:?Rust origin connected straight to Postgres}"
TS_COUNT_URL=${TS_COUNT_URL:-}  # a second TypeScript instance whose database is TS_PGCOUNT; empty: no count
RS_COUNT_URL=${RS_COUNT_URL:-}  # a second Rust instance whose database is RS_PGCOUNT
TS_PGCOUNT=${TS_PGCOUNT:-127.0.0.1:6541}
RS_PGCOUNT=${RS_PGCOUNT:-127.0.0.1:6542}
PG_ADDR=${PG_ADDR:-127.0.0.1:5432}
BENCH=${BENCH:-nightmail-bench}
ROUTE=${ROUTE:-getEmail}
RATES=${RATES:-1 50 500}
BENCH_SECONDS=${BENCH_SECONDS:-60}
WARMUP=${WARMUP:-10}
CONNECTIONS=${CONNECTIONS:-32}
COUNT_RATE=${COUNT_RATE:-50}
COUNT_SECONDS=${COUNT_SECONDS:-20}
EMAILS=${EMAILS:-100000}
KEYS=${KEYS:-50}
PATHS=${PATHS:-1000}
OUT=${OUT:-$(mktemp -d)}
BIND_FROM=${BIND_FROM:-}  # first local source address, e.g. 127.0.0.2: connections spread over BIND_COUNT of them
BIND_COUNT=${BIND_COUNT:-}
mkdir -p "$OUT"

die() { echo "run.sh: $*" >&2; exit 1; }
sql() { psql "$DATABASE_URL" -XAtq -v ON_ERROR_STOP=1 -c "$1"; }

# Both servers refuse a peer (source address) above 6,000 requests a minute: keep each under 5,000.
bind=()
if [ -n "$BIND_FROM$BIND_COUNT" ]; then
  [ -n "$BIND_FROM" ] && [ -n "$BIND_COUNT" ] || die "set BIND_FROM and BIND_COUNT together"
  [ "$BIND_COUNT" -le "$CONNECTIONS" ] || die "CONNECTIONS ($CONNECTIONS) must be at least BIND_COUNT ($BIND_COUNT)"
  bind=(--bind-from "$BIND_FROM" --bind-count "$BIND_COUNT")
fi
for rate in $RATES $COUNT_RATE; do
  needed=$(awk -v r="$rate" -v n="${BIND_COUNT:-1}" 'BEGIN { if (n < 1) n = 1; x = r * 60 / 5000
    if (r * 60 / n > 5000) print (x == int(x) ? x : int(x) + 1) }')
  [ -z "$needed" ] || die "rate $rate needs $needed source addresses to stay under 5,000 a minute each: set BIND_FROM=127.0.0.2 BIND_COUNT=$needed"
done

# The fixture's tokens and targets, rebuilt with seed.sql's expressions and checked against the database.
token="'nm_' || encode(sha256(convert_to('nightmail-bench-key-' || i, 'UTF8')), 'hex')"
sql "SELECT $token FROM generate_series(1, $KEYS) AS i ORDER BY i" > "$OUT/keys"
live=$(sql "SELECT count(*) FROM generate_series(1, $KEYS) AS i
  JOIN api_keys k ON k.hash = encode(sha256(convert_to($token, 'UTF8')), 'hex') AND k.revoked_at IS NULL")
[ "$live" -eq "$KEYS" ] || die "$live of $KEYS fixture keys found: run seed.sql first"
case $ROUTE in
  getEmail)
    METHOD=GET EXPECT=200
    [ "$EMAILS" -ge "$PATHS" ] || die "EMAILS ($EMAILS) must be at least PATHS ($PATHS)"
    # One email from each stretch of EMAILS / PATHS, at a position that moves with n: a fixed stride of 100 would
    # pick only rows with the same status, recipients and subject (seed.sql varies them by i % 100, 5, 7, 9, 13).
    sql "SELECT '/v1/emails/' || e.id FROM generate_series(0, $PATHS - 1) AS n
      JOIN sending_emails e ON e.id = 'em_' || lpad(to_hex(1 + n * ($EMAILS / $PATHS) + n % ($EMAILS / $PATHS)), 32, '0')
      ORDER BY n" > "$OUT/paths"
    ;;
  *) die "unknown ROUTE: $ROUTE" ;;
esac
[ "$(wc -l < "$OUT/paths")" -eq "$PATHS" ] || die "fewer than $PATHS fixture emails found: check EMAILS"

probe() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X "$METHOD" \
    -H "Authorization: Bearer $(head -n 1 "$OUT/keys")" "$1$(head -n 1 "$OUT/paths")" || true
}
check() {
  local status; status=$(probe "$1")
  [ "$status" != 429 ] || die "$1 answered 429: raise API_RATE_LIMIT_PER_MINUTE for that server"
  [ "$status" = "$EXPECT" ] || die "$1 answered $status to the probe, expected $EXPECT"
}
# The JSON report of one load run. Its exit status 1 (errors) shows in the table instead of stopping the script.
load() {
  "$BENCH" load --url "$1" --method "$METHOD" --path-file "$OUT/paths" --keys-file "$OUT/keys" \
    --rate "$2" --seconds "$3" --warmup "$4" --connections "$CONNECTIONS" ${bind[@]+"${bind[@]}"} || [ $? -eq 1 ]
}

pids=""
trap 'kill -TERM $pids 2>/dev/null || true' EXIT
start_pgcount() {  # name listen
  "$BENCH" pgcount --listen "$2" --to "$PG_ADDR" > "$OUT/pgcount-$1.jsonl" 2> "$OUT/pgcount-$1.err" &
  pids="$pids $!"
  for _ in $(seq 50); do grep -q listening "$OUT/pgcount-$1.err" && return; sleep 0.1; done
  die "pgcount for $1 did not start: $(cat "$OUT/pgcount-$1.err")"
}
snapshot() {  # pid log: ask for the counters (which resets them) and print the new line
  local before; before=$(wc -l < "$2")
  kill -USR1 "$1"
  for _ in $(seq 100); do [ "$(wc -l < "$2")" -gt "$before" ] && { tail -n 1 "$2"; return; }; sleep 0.1; done
  die "pgcount did not answer SIGUSR1"
}
# Round trips (simple queries + Syncs) per request in a short pass through pgcount. Each server also writes its health
# counters every 20 seconds (4 round trips): at the default 50 a second for 20 seconds that adds at most 0.01.
round_trips() {  # name count_url pgcount_pid
  [ -n "$2" ] || { echo "n/a"; return; }
  local log="$OUT/pgcount-$1.jsonl"
  for _ in $(seq 120); do [ "$(probe "$2")" = "$EXPECT" ] && break; sleep 1; done
  check "$2"
  load "$2" "$COUNT_RATE" 2 0 > /dev/null  # opens the server's pool through pgcount
  sleep 1; snapshot "$3" "$log" > /dev/null
  load "$2" "$COUNT_RATE" "$COUNT_SECONDS" 0 > "$OUT/count-$1.json"
  sleep 1; snapshot "$3" "$log" > "$OUT/counts-$1.json"
  # A request that failed before Postgres would still be divided by: every one must have been answered as expected.
  jq -e --arg expect "$EXPECT" '.requests > 0 and .transport_errors == 0 and (.status | keys == [$expect])' \
    "$OUT/count-$1.json" > /dev/null || die "the count pass on $2 had failures: $(cat "$OUT/count-$1.json")"
  jq -rn --slurpfile run "$OUT/count-$1.json" --slurpfile counts "$OUT/counts-$1.json" \
    '$counts[0].round_trips / $run[0].requests * 100 | round / 100 | tostring'
}

check "$TS_URL"
check "$RS_URL"
ts_round_trips=n/a rs_round_trips=n/a
if [ -n "$TS_COUNT_URL" ]; then start_pgcount ts "$TS_PGCOUNT"; ts_round_trips=$(round_trips ts "$TS_COUNT_URL" "$!"); fi
if [ -n "$RS_COUNT_URL" ]; then start_pgcount rs "$RS_PGCOUNT"; rs_round_trips=$(round_trips rs "$RS_COUNT_URL" "$!"); fi

echo "| route | server | rate | p50 ms | p90 ms | p99 ms | errors | round trips per request |"
echo "|---|---|---:|---:|---:|---:|---:|---:|"
for server in ts rs; do
  if [ "$server" = ts ]; then url=$TS_URL rt=$ts_round_trips; else url=$RS_URL rt=$rs_round_trips; fi
  for rate in $RATES; do
    load "$url" "$rate" "$BENCH_SECONDS" "$WARMUP" > "$OUT/load-$server-$rate.json"
    jq -r --arg route "$ROUTE" --arg server "$server" --arg rt "$rt" --arg expect "$EXPECT" '
      def ms: if . == null then "n/a" else (. / 10 | round / 100 | tostring) end;
      [$route, $server, (.rate_asked | tostring), (.latency_us.p50 | ms), (.latency_us.p90 | ms), (.latency_us.p99 | ms),
       (.transport_errors + ([.status | to_entries[] | select(.key != $expect) | .value] | add // 0) | tostring), $rt]
      | "| " + join(" | ") + " |"' "$OUT/load-$server-$rate.json"
  done
done
echo
for server in ts rs; do
  [ ! -f "$OUT/counts-$server.json" ] || echo "$server messages in the count pass: $(cat "$OUT/counts-$server.json")"
done
echo "raw reports: $OUT"
