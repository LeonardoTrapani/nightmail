#!/usr/bin/env bash
set -euo pipefail
umask 077
# API_TARGET=rust puts the Rust front on each shard's port and the Node server behind it (docs/ci.md).
case ${API_TARGET:-} in
  '') ;;
  rust)
    rust_api=${NIGHTMAIL_API_BIN:-../gateway/target/release/nightmail-api}
    [[ -f $rust_api && -x $rust_api ]] || { echo "API_TARGET=rust: no executable at $rust_api (cargo build --release --bin nightmail-api in gateway/, or set NIGHTMAIL_API_BIN)" >&2; exit 2; } ;;
  *) echo "API_TARGET must be unset or rust" >&2; exit 2 ;;
esac
export HOME="$RUNNER_TEMP/fixture-home"
mkdir -p "$HOME"
export PGPORT=${PGPORT:-5432}
admin() { PGPASSWORD=fixture-admin psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 "$@"; }
admin <<'SQL'
-- Deadlock guard (docs/ci.md): find a lock cycle after 50 ms instead of 1 s, log every lock wait longer than that,
-- and end a statement that waits 15 s for a lock with an error instead of hanging the job.
ALTER SYSTEM SET deadlock_timeout = '50ms';
ALTER SYSTEM SET log_lock_waits = on;
SELECT pg_reload_conf();
CREATE ROLE fixture LOGIN NOSUPERUSER PASSWORD 'fixture';
-- Another login role, so a test can hold a session whose start the fixture role can't see (as autovacuum's is).
CREATE ROLE fixture_peer LOGIN NOSUPERUSER PASSWORD 'fixture-peer';
CREATE DATABASE fixture OWNER fixture;
-- These are small OLTP fixtures: don't spend the job compiling one-off plans.
ALTER ROLE fixture SET jit = off;
ALTER ROLE fixture SET lock_timeout = '15s';
SQL
export DATABASE_URL=postgresql://fixture:fixture@127.0.0.1:$PGPORT/fixture
export HOST=127.0.0.1
export AUTH_ALLOWED_SUBJECTS=acceptance-operator ACCOUNT_REQUIRED_ACR=urn:anomaly:acr:google ACCOUNT_CLIENT_ID=fixture ACCOUNT_CLIENT_PRIVATE_KEY=unused-by-session-fixture
BANE_ROOT_SECRET=$(openssl rand -hex 36); export BANE_ROOT_SECRET
export ENABLE_LIVE_SES=false AWS_EC2_METADATA_DISABLED=true WEBHOOK_ALLOWED_HOSTS=example.com
export S3_ACCESS_KEY_ID=S3RVER S3_SECRET_ACCESS_KEY=S3RVER S3_BUCKET=fixture
export SIMULATED_SES_LATENCY_MS=0 SIMULATED_SES_DELIVERY_DELAY_MS=0
# List hygiene never fetches its lists or resolves domains here: tests mock both where they mean to.
export NIGHTMAIL_HYGIENE_LISTS=off NIGHTMAIL_HYGIENE_DNS=off
# Migrate once; isolate global auth fixtures, row locks, storage and prototype
# mocks between the two processes. Never parallelize tests inside one database.
node --import tsx src/migrate.ts
# Every statement the Rust server owns must prepare against the schema just migrated; it names the one that doesn't.
if [[ ${API_TARGET:-} == rust ]]; then "$rust_api" --check-statements; fi
shard() (
  export HOME="$HOME/$1" PORT="$2" DATABASE_URL="$DATABASE_URL$3" S3_ENDPOINT="http://127.0.0.1:$4"
  export PUBLIC_URL="http://127.0.0.1:$PORT" API_BASE_URL="http://127.0.0.1:$PORT"
  mkdir -p "$HOME/objects"
  pids=()
  # shellcheck disable=SC2329 # Invoked by trap EXIT below.
  cleanup() {
    local rc=$?
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || :; done
    if (( rc != 0 )); then tail -n 100 "$HOME"/*.log; fi
  }
  trap cleanup EXIT
  export ACCOUNT_ISSUER="https://127.0.0.1:$((PORT+1000))" BANE_TEST_SIGNING_KEY="$HOME/fixture.pem" NODE_EXTRA_CA_CERTS="$HOME/fixture.crt"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' -keyout "$BANE_TEST_SIGNING_KEY" -out "$NODE_EXTRA_CA_CERTS" 2>/dev/null
  node --import tsx scripts/fixture-issuer.ts > "$HOME/issuer.log" 2>&1 & pids+=("$!")
  # The emulator normalizes bucket paths differently from the AWS SDK; like the previous fixture,
  # it checks object operations here, not SigV4 calculations.
  # This release packages the CLI module but omits its bin entry point.
  node -e 'require("../.github/s3-fixture/node_modules/@20minutes/s3rver/lib/cli").parseAsync([process.argv[0], "s3rver", ...process.argv.slice(1)]).catch(error => { console.error(error.message); process.exitCode = 1; })' -- -a "$HOST" -p "$4" -d "$HOME/objects" --no-vhost-buckets --allow-mismatched-signatures --configure-bucket fixture > "$HOME/storage.log" 2>&1 & pids+=("$!")
  if [[ ${API_TARGET:-} == rust ]]; then
    PORT=$((PORT+2000)) NIGHTMAIL_TEST_TRUSTED_FRONT=1 node --import tsx src/server.ts > "$HOME/server.log" 2>&1 & pids+=("$!")
    # The Rust server inherits what this shard's Node server reads: DATABASE_URL (its own database), ACCOUNT_ISSUER and
    # AUTH_ALLOWED_SUBJECTS. Nothing here sets API_RATE_LIMIT_PER_MINUTE or MULTI_TENANT, so both use their (same) defaults.
    HOST=127.0.0.1 PORT=$PORT NIGHTMAIL_DB_POOL=4 NIGHTMAIL_TS_UPSTREAM="http://127.0.0.1:$((PORT+2000))" "$rust_api" > "$HOME/rust.log" 2>&1 & pids+=("$!")
  else
    node --import tsx src/server.ts > "$HOME/server.log" 2>&1 & pids+=("$!")
  fi
  # The simulated shard runs its job handlers inside rollback-only transactions.
  # A second worker updating those tables can deadlock with queryBudget's DDL.
  if [[ $1 == integration ]]; then
    node --import tsx src/runner.ts > "$HOME/runner.log" 2>&1 & pids+=("$!")
  fi
  # A live issuer PID doesn't mean its TLS listener can serve the first OAuth grant yet.
  issuer_ready() { curl -fs --max-time 1 --cacert "$NODE_EXTRA_CA_CERTS" "$ACCOUNT_ISSUER/jwks" | jq -e '.keys | any(.kid == "fixture" and .alg == "ES256")' >/dev/null; }
  for ((i=0; i<100; i++)); do
    kill -0 "${pids[@]}"
    if curl -fs --max-time 1 "$PUBLIC_URL/health" >/dev/null && issuer_ready; then break; fi
    sleep .1
  done
  curl -fsS --max-time 1 "$PUBLIC_URL/health" >/dev/null
  issuer_ready || { echo "${1}: fixture issuer did not serve its signing key" >&2; exit 1; }
  # /health only serves the base app. Wait for this shard's lazy auth router
  # before starting the tests: the first authenticated /v1/me in the shared
  # before hook otherwise spends its 5s request budget importing the router.
  # No cookie: the ready route must reject us, not redirect or return success.
  status=$(curl -sS --max-time 45 -o "$HOME/auth-readiness.json" -w '%{http_code}' "$PUBLIC_URL/v1/me")
  if [[ $status != 401 ]] || ! jq -e '.error.code == "AUTH_REQUIRED"' "$HOME/auth-readiness.json" >/dev/null; then
    echo "${1}: auth readiness expected 401 AUTH_REQUIRED, got HTTP $status" >&2
    exit 1
  fi
  # An optional round-trip benchmark runs on this same migrated, loopback-only disposable fixture.
  if [[ -n ${NIGHTMAIL_ROUNDTRIPS_SCENARIO:-} ]]; then
    # A stray environment variable must never replace CI's acceptance shard with a benchmark.
    [[ -z ${CI:-} ]] || { echo 'Use the regular acceptance suite in CI.' >&2; exit 2; }
    node --import tsx --import ./scripts/roundtrips-preload.mjs scripts/roundtrips-fixture.mjs
    return
  fi
  reporters=(--test-reporter=spec --test-reporter-destination=stdout)
  if [[ -n ${ACCEPTANCE_JUNIT:-} ]]; then reporters+=(--test-reporter=junit "--test-reporter-destination=$ACCEPTANCE_JUNIT/$1.xml"); fi
  if [[ -n ${SHARD_REPORT:-} ]]; then
    # Node has no list switch. Collect the very same file on this ready fixture, with Node's
    # real suite registration, conditional skips and quarantine filter, but no hooks or test bodies.
    cat > "$HOME/list.mjs" <<'JS'
import { registerHooks } from 'node:module';
const declarations = 'data:text/javascript,' + encodeURIComponent(`
  import { describe, test as register } from "node:test";
  export { describe };
  export const before = () => {}, after = () => {};
  export const test = (name, options) => register(name, typeof options === "object" ? options : {}, () => {});
`);
registerHooks({ resolve(id, context, next) {
  if (id === 'node:test' && context.parentURL?.endsWith('/api.acceptance.test.ts'))
    return { url: declarations, shortCircuit: true };
  return next(id, context);
} });
JS
    # Count successful registered tests, not suites, opt-in skips, or the dynamic t.test()
    # children that can only be discovered by running their parent. Node reports children first.
    cat > "$HOME/count.mjs" <<'JS'
export default async function* count(events) {
  const passed = [];
  for await (const {type, data} of events) {
    if (type === 'test:fail') console.error(data.name, data.details.error);
    if (type !== 'test:pass') continue;
    const depth = data.nesting, children = passed[depth + 1] ?? 0;
    passed.length = depth + 1;
    const n = data.details.type === 'suite' ? children : Number(data.skip === undefined && data.todo === undefined);
    passed[depth] = (passed[depth] ?? 0) + n;
  }
  yield String(passed[0] ?? 0);
}
JS
    node --import tsx --import "$HOME/list.mjs" --test --test-skip-pattern="$flaky" \
      --test-reporter="$HOME/count.mjs" --test-reporter-destination="$HOME/total" api.acceptance.test.ts
    reporters+=(--test-reporter="$HOME/count.mjs" --test-reporter-destination="$HOME/ran")
  fi
  timeout 12m node --import tsx --test "${reporters[@]}" "${@:5}" api.acceptance.test.ts
  if [[ -n ${SHARD_REPORT:-} ]]; then
    jq -cn --arg id "$ACCEPTANCE_SHARD" --argjson ran "$(cat "$HOME/ran")" --argjson total "$(cat "$HOME/total")" \
      '{id:$id,ran:$ran,total:$total}' >> "$SHARD_REPORT"
  fi
)
# Partition whole registered tests, leaving their nested subtests on the same fixture. Keep the original
# three selectors for nightly and both whole fixtures for local runs. New names fall in a rest shard.
sim='^(SIMULATED SES:|Hosted account re-home:)'
heavy='^(Hosted account re-home:|SIMULATED SES: .* (campaign screen:|hosted campaigns? |cold isolates ))'
contract='^(Hosted MCP OAuth and tools|Dashboard API capabilities|Public contract and authentication)( |$)'
core='^(Flows (inputs|validation|definitions|activation|test email)|Billing: (metering, gate and settlement|Stripe|API, MCP and notices)|Transactional sending, idempotency and scoped authorization)( |$)'
a_h='^SIMULATED SES: real SDK transport and direct event fanout [a-hA-H]'
flaky='\[flaky #[0-9]+\]'
if [[ -n ${ACCEPTANCE_JUNIT:-} ]]; then mkdir -p "$ACCEPTANCE_JUNIT"; fi
# Two API ports, then two object-storage ports. Override them when another checkout's suite is running on this machine.
read -r api_port sim_port storage_port sim_storage_port <<< "${ACCEPTANCE_PORTS:-8787 8788 4569 4570}"
run_fixture() (
  local group=$1 suffix=$2 include='^' fixture port storage
  local filters=()
  case $group in
    integration|integration-contract|integration-core|integration-rest)
      fixture=integration; port=$api_port; storage=$storage_port
      filters+=(--test-skip-pattern="$sim")
      case $group in
        integration-contract) include=$contract ;;
        integration-core) filters+=(--test-skip-pattern="$contract"); include=$core ;;
        integration-rest) filters+=(--test-skip-pattern="$contract" --test-skip-pattern="$core") ;;
      esac ;;
    simulated|simulated-heavy|simulated-all|simulated-a-h|simulated-rest)
      fixture=simulated; port=$sim_port; storage=$sim_storage_port; include=$sim
      case $group in
        simulated) filters+=(--test-skip-pattern="$heavy") ;;
        simulated-heavy) include=$heavy ;;
        simulated-a-h) include=$a_h ;;
        simulated-rest) filters+=(--test-skip-pattern="$a_h") ;;
      esac ;;
    *) echo "Unknown acceptance shard: $group" >&2; exit 2 ;;
  esac
  case ${ACCEPTANCE_QUARANTINE:-} in
    '') filters+=(--test-skip-pattern="$flaky") ;;
    only) include="^(?=.*$flaky)$include" ;;
    all) ;;
    *) echo "ACCEPTANCE_QUARANTINE must be unset, only or all" >&2; exit 2 ;;
  esac
  filters+=(--test-name-pattern="$include")
  shard "$fixture" "$port" "$suffix" "$storage" "${filters[@]}"
)
rc=0
if [[ ${ACCEPTANCE_SHARD:-both} == both ]]; then
  admin -c 'CREATE DATABASE fixture_sim OWNER fixture TEMPLATE fixture'
  run_fixture integration '' & integration=$!
  run_fixture simulated-all _sim & simulated=$!
  wait "$integration" || rc=$?
  wait "$simulated" || rc=$?
else
  run_fixture "$ACCEPTANCE_SHARD" '' & wait "$!" || rc=$?
fi

# Deadlock guard: fail on any deadlock Postgres detected during the suite, including one a retry absorbed or a test
# never asserted on. A backend reports its counters when it exits, so wait for the shards' connections to close.
for ((i=0; i<50; i++)); do
  [[ $(admin -Atc "SELECT count(*) FROM pg_stat_activity WHERE datname LIKE 'fixture%'") == 0 ]] && break
  sleep .1
done
sleep 1
deadlocks=$(admin -Atc "SELECT coalesce(sum(deadlocks), 0) FROM pg_stat_database WHERE datname LIKE 'fixture%'")
if (( deadlocks > 0 )); then
  echo "::error title=Deadlock guard::Postgres detected $deadlocks deadlock(s) (40P01) during the acceptance suite. Two code paths lock the same rows in opposite orders; see docs/ci.md."
  # The service container's log has each cycle: both statements, their locks and the processes that held them.
  if [[ -n ${PG_CONTAINER:-} ]]; then docker logs "$PG_CONTAINER" 2>&1 | grep -B2 -A12 'deadlock detected' | head -n 200 || :; fi
  rc=1
else
  echo 'Deadlock guard: Postgres detected no deadlocks.'
fi
exit "$rc"
