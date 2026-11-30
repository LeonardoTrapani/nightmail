# nightmail-bench

Benchmark tooling for the Rust API: the same fixture and database, TypeScript on Node against Rust.
Standalone crate (excluded from the gateway workspace, its own Cargo.lock).

    cargo gc test --locked
    cargo gc build --release --locked --target aarch64-unknown-linux-musl   # static, for the lab (.cargo/config.toml: rust-lld)

## nightmail-bench load

Open-loop HTTP/1.1 load: request n is due at start + n / rate, whatever the server does. Latency runs from the due
time to the last byte of the response, so waiting for one of the --connections (default 32, opened on demand, most
recently used first) counts. Prints one JSON object; exits 1 after printing if any transport error or 5xx occurred.

    nightmail-bench load --url http://127.0.0.1:8787 --path-file paths --keys-file keys --rate 50 --seconds 60 --warmup 10

- `requests`, `status`, `transport_errors`, `latency_us`: measured requests only (due at or after the warm-up).
  Transport errors (connect, I/O, protocol, 30 s timeout) have no latency; 5xx and other statuses do.
- `latency_us`: min, p50, p90, p99, p99_9, max in microseconds, nearest rank on the sorted samples (pN is the smallest
  sample with at least N% of samples at or below it). `warmup_p50_us`: the same p50 over the warm-up requests.
- `rate_achieved`: measured requests / max(seconds, time from the end of the warm-up to the last measured answer).
- `--bind-from 127.0.0.2 --bind-count N`: slot i binds to address i mod N, each address carries an equal share (`sources`),
  because both servers refuse one peer above 6,000 requests a minute; on Linux every 127.0.0.0/8 address is local.
- `--seq-token TOKEN` (say `'{seq}'`): every occurrence of TOKEN in the --body-file and in each --header value (not
  --content-type) becomes a number unique to the request (warm-up included), so sends miss every cache and each carries
  its own Idempotency-Key. Request n gets first + n, first being the wall clock in nanoseconds when the run is planned;
  Content-Length is the substituted body's. Each request is filled in before it is due, so it never counts in a latency
  and due times stay start + n / rate. TOKEN found nowhere is a usage error. The report adds `seq_token`, `seq_first`
  and `seq_last`. Without the option nothing is scanned and requests are as before.

## nightmail-bench pgcount

    nightmail-bench pgcount --listen 127.0.0.1:6541 --to 127.0.0.1:5432

A TCP pass-through in front of Postgres that counts the frontend messages a server sends (query, parse, bind,
describe, execute, sync, close, flush, terminate, other, startups, cancels, tls_refused) and `round_trips` = query +
sync. It refuses TLS (answers N). SIGUSR1 prints the counters as one JSON line and resets them; SIGTERM prints and exits.

## seed.sql and run.sh

`psql -X -v ON_ERROR_STOP=1 -f seed.sql "$DATABASE_URL"` on a freshly migrated database (`-v emails=N -v keys=N`).
Token, key and email ids are derived, not random: the expressions are at the top of seed.sql.

`local.sh` does everything `run.sh` leaves to its caller on an empty, disposable loopback Postgres (migrate, seed, start
both servers twice, run, print CPU and memory); its header says how to call it.

`run.sh` needs DATABASE_URL, TS_URL and RS_URL (servers connected straight to Postgres) and, for the round-trip
column, TS_COUNT_URL and RS_COUNT_URL: a second instance of each server whose database address is TS_PGCOUNT or
RS_PGCOUNT (default 127.0.0.1:6541 and :6542; run.sh starts pgcount there, forwarding to PG_ADDR). Tunables: RATES,
BENCH_SECONDS, WARMUP, CONNECTIONS, COUNT_RATE, COUNT_SECONDS, BENCH (the binary). Raise API_RATE_LIMIT_PER_MINUTE on
every server first: a probe answered 429 stops the script.
