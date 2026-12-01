# Receiving audit fix: measurements and release evidence

## Single-message filing on default PostgreSQL

PostgreSQL 17.11 (Alpine arm64) used its default JIT threshold of 100,000, with LLVM available. The Node API took alternating SES-shaped notifications and signed MX commits, claimed each job immediately and read the message through the customer API. Each arm started with 200 synthetic messages across four inboxes; 25 measured ~10 KiB messages per source followed one warm-up. Storage was in memory. Times below are nearest-rank p50 / p95 / p99 in milliseconds, with p99 the sample maximum.

| Mailbox / source | Filing hold before | Filing hold with 611 | Receipt → GET before | Receipt → GET with 611 |
|---|---:|---:|---:|---:|
| Plain / SES | 2.7 / 7.7 / 7.9 | 3.0 / 7.4 / 8.1 | 11.8 / 17.5 / 18.6 | 12.0 / 16.5 / 17.9 |
| Plain / signed MX | 2.8 / 8.0 / 8.4 | 2.9 / 7.4 / 8.1 | 11.7 / 18.0 / 18.1 | 11.6 / 15.9 / 16.9 |
| Routed / SES | 230.6 / 244.0 / 244.5 | 2.9 / 7.1 / 7.4 | 241.2 / 254.4 / 254.8 | 11.5 / 16.5 / 17.9 |
| Routed / signed MX | 231.2 / 242.3 / 242.6 | 2.8 / 7.3 / 7.9 | 240.7 / 251.8 / 252.3 | 11.5 / 17.1 / 18.0 |

The plain filing plan cost about 65,644; neither arm compiled it. With an inbox route to a subscribed webhook and 512 unrelated grant-object rows, the planner estimated 10,000 routed rows and returned one. The filing plan cost 194,268, and LLVM reported 218.7 ms for 756 functions. Migration 611 suppresses compilation only around that filing statement; the measured candidate plan still cost 191,750, with no JIT section. The full routed runs (including three-recipient deliveries and four-message mixed batches) each processed 319 receipts into 421 inbox memberships, 193 threads and 190 fanout jobs.

A second run applied the candidate first, then the baseline, with fresh databases and 25 more single-message trials per source and arm. Routed median filing hold was 218.9 → 2.7 ms (SES) and 220.6 → 2.7 ms (MX); the plain medians were 2.5 → 2.5 ms for both. The routed baseline again compiled 756 functions (214.3 ms). All four acceptance shards passed: 1,467 passed, 7 skipped. The scope test observed the caller’s JIT setting on the ingest-lane write, JIT off on the message write, and the original setting afterward, for callers starting both on and off.

The receipt clock starts when the local API returns and ends on a successful message GET. The measurements exclude SMTP, network storage and webhook delivery; they do not establish a hosted latency improvement.

## Review 5.1 / 5.2 follow-up (base `5f4060a`)

Local PostgreSQL 17.11 and Node's Worker entry-point harness; no hosted service contacted. Measurements below are milliseconds, not production SLOs.

Verification: API type-check, OpenAPI/SDK generation, Pulumi type-check and `actionlint` passed. The full isolated harness (`inbound_2eacbf9e774f.out`) ran 213 tests: **211 passed, 0 failed, 2 skipped**. The two-/three-statement ingest budget passed. Both local PostgreSQL clusters were stopped after verification.

| Measurement | Base | Revised |
|---|---:|---:|
| 095 on copies of 2,000,000 queued non-ingest jobs; sampled `ACCESS EXCLUSIVE` on `jobs` | 63.0 | none observed |
| Longest concurrent indexed single-row job update during migration | 63.2 | 2.8 |
| 095 elapsed (including concurrent index validation) | 80.2 | 154.4 |
| 100,000 non-ingest inserts, identical indexed temp heap, four interleaved runs | 278.7–287.9 | 249.6–257.4 |
| Time in ingest trigger / calls per 100,000 non-ingest inserts | 32.5–35.7 / 100,000 | 0 / 0 |
| `/health`, 320 GETs, 16 concurrent, SQL queries | 320 | 0 |
| `/health`, elapsed / p50 / p95 | 227.6 / 11.11 / 13.04 | 5.34 / 0.25 / 0.42 |

The seeded migration used two clones of the same pre-095 database, a continuous `pg_locks` sampler and a separate writer. The replacement builds held `SHARE UPDATE EXCLUSIVE` (writer-compatible) for ~132 ms; trigger installation/backfill held `SHARE ROW EXCLUSIVE` for ~0.52 ms. Larger *active ingest* populations can extend that last fence. An uncontrolled insert series on the two big clones was slower after (680–773 vs 823–884 ms including all indexes); to isolate trigger cost, the paired EXPLAIN test above truncated the same heap between runs and toggled only the trigger. Health used the actual Worker method with synthetic live-SES config, local pg socket and no receiving binding. Its new 200 is liveness, not proof that receiving works. Raw results: `final-meter.txt`, `trigger-paired.txt`, `health-final.txt` in the private harness `pgdata-review-recv-measure` directory.

Ingest now reserves up to three slots across overlapping drains. Each claim takes at most one due job per least-recently-served, unlocked workspace; the HEAD check reserves parser input before GET. The combined raw input budget is 6 MiB, with full-budget reservations for large streamed mail. The historical measurements below describe the previous one-slot implementation.

### Review findings and acceptance evidence

Paths below are relative to `api/` unless marked otherwise. Test names refer to `api.acceptance.test.ts`.

| Finding | Fix and implementation | Acceptance test |
|---|---|---|
| 5.1 M1, L7; 5.2 M4 | Build indexes online before the writer fence; keep the old ingest index during mixed-version rollout (`migrations/095_receiving_indexes.sql:2`, `migrations/095_receiving_turns.sql:2`). | `095 preserves both claim indexes and counts only ingest job transitions`; 2M-job lock measurement above |
| 5.1 M2; 5.2 H3 | Backfill bound, proven receivers and queue re-verification (`migrations/095_receiving_rollout.sql:4`); retain last good proof and warn before an existing host stops matching (`src/domains/hosted.ts`, `src/mailbox/ingest/receipts.ts:29`). | `receiving rollout and TXT grace warn before admission expires` |
| 5.1 M3; 5.2 M3 | Static liveness; separate admitted, cached readiness (`src/worker.ts:142`, `src/app.ts:169`, `src/domains/receiving/health.ts:17`). | `cold isolates initialize every lazy AWS client and entry point on first use`; `cold hosted receiving confirms without a workspace or a sending-ready pool` |
| 5.1 M5 | Filter INSERT, UPDATE and DELETE in `WHEN` before calling PL/pgSQL (`migrations/095_receiving_turns.sql:4`). | `095 preserves both claim indexes and counts only ingest job transitions`; paired insert measurement above |
| 5.1 L1 | Persist terminal receipt status after a successful quarantine copy (`src/mailbox/ingest/pipeline.ts:339`). | `scan barriers precede MIME, including unknown verdicts and workspace spam policy` |
| 5.1 L2; 5.2 L4 | Journal keys by immutable receipt batch; snapshot refs, tag outside PostgreSQL, then recheck terminal state (`src/mailbox/ingest/pipeline.ts:389`, `src/mailbox/ingest/staging.ts:89`, `migrations/096_mail_store_incoming.sql:84`). | `deduplicated uploads are reclaimed without expiring the owned attachment` |
| 5.1 L4 | Skip locked workspace turns; reserve slots and MIME bytes before large reads (`src/core/jobs.ts:192`, `src/mailbox/ingest/pipeline.ts:450`). | `concurrent inbound drains reserve only claimed rows and rotate past a flooded workspace`; `MIME byte reservations admit small siblings and defer before an over-budget GET`; `claimed ingest uses two DB trips with no files and three with files, including a reply` |
| 5.2 M6 | Worker-compatible manual redirect mode, with non-2xx retryable (`src/standing/reputation-alerts.ts:113`). | `regional identity capacity is terminal and alerts the operator once` |
| 5.2 M8 | CI only describes the Ohio active set; bootstrap stays operator-only (repo `.github/scripts/receiving-rule-set.sh:9`, `infra/aws-shared/receiving-deploy-policy.json:5`). | `receiving CI only describes the active Ohio set and refuses a missing or foreign set` |
| 5.2 L3 | Require PASS before signing raw/attachment URLs or reusing received attachment bytes (`src/mailbox/inbound/threads.ts:134,210`, `src/mailbox/send.ts:44`). | `thread-first Inbound: live MCP starts and replies; address keys see only delivered messages and safe replays` |
| 5.2 L5 | Apply the existing 30-day delivery horizon to paused records; resume in generation-fenced pages of 100 (`src/mailbox/events.ts:81,88`, `src/mailbox/routes.ts:680`). | `inbound pause parks queued delivery; resume and terminal lease retry are generation fenced` |
| 5.2 L9 | A single visible DLQ message triggers an Ohio CloudWatch alarm targeting the configured pager (repo `infra/pulumi/index.ts:76`, `infra/pulumi/receiving-alarm.ts:5`). | `one visible inbound dead letter pages the same-account Ohio operator topic` |

## Earlier receiving audit

The one hosted rule still takes zero per-domain or per-address conditions. [Production cause, operator commands and expected results](receiving-operations.md). No deployment, live delivery, database inspection or AWS/Cloudflare mutation was performed.

Verification on `fix-recv` off `bb00802`: `bun run check`, `bun run sdk`, the Pulumi TypeScript check and workflow `actionlint` passed. The full isolated acceptance harness ran 197 tests: **195 passed, 0 failed, 2 skipped** (`inbound_0fde4d9b91d5.out`). The benchmark cluster was stopped after measurement. Its JSON plans, query-meter logs and fixture drivers are under `~/dev/opensend-harness/pgdata-bench-fix-recv/`.

## Timing

Warm PostgreSQL 17.11 execution time in milliseconds, not Worker/Hyperdrive/S3 latency. Same isolated audit fixture: 1,000 workspaces, 100,000 domains/claims, 100,000 addresses on the hot domain, 100,000 archived sends with message-ID rows. Three measured executions after warm-up, savepoint rollback, normal planner settings. The before column reruns the audited implementation; audit figures differ across runs. A claim requests six slots with only ingest jobs due. One isolate intentionally leases one MIME job, leaving siblings available to other isolates. Existing-address store cases include one small attachment metadata row.

| Actual application operation | Before (ms) | After (ms) |
|---|---:|---:|
| One known host, receipt + job committed by statement | 15.04–16.62 | **0.230–0.252** |
| One unrelated host, no workspace work | 22.75–22.99 | **0.084–0.106** |
| Claim from 10k due ingests | 1.79–1.85 | **0.135–0.145** |
| Claim from 100k due ingests | 18.63–19.90 | **0.164–0.174** |
| Existing address, new thread | 2.43–2.66 | 1.66–3.12 |
| 100 ordinary external references + own ID, 100k sends | 138.33–139.35 | **1.88–2.32** |
| Actual SES-shaped outbound parent, 100k sends | 1.93–2.27 | 1.83–2.22 |
| Unmatched local part, 10k legacy wildcard rows | 6.51–6.66 | 1.53–1.73 |
| 50 historical endpoints subscribing to both events | 3.61–3.84 | 1.66–2.03 |

The last row measures the lock section, not HTTP delivery: before it inserted 100 deliveries and 100 jobs; after it inserts one durable fan-out job carrying IDs for the bounded subscription set. New configurations cannot exceed 32 active endpoints. The post-change store timing includes acquisition of its database lane. The original store CTE was timed without the preceding lock statement. No production throughput or industry ranking follows from these plans.

**60-second burst, admission only.** Four connections, one new envelope every 6 ms to one existing address in the 100k-domain database. Audit: 9,997 by 60 s, all 10,000 by 60.016 s, p50/p95/p99 15.4/19.8/24.5 ms. Fixed: **10,000 by 59.997 s**, p50/p95/p99 **1.52/3.13/3.65 ms**. The synthetic workspace backlog ceiling was raised to 200k so the existing 100k benchmark jobs did not intentionally reject the run. All 10,000 committed receipt/job pairs; none of these were parsed or delivered by the burst test.

## One message: database and object budget

Actual `acceptInboundNotification` → `processJobs` → S3/MIME → message store → webhook deliveries/jobs. One workspace, one existing address, one 64-byte attachment, one endpoint on both `stored` and `received`. The second message is a reply and joins the first thread. A mocked S3 client supplied the same bytes to each implementation. Driver query interception counts **wire statements**, including explicit BEGIN/COMMIT. Transaction counts below refer to application transactions (not the benchmark's outer rollback). Row instrumentation counts INSERT, UPDATE and DELETE through all affected tables, including trigger writes. **Tuple bytes** = sum of `pg_column_size(NEW)` on inserts/updates, zero for deletes. **Net stored bytes** subtract old row sizes. They exclude indexes, toast/table page overhead, WAL, cleanup and allocation rounding at filesystem level; they are not an AWS bill.

| New-thread stage | Statements before → after | Transactions before → after | Row writes before → after | Tuple bytes before → after |
|---|---:|---:|---:|---:|
| Notification routing, receipt, durable enqueue | 1 → 1 | 1 → 1 | 2 → 4 | 554 → 658 |
| Ingest claim (now includes the receipt, storage binding and policy) | 1 → 1 | 1 → 1 | 2 → 2 | 208 → 216 |
| Object metadata, MIME, upload journal, thread/message/attachment/link/events/store | **5 → 3** | 2 → 3 | 16 → 16 | **5,634 → 4,289** |
| Ingest job settlement | 1 → 1 | 1 → 1 | 1 → 2 | 160 → 208 |
| Deferred fan-out claim + expansion/settlement | 0 → 2 | 0 → 2 | 0 → 6 | 0 → 1,600 |
| **Total through durable webhook work** | **8 → 8** | **5 → 8** | **21 → 30** | **6,556 → 6,971** |

| Existing-thread reply stage | Statements before → after | Transactions before → after | Row writes before → after | Tuple bytes before → after |
|---|---:|---:|---:|---:|
| Admission | 1 → 1 | 1 → 1 | 2 → 4 | 554 → 658 |
| Ingest claim | 1 → 1 | 1 → 1 | 2 → 2 | 208 → 216 |
| Parse/upload/store reply | **5 → 3** | 2 → 3 | 14 → 15 | **5,741 → 4,435** |
| Ingest settlement | 1 → 1 | 1 → 1 | 1 → 2 | 160 → 208 |
| Deferred fan-out claim + expansion/settlement | 0 → 2 | 0 → 2 | 0 → 6 | 0 → 1,600 |
| **Total** | **8 → 8** | **5 → 8** | **19 → 29** | **6,663 → 7,117** |

Old fan-out was part of the store. New fan-out happens after its lock releases, batches both events, and expands in the job settlement statement. The extra counters, retry fence and transient upload journal **increase total tuple-write volume**, even though stored message size falls. Mail without hooks needs no fan-out job; mail without attachments needs no upload journal. Under normal queue claims, plain ingest is **two** statements; with any number of extracted parts, **three**. The Bcc fixture's directly invoked handler takes one additional statement because it has no queue claim. S3 GET and MIME parsing do not query Postgres; the byte debit runs after HEAD but before GET. Worker SNS ingress additionally needs one topic lookup on cache miss, zero on a warm binding; signature verification is not timed. The old Worker's singleton wake reservation cost one more SQL round trip per small live callback; the new ingress wake costs zero SQL trips. No endpoint POST, certification lookup, idle poll or continuation-scheduling query is charged to these rows.

**Net DB storage per message through fan-out:** first message **5,834 → 5,065 bytes** with cold counter/turn rows (5,009 with the hourly counter already present); reply **5,303 → 4,837 bytes**. The body/headers/addresses live on one canonical customer `mail_messages` row. Address membership has only IDs and state. Inbound summaries no longer duplicate participants, snippet or subject. Events reference message/thread/address IDs and disposition, not copied content. Durable per-endpoint delivery snapshots keep the small immutable payload, so retries have the same signed event body/ID even after event pruning. The receipt retains just enough signed facts for partial-recipient replay and unparsed fallback, not the full SNS envelope.

**S3 bytes, unchanged before/after:** first message 875 ingress + 875 private raw + 64 attachment = **1,814 bytes**; reply 952 + 952 + 64 = **1,968 bytes** during staging retention. Raw MIME must be workspace-scoped and Bcc-scrubbed. Distinct workspaces never share a downloadable object. Extracted bytes enable independent attachment downloads; MIME or attachment bytes are not copied into events or deliveries. Staging, quarantine and raw retain their original periods.

## Review map

All tests below live in `api/api.acceptance.test.ts`.

| Audit finding | Implementation entry | Acceptance evidence |
|---|---|---|
| P0: fresh account and empty set | `.github/workflows/deploy.yml:321`; `api/src/ses/byo/connections.ts:93`; `api/src/domains/receiving/health.ts:5` | `cold hosted receiving confirms without a workspace or a sending-ready pool` |
| Host-first known/unknown routing | `api/src/mailbox/ingest/receipts.ts:24`; `api/migrations/095_receiving_bounds.sql:5` | `MX inbound routes only MX-verified customer hosts, independently of DKIM, and splits private Bcc`; 100k plans above |
| Queue cost and fairness | `api/src/core/jobs.ts:188`; `api/migrations/095_receiving_bounds.sql:10`; `api/wrangler.prod.jsonc:58` | `concurrent inbound drains reserve only claimed rows and rotate past a flooded workspace`; `inbound claim leaves waiting ingest jobs unleased while sibling lanes serve other work` |
| Busy-domain lock, volume and fan-out | `api/migrations/096_mail_store_incoming.sql:7,54,82`; `api/migrations/095_receiving_bounds.sql:39`; `api/src/mailbox/ingest/pipeline.ts:351`; `api/src/mailbox/events.ts:34` | `noisy workspace budgets do not suppress a neighbor and never fetch over-budget MIME`; `claimed ingest uses two DB trips with no files and three with files, including a reply`; ordered-cursor and auto-address-cap tests |
| Thread lookup | `api/migrations/096_mail_store_incoming.sql:26` | `forwarded support: query every stored inbound message and reply to the selected message as the public address`; 100k sends above |
| Identity quota | `api/src/domains/hosted.ts`; `api/src/standing/reputation-alerts.ts:112` | `regional identity capacity is terminal and alerts the operator once` |
| Fresh ownership | `api/src/domains/hosted.ts`; `api/src/mailbox/setup.ts:350`; `api/src/mailbox/ingest/receipts.ts:29` | `receipt admission expires ownership without waiting for a verifier`; `inbound held recipients replay after MX proof and expire without transferring old mail` |
| Virus/spam barriers and historical unsafe downloads | `api/src/mailbox/ingest/pipeline.ts:336`; `api/src/mailbox/inbound/threads.ts:131,209`; `api/src/mailbox/send.ts:43`; `api/src/mailbox/routes.ts:462` | `scan barriers precede MIME, including unknown verdicts and workspace spam policy` |
| Dead letters, unknown hosts and staging sweep | `infra/pulumi/index.ts:66`; `api/src/mailbox/setup.ts:195`; `api/src/mailbox/ingest/receipts.ts:53`; `api/src/mailbox/ingest/staging.ts:16,49` | cold-hosted redrive test above; `inbound staging sweep resumes, recovers only an object-bound SES trace, and quarantines ambiguity` |
| Paused webhooks, ten retries, spent leases and scoped replay | `api/src/core/jobs.ts:76,183`; `api/src/mailbox/events.ts:64`; `api/src/mailbox/routes.ts:656,700` | `inbound pause parks queued delivery; resume and terminal lease retry are generation fenced` |
| Orphan storage and bounded maintenance | `api/src/mailbox/ingest/pipeline.ts:388`; `api/src/mailbox/ingest/staging.ts:90`; `api/src/mailbox/events.ts:85`; `api/src/mailbox/inbound/threads.ts:132` | `deduplicated uploads are reclaimed without expiring the owned attachment`; `inbound migration is repeatable and retention drains only terminal receipts and holds past 30 days` |

Limits are deliberate: 600k messages / 64 GiB per UTC hour and 50k pending/running ingest jobs per workspace by default. A rejected new receipt leaves a private terminal reason, no workspace copy or normal hook. The oversize check, MIME limits, original-owner hold fence, staged object checks, signature and topic pinning remain. Only an authorized production canary can verify the deployed end-to-end path.

## Inboxes phase 1: isolated acceptance evidence

The `agent inbox contracts and storage budgets` tests count actual pg driver calls, excluding fixture setup. Both hosted R2 and S3 write paths were exercised without making any network calls to a storage provider.

| Path | Wire statements |
|---|---:|
| SNS admission | 1 |
| Claimed ingest, no files / files | 2 / 3, excluding claim and settlement |
| Create (including replay), list, detail, immediate message page, read message, mark read, delete | 2 including credential |
| Long poll, first poll finds a result | 3 including credential and wait debit; one more per empty retry |
| MCP list tools / read message | 1 / 2 including credential |
| Object download / R2 delete job handler | 0; download performs one bucket GET |
| Retention / GC | 1 per ≤25 inboxes (≤5,000 memberships) / 1 per ≤1,000 candidates |

The `NIGHTMAIL_BENCH=1` 10,000-due-inbox fixture ran 400 batches in 707 ms on local Postgres. That fixture measures inbox/retired-address bookkeeping, not 10,000 remote deletes. The cursor test uses independent database sessions and overlapping transactions. The membership retains its event sequence beyond the 30-day event-log window, so the final days of a long lease do not lose their pagination history. These tests do not certify live SES, Hyperdrive, R2, or production IAM.

The opt-in `inbox ingest benchmark: compare v1 and v2 on a 100k-address receiving host` ran the original and new store routines interleaved against identical rows (one warm-up, three timed executions each, savepoint rollback). A plain-address delivery with no files took **1.38–1.45 ms** inside v1 versus **1.74–1.84 ms** inside v2. Both take **one wire statement** for the store. This isolates the store, not the S3/R2 transfer or end-to-end latency.

### Combined inbox and routing ingest (migration 125)

The Worker calls the seven-argument `mail_store_incoming` for both paths: a SQL NULL plan preserves legacy owner/rule/default resolution; a routing plan is rechecked under the ingest lane. The resulting destinations share one set of membership, quota, cursor, event and fan-out writes. A held recipient cannot borrow another recipient’s event to fire its routed webhook. An owner plus a webhook alone does not change the mail’s retention class; an additional mailbox destination uses the durable class. The previous six-argument functions remain for old callers during rollout, not as alternative paths in this Worker.

`combined ingest: routed R2 delivery, recipient-specific holds and release at the 2/3 statement budget` exercises the real claim input, store, outbox and webhook renderer on synthetic mail. It asserts two pg statements for claimed ingest (byte reservation and store), three with files (candidate-upload registration), plus one claim and one settlement. The inbound-format webhook reads the scrubbed raw object with one R2 GET. The routing-only fixture still checks all-drop at two statements including claim and settlement, no object I/O; 12 address owners receive 12 memberships despite the cap of 10 *additional* inboxes. These are wire counts, not end-to-end production latency. See [the rollout gates](receiving-operations.md#mail-store-rollout-and-rollback) before activation.

### Review erasure benchmark

With both GC foreign keys indexed before rollout, `mail_gc_batch(1000)` removed 1,000 messages, message-ID rows and empty threads in **26.9 ms** beside 50,000 unrelated messages/thread summaries, and **31.6 ms** beside 200,000. Same local synthetic harness, one wire statement per batch. The populated fixture is gated behind `NIGHTMAIL_BENCH=1`. This is database time, not a claim about R2 deletion latency.

## Route-enabled receiving (phase 1)

The acceptance fixture runs the real queue claim and settlement against PostgreSQL, with synthetic SES envelopes and a mocked S3 transport. An exact route to an inbox and a webhook that is also subscribed to that address produces **one** membership and **one** delivery. A dry run of a stored message uses the same matcher, and the test compares its result with `mail_receipts.routing`.

| Stage | Plain message | With files | Every recipient dropped |
|---|---:|---:|---:|
| Admission | 1 | 1 | 1 |
| Claim, including route input | 1 | 1 | 1 |
| Claimed handler (byte debit, optional attachment journal, store) | **2** | **3** | **0** |
| Fenced job settlement (carries the receipt trace when dropped) | 1 | 1 | 1 |
| Claim through settlement | **4** | **5** | **2** |
| S3 calls | unchanged | unchanged | **0** |

All four columns are asserted (`routing: claimed ingest still uses two DB trips with routing on, three with files` and `routing: an all-drop message settles in the claim and settlement statements, without S3`). No subscriptions are expanded and no webhook bodies are rendered in the ingest lane; the webhook job renders them from the immutable message row (one indexed read, plus one S3 GET when raw MIME is included). `mail_route_input` returns NULL for a workspace without routing state, which keeps the six-argument store. Migration 120 checks for possible legacy plus-base dependencies at explicit opt-in without reading stored message content. The existing domain catch-all column is **not** backfilled.

Dry runs (`POST /v1/routing/test`) with unsaved routes or an earlier version apply them through the real save path in a transaction that is always rolled back, then read the same claim input. They take the workspace's address lane for the length of that transaction, as any routing change does.

**Not measured yet:** the design's latency targets on a 100k-ingest queue (claim ≤ +0.05 ms with routing on, store hold ≤ +10%, a 300-domain routing write). They need the 100k audit fixture, so they are not part of the acceptance suite or `NIGHTMAIL_BENCH=1`.

**Not versioned yet:** webhook delivery settings (format, junk, include, timeout, retries) and domain catch-all settings. Restoring a version restores routes only; the restore description says so.

Review follow-up, warm local PostgreSQL: median single `SELECT mail_route_input(...)` round trip (one unmeasured warmup, eight observations, one host and recipient) was **0.039 ms off**, **0.476 ms on**, versus **0.035 ms** for `SELECT NULL::jsonb`. The cached PL/pgSQL early return makes unconfigured lookup negligible in this fixture. **Configured lookup is still over the +0.05 ms target.** These are isolated lookup timings, not whole-claim measurements on the 100k queue.

## Rules MVP · local acceptance

The isolated `pgdata-mvp` foreground harness ran 301 tests: **295 passed, zero failed, six skipped**, 44.51 s Node duration / **46.16 s wall**. The AI decision provider and external transports were synthetic. The route-enabled budget fixture saves an attached rule, asserts **one DB call for admission**, then **two ingest calls without files or three with files** (four/five including outer job claim and settlement). Stored dry-run output matches the receipt. No additional handler-source fetch at ingest.

Warm-IR Node CPU measurements, 2,000 warmups and 30,000 iterations per case (`NIGHTMAIL_BENCH=1`, `rules: microbenchmarks`): subject predicate **3.71 µs / 10 steps**; reshaped webhook **5.94 µs / 45 steps**; RE2 predicate on 720 characters **3.06 µs / 369 steps**. This is isolated interpreter CPU, not database latency, parsing, inference or cold Worker startup. Per-run / per-message step ceilings: 50,000 / 250,000. The default manager MCP catalog test measured 14 tools including discovery, about 50,000 serialized characters.
