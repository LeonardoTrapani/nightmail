SET LOCAL lock_timeout='2s';
-- Our own inbound mail server's hosts, as their records reach the API (src/operator/health/mx.ts): AWS forwards each
-- MX_HOST record's minute counts, and its own view of the load balancer's targets, through a signed SNS topic.
--  - mx_host_minutes: one row per slot (A or B), boot of its gateway and minute of the wall clock: that minute's counts as
--    the newest record (highest seq of that boot) told them. A record repeats the minute it is in every 30 seconds
--    until it ends, so a newer one replaces the row and the counts are never added twice. The health tick sums the rows
--    of a minute, each boot once; minutes older than two hours are folded into health_hours (kind mx_reply) and deleted.
--    At most two slots x a boot or two x 120 minutes of rows, each a few hundred bytes.
--  - mx_hosts: one row per slot: its newest record (ready, probe, budgets, in flight, clock, certificate) and the
--    newest sample of the load balancer's view of it, each with when it was made.
-- Two new tables; nothing existing is read, rewritten or locked.
CREATE TABLE mx_host_minutes(slot text NOT NULL CHECK (slot IN ('A','B')), boot_id text NOT NULL, minute timestamptz NOT NULL,
  seq bigint NOT NULL, closed boolean NOT NULL, counts jsonb NOT NULL, received_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(slot, boot_id, minute));
CREATE INDEX mx_host_minutes_minute ON mx_host_minutes(minute);
CREATE TABLE mx_hosts(slot text PRIMARY KEY CHECK (slot IN ('A','B')), boot_id text, seq bigint, made_at timestamptz, host jsonb, received_at timestamptz,
  target_state text, target_reason text, target_at timestamptz);
