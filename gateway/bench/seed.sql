-- Benchmark fixture for gateway/bench. Synthetic data only. Run once on a freshly migrated database:
--   psql -X -v ON_ERROR_STOP=1 [-v emails=100000] [-v keys=50] -f gateway/bench/seed.sql "$DATABASE_URL"
--
-- One workspace (ws_bench), :keys API keys with read permission and no sender domains, :emails sent emails.
-- Nothing is random, so run.sh rebuilds the lists from these expressions (keep both in step):
--   token i, 1 to :keys       'nm_' || encode(sha256(convert_to('nightmail-bench-key-' || i, 'UTF8')), 'hex')
--   key id i                  'key_' || lpad(to_hex(i), 32, '0')
--   email id i, 1 to :emails  'em_' || lpad(to_hex(i), 32, '0')
-- api_keys.hash is the SHA-256 hex of the token and prefix its first 11 characters, as createApiKey stores them
-- (api/src/auth/keys.ts, digest in api/src/core/http.ts, shownPrefix in api/src/brand.ts).
-- The emails are simulated, as on a simulated-SES deployment, so the hosted-usage and billing insert triggers pass
-- over them, and no status is one a worker acts on (nothing queued, attempting or scheduled): the fixture stays still.
-- getEmail reads no domain, so none is seeded.

\set ON_ERROR_STOP on
\if :{?emails}
\else
  \set emails 100000
\endif
\if :{?keys}
\else
  \set keys 50
\endif

BEGIN;

INSERT INTO workspaces (id, name, slug) VALUES ('ws_bench', 'Benchmark', 'benchmark');

INSERT INTO api_keys (id, workspace_id, name, hash, prefix, permissions, domains)
SELECT 'key_' || lpad(to_hex(i), 32, '0'), 'ws_bench', 'Benchmark key ' || i,
       encode(sha256(convert_to(t.token, 'UTF8')), 'hex'), left(t.token, 11), '["read"]'::jsonb, '[]'::jsonb
FROM generate_series(1, :keys) AS i,
     LATERAL (SELECT 'nm_' || encode(sha256(convert_to('nightmail-bench-key-' || i, 'UTF8')), 'hex') AS token) AS t;

-- i % 100 picks the status: 70 delivered, 8 sent, 6 bounced, 5 suppressed, 4 rejected, 2 delayed, 2 canceled,
-- 2 accepted, 1 complained. Every 7th is marketing, every 5th has two recipients, every 9th a cc, every 13th a bcc,
-- every 100th a subject with an unsubscribe token (redacted for a read key). Email i was created (:emails - i) * 26
-- seconds ago: 30 days for 100,000.
INSERT INTO sending_emails (id, workspace_id, region, actor_key_id, from_address, to_addresses, cc_addresses, bcc_addresses,
  subject, status, provider_id, snapshot, simulated, attempt_started_at, error_code, suppression_reason, created_at, updated_at)
SELECT 'em_' || lpad(to_hex(i), 32, '0'), 'ws_bench', 'us-east-2', 'key_' || lpad(to_hex(1 + i % :keys), 32, '0'),
       m.sender, m.recipients, m.cc, m.bcc, m.subject, s.status,
       CASE WHEN s.status IN ('suppressed', 'rejected', 'canceled') THEN NULL ELSE 'sim-' || lpad(to_hex(i), 32, '0') END,
       jsonb_build_object('testCampaignId', NULL, 'from', m.sender, 'fromName', 'Benchmark', 'to', m.recipients,
         'cc', m.cc, 'bcc', m.bcc, 'replyTo', '[]'::jsonb, 'region', 'us-east-2', 'kind', k.kind, 'subject', m.subject,
         'text', 'Hello, this is message ' || i || '.', 'attachments', '[]'::jsonb, 'tracking', false,
         'headers', '[]'::jsonb, 'untrustedContent', false),
       true,
       CASE WHEN s.status NOT IN ('suppressed', 'canceled') THEN t.created + interval '250 milliseconds' END,
       CASE s.status WHEN 'rejected' THEN 'MessageRejected' WHEN 'bounced' THEN 'Bounce' END,
       CASE WHEN s.status = 'suppressed' THEN 'reader' || i || '@example.net' END,
       t.created, t.created + interval '2 seconds'
FROM generate_series(1, :emails) AS i,
LATERAL (SELECT now() - make_interval(secs => (:emails - i) * 26) + (i % 1000) * interval '1 microsecond' AS created) AS t,
LATERAL (SELECT CASE WHEN i % 100 < 70 THEN 'delivered' WHEN i % 100 < 78 THEN 'sent' WHEN i % 100 < 84 THEN 'bounced'
                     WHEN i % 100 < 89 THEN 'suppressed' WHEN i % 100 < 93 THEN 'rejected' WHEN i % 100 < 95 THEN 'delayed'
                     WHEN i % 100 < 97 THEN 'canceled' WHEN i % 100 < 99 THEN 'accepted' ELSE 'complained' END AS status) AS s,
LATERAL (SELECT CASE WHEN i % 7 = 0 THEN 'marketing' ELSE 'transactional' END AS kind) AS k,
LATERAL (SELECT
  CASE k.kind WHEN 'marketing' THEN 'news@bench.example' ELSE 'hello@bench.example' END AS sender,
  jsonb_build_array('reader' || i || '@example.net')
    || CASE WHEN i % 5 = 0 THEN jsonb_build_array('second' || i || '@example.org') ELSE '[]'::jsonb END AS recipients,
  CASE WHEN i % 9 = 0 THEN jsonb_build_array('copy' || i || '@example.com') ELSE '[]'::jsonb END AS cc,
  CASE WHEN i % 13 = 0 THEN jsonb_build_array('audit@bench.example') ELSE '[]'::jsonb END AS bcc,
  CASE WHEN i % 100 = 37 THEN 'Your preferences: u_' || encode(sha256(convert_to('unsubscribe-' || i, 'UTF8')), 'hex')
       WHEN k.kind = 'marketing' THEN 'News for week ' || (i % 52 + 1)
       ELSE 'Your receipt #' || i END AS subject) AS m;

COMMIT;

ANALYZE workspaces;
ANALYZE api_keys;
ANALYZE sending_emails;

SELECT (SELECT count(*) FROM api_keys WHERE workspace_id = 'ws_bench') AS keys,
       (SELECT count(*) FROM sending_emails WHERE workspace_id = 'ws_bench') AS emails;
