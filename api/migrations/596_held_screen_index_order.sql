-- bane:no-transaction
-- screenHeldMail (src/sending/held-screen.ts) leases held rows ORDER BY lease_until NULLS FIRST, created_at, id. 464 keyed
-- the index (created_at, id), so every lease sorted the whole held backlog, which is largest when the classifier is out.
-- Keying it in the lease's order makes each lease a LIMIT-bounded index walk; held-backlog counts read it the same way.
-- The replacement is built (and rebuilt if an earlier build was interrupted) before the index it replaces goes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS sending_emails_held_screen_due ON sending_emails (lease_until NULLS FIRST, created_at, id) WHERE NOT screened AND status IN ('queued', 'scheduled');
DROP INDEX CONCURRENTLY IF EXISTS sending_emails_held_screen;
