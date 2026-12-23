-- bane:no-transaction
-- reconcilePayments (src/billing/stripe/jobs.ts) filters and orders open refunds by (updated_at, id). 301 indexed
-- (created_at), so every reconciliation sorted open refunds instead of walking the index in order.
-- The replacement is built (and rebuilt if an earlier build was interrupted) before the index it replaces goes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS billing_refunds_open_updated ON billing_refunds (updated_at, id) WHERE status IN ('held','pending');
DROP INDEX CONCURRENTLY IF EXISTS billing_refunds_open;
