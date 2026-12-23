-- Refund reconciliation (src/billing/stripe/jobs.ts, client.ts) filters and orders open refunds by updated_at so a
-- stubborn row moves behind the rest of the backlog, matching billing_payment_attempts (301).
--
-- Locks: now() is STABLE, so ADD COLUMN with DEFAULT now() records a missing default in the catalog (no table rewrite,
-- no scan) under a brief ACCESS EXCLUSIVE lock bounded by the migrator's lock_timeout and retried on 55P03.
ALTER TABLE billing_refunds ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();
