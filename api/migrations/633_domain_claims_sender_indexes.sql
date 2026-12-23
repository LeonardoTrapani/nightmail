-- bane:no-transaction
-- Senders (src/senders/, migration 622): look up the domains assigned to a child sender without scanning every claim
-- of the workspace (listSenders, getSender, updateSender/assignDomains). Exact and ancestor lookups by (workspace_id,
-- name) already use domain_claims_pkey (migration 057) with CHECK (name = lower(name)) (migration 044).
CREATE INDEX CONCURRENTLY IF NOT EXISTS domain_claims_workspace_sender ON domain_claims (workspace_id, sender_id) WHERE sender_id IS NOT NULL;
