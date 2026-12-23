-- bane:no-transaction
-- The sender-observation job (src/operator/abuse/sender-observations.ts) walks the newest accounts, oldest first.
CREATE INDEX CONCURRENTLY IF NOT EXISTS workspaces_created ON workspaces(created_at,id);