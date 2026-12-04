-- Our own inbound MX for one workspace at a time. While NIGHTMAIL_RECEIVING_MX stays off for everyone, an operator can
-- turn own_mx_enabled on for a workspace (PUT /v1/operator/workspaces/{id}/own-mx, audited): a domain it adds afterwards
-- on the shared pool records our own MX hostname (domain_claims.mx_host), as every domain would with the switch on.
-- Only while our own inbound mail server is configured (mxInbound and NIGHTMAIL_RECEIVING_MX_HOST); otherwise the
-- workspace's new domains stay on Amazon SES. Domains it already holds never change, either way.
--
-- Locks: ADD COLUMN with a constant default changes only the catalog (no rewrite, no scan), under a brief ACCESS
-- EXCLUSIVE lock on workspaces.

ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS own_mx_enabled boolean NOT NULL DEFAULT false;