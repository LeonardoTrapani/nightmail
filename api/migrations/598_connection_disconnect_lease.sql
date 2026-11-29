SET LOCAL lock_timeout='1s';
-- DELETE /v1/connection deletes a Hosted or legacy connection's SES identities outside any transaction (591). This is
-- the lease of the one request doing that: a second DELETE while it is live is refused, so no cleanup is still in
-- flight when the connection is gone and a reconnect adds the same domain again. Null when nobody holds it.
ALTER TABLE provider_connections ADD COLUMN disconnect_lease_until timestamptz;
