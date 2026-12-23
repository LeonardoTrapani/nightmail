SET LOCAL lock_timeout = '2s';
-- Partition ownership leases for the Rust dispatch queue (default-off).
-- Fences multi-host failover (e.g. host-a <-> host-b) and blue/green slots on
-- Postgres's own clock via a strictly monotonic epoch checked inside claimGroup alongside
-- sending_emails.dispatch_version. Graceful release expires lease_until instead of deleting the
-- row so epoch never resets across handoffs or restarts. New table only: no existing table is
-- altered or locked, and Cloudflare DispatcherShard DOs remain untouched and backward-compatible.
CREATE TABLE IF NOT EXISTS dispatch_partition_leases (
  partition_key text        PRIMARY KEY,
  owner_host    text        NOT NULL,
  owner_slot    text        NOT NULL,
  epoch         bigint      NOT NULL DEFAULT 1,
  lease_until   timestamptz NOT NULL,
  acquired_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (length(btrim(partition_key)) > 0 AND length(partition_key) <= 128),
  CHECK (length(btrim(owner_host)) > 0 AND length(owner_host) <= 128),
  CHECK (owner_slot IN ('blue', 'green')),
  CHECK (epoch >= 1)
);
CREATE INDEX IF NOT EXISTS dispatch_partition_leases_expiry
  ON dispatch_partition_leases (lease_until);
