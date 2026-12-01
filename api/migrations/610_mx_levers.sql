SET LOCAL lock_timeout='2s';
-- Own MX levers (src/operator/mx-levers.ts): rules staff set without a deploy, each until it expires (at most a day), which
-- the inbound mail servers pull every 5 seconds (src/protocol/mx-config.ts):
-- - drain: one slot (A or B) takes no new connection or transaction;
-- - network: the new connections of each IPv4 /24 or IPv6 /48 of a network are capped;
-- - domain: mail for a recipient domain is deferred;
-- - claims: reserved for the API enrollment gate.
-- Each lever's start and its early end take the next version, so a server can tell newer rules from older ones. Who did it
-- is here; why (the staff reason and ticket) is in hosted_operator_audit, workspace 'platform'.
-- mx_config_pulls is each slot's last pull: the version it applied, its own readiness and whether it is drained, which a
-- drain of the other slot checks.
-- New tables only: nothing on a live database is rewritten or locked.
CREATE SEQUENCE mx_lever_versions;
CREATE TABLE mx_levers (
  id text PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('drain', 'network', 'domain', 'claims')),
  target text,
  connections integer,
  code text NOT NULL CHECK (code IN ('incident', 'dependency', 'abuse', 'capacity', 'maintenance', 'drill')),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_version bigint NOT NULL DEFAULT nextval('mx_lever_versions'),
  expires_at timestamptz NOT NULL,
  ended_at timestamptz,
  ended_by text,
  ended_version bigint,
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
  CHECK (CASE kind
    WHEN 'drain' THEN target IN ('A', 'B') AND connections IS NULL
    WHEN 'network' THEN target IS NOT NULL AND connections BETWEEN 0 AND 100000
    WHEN 'domain' THEN target IS NOT NULL AND connections IS NULL
    ELSE target IS NULL AND connections IS NULL END),
  CHECK ((ended_at IS NULL) = (ended_version IS NULL) AND (ended_at IS NULL) = (ended_by IS NULL))
);
CREATE INDEX mx_levers_in_force ON mx_levers (expires_at) WHERE ended_at IS NULL;
CREATE INDEX mx_levers_created ON mx_levers (created_at);
CREATE INDEX mx_levers_start_version ON mx_levers (created_version);
CREATE INDEX mx_levers_end_version ON mx_levers (ended_version) WHERE ended_version IS NOT NULL;
CREATE INDEX mx_levers_drain_ends ON mx_levers (target, (coalesce(ended_at, expires_at))) WHERE kind = 'drain';
CREATE TABLE mx_config_pulls (
  slot text PRIMARY KEY CHECK (slot IN ('A', 'B')),
  version bigint,
  ready boolean NOT NULL,
  drained boolean NOT NULL,
  stopping boolean NOT NULL,
  applied_age_ms bigint CHECK (applied_age_ms >= 0),
  config_reason text,
  serving_since timestamptz,
  pulled_at timestamptz NOT NULL
);
