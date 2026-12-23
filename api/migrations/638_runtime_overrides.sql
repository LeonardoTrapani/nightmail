SET LOCAL lock_timeout='2s';
-- Break-glass runtime overrides (src/operator/overrides.ts): TTL-bounded switches staff set via
-- /v1/operator/overrides or scripts/override.ts (works when OIDC is unavailable). Every row
-- expires automatically within 24 hours. Every set, end and held-mail release is audited in
-- hosted_operator_audit under workspace_id = 'platform'. New table only: nothing existing is locked.
CREATE TABLE runtime_overrides (
  id text PRIMARY KEY,
  key text NOT NULL,
  value jsonb NOT NULL,
  scope jsonb,
  reason text NOT NULL,
  ticket_ref text,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  ended_at timestamptz,
  ended_by text,
  version int NOT NULL DEFAULT 1,
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
  CHECK ((ended_at IS NULL) = (ended_by IS NULL))
);
CREATE INDEX runtime_overrides_active_key ON runtime_overrides (key) WHERE ended_at IS NULL;
CREATE INDEX runtime_overrides_created ON runtime_overrides (created_at);
