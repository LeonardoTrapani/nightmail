SET LOCAL lock_timeout='2s';
-- Flows (src/flows/, switched off by NIGHTMAIL_FLOWS): the events an app records about its own users with trackAppEvent
-- (POST /v1/app-events), which start flows.
-- - flow_events: one row per event, for an existing contact, recorded once per Idempotency-Key (flow_input_receipts,
--   migration 599). occurred_at is when it happened (the app's time, at most 7 days old), received_at when it arrived.
--   Kept 30 days by received_at (src/core/maintenance.ts); deleting a contact deletes its events (src/flows/erase.ts).
-- - flow_input_usage: events recorded per workspace and UTC day, for the daily limit (10,000). Kept a week.
-- No foreign keys to the audience tables, as elsewhere in them.
--
-- On a live database: two new empty tables and their indexes, nothing else. Until the switch is on, nothing writes them.
CREATE TABLE flow_events (
  workspace_id text NOT NULL,
  id text NOT NULL,
  contact_id text NOT NULL,
  name text NOT NULL CONSTRAINT flow_events_name_format CHECK (char_length(name) <= 80 AND name ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
  occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  -- 8 KiB of compact JSON for the whole event, and the spaces jsonb::text adds.
  properties jsonb NOT NULL DEFAULT '{}' CONSTRAINT flow_events_properties_size CHECK (jsonb_typeof(properties) = 'object' AND octet_length(properties::text) <= 8704),
  PRIMARY KEY (workspace_id, id)
);
CREATE INDEX flow_events_contact ON flow_events (workspace_id, contact_id, name, occurred_at DESC);
CREATE INDEX flow_events_received ON flow_events (received_at);
CREATE TABLE flow_input_usage (
  workspace_id text NOT NULL,
  day date NOT NULL,
  events integer NOT NULL DEFAULT 0 CONSTRAINT flow_input_usage_events_range CHECK (events >= 0),
  PRIMARY KEY (workspace_id, day)
);
