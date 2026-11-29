SET LOCAL lock_timeout='2s';
-- Flows (src/flows/, switched off by NIGHTMAIL_FLOWS): a workspace's automated sequences of marketing email, each a draft
-- an agent or a person writes (createFlow, updateFlowDraft) and checks (validateFlow, simulateFlow).
-- - draft: the definition as it was last saved, valid or not (src/flows/definition.ts judges it); revision counts saves,
--   for If-Match. At most 64 KiB of compact JSON is accepted, and jsonb::text adds a space after each colon and comma.
-- - state, live_version, trigger_kind, trigger_key and activated_at belong to activation, a later change: until then every
--   flow is a draft and they stay empty. The partial index is what an event looks up then: the active flows it starts.
-- - created_by: the person or key that made it.
-- No foreign keys to other tables; a flow's own versions and reviews will reference it.
--
-- On a live database: one new empty table and its indexes, nothing else. Until the switch is on, nothing writes it.
CREATE TABLE flows (
  workspace_id text NOT NULL,
  id text NOT NULL,
  name text NOT NULL CONSTRAINT flows_name_length CHECK (char_length(name) BETWEEN 1 AND 120),
  state text NOT NULL DEFAULT 'draft' CONSTRAINT flows_state CHECK (state IN ('draft', 'active', 'paused')),
  revision integer NOT NULL DEFAULT 1 CONSTRAINT flows_revision_positive CHECK (revision >= 1),
  draft jsonb NOT NULL CONSTRAINT flows_draft_size CHECK (jsonb_typeof(draft) = 'object' AND octet_length(draft::text) <= 131072),
  live_version integer,
  trigger_kind text,
  trigger_key text,
  activated_at timestamptz,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id)
);
CREATE INDEX flows_active_trigger ON flows (workspace_id, trigger_kind, trigger_key) WHERE state = 'active';
