SET LOCAL lock_timeout='2s';
-- Flows (src/flows/enroll.ts and runner.ts, switched off by NIGHTMAIL_FLOWS): who is in a flow and where each person is.
-- - flow_people: everyone who ever entered a flow, once (reentry "once" across all its versions). It holds four columns
--   and nothing else: the workspace, the flow, the contact's id and when they first entered. It outlives the contact's
--   deletion: a deleted contact keeps its row in audience_contacts (its consent and suppression), and an import that
--   restores it must not send it through the same flow again. It goes with its workspace (erase.ts) or once that
--   contact's row is gone (retention, maintenance.ts). The pilot enrollment a contact used is never given back.
-- - flow_enrollments: one person's run through one version of a flow, started by one app event (entry_key). At most one
--   is open per person and flow. trigger_context keeps only the event properties the version's bindings read; the code
--   bounds it at 3 KiB of compact JSON, counted as jsonb stores it (a 4 KiB CHECK backs it). A run ends completed,
--   exited or failed; unknown (an email that may have been sent) is written once sending exists.
-- - flow_step_runs: each step a run reached, and what was decided there (decision: the exit's or skip's reason, or
--   { "parked": "send" }). A send step does not send yet: the steps written now are pending, done, skipped and
--   cancelled. The state CHECK already names sending, awaiting, sent, rejected and unknown, the states a send step moves
--   through once sending exists, and the due indexes already cover them, so adding sending rebuilds neither; the
--   columns only sending needs (the email's id, when it was admitted) are added with it, which rewrites nothing.
-- - flow_workspace_usage: the pilot enrollments a workspace has used, for life.
-- Foreign keys only among flow tables.
--
-- On a live database: four new empty tables and their indexes, nothing else. Until the switch is on, nothing writes them.
CREATE TABLE flow_people (
  workspace_id text NOT NULL,
  flow_id text NOT NULL,
  contact_id text NOT NULL,
  first_entry_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, flow_id, contact_id),
  FOREIGN KEY (workspace_id, flow_id) REFERENCES flows (workspace_id, id) ON DELETE CASCADE
);
CREATE TABLE flow_enrollments (
  workspace_id text NOT NULL,
  id text NOT NULL,
  flow_id text NOT NULL,
  version integer NOT NULL,
  contact_id text NOT NULL,
  entry_key text NOT NULL,
  trigger_context jsonb NOT NULL CONSTRAINT flow_enrollments_context CHECK (jsonb_typeof(trigger_context) = 'object' AND octet_length(trigger_context::text) <= 4096),
  state text NOT NULL DEFAULT 'active' CONSTRAINT flow_enrollments_state CHECK (state IN ('active', 'completed', 'exited', 'failed', 'unknown')),
  reason text,
  started_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, flow_id) REFERENCES flows (workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT flow_enrollments_ended CHECK ((state = 'active') = (ended_at IS NULL)),
  CONSTRAINT flow_enrollments_entry UNIQUE (workspace_id, flow_id, contact_id, entry_key)
);
CREATE UNIQUE INDEX flow_enrollments_open ON flow_enrollments (workspace_id, flow_id, contact_id) WHERE ended_at IS NULL;
CREATE INDEX flow_enrollments_contact ON flow_enrollments (workspace_id, contact_id);
CREATE INDEX flow_enrollments_flow ON flow_enrollments (workspace_id, flow_id, id);
CREATE TABLE flow_step_runs (
  workspace_id text NOT NULL,
  enrollment_id text NOT NULL,
  node text NOT NULL,
  flow_id text NOT NULL,
  contact_id text NOT NULL,
  state text NOT NULL DEFAULT 'pending' CONSTRAINT flow_step_runs_state CHECK (state IN ('pending', 'sending', 'awaiting', 'sent', 'skipped', 'done', 'rejected', 'unknown', 'cancelled')),
  due_at timestamptz NOT NULL,
  settled_at timestamptz,
  decision jsonb,
  PRIMARY KEY (workspace_id, enrollment_id, node),
  FOREIGN KEY (workspace_id, enrollment_id) REFERENCES flow_enrollments (workspace_id, id) ON DELETE CASCADE
);
-- What the minute reconciler reads (every workspace's due steps), and what one workspace's tick reads.
CREATE INDEX flow_step_runs_due ON flow_step_runs (due_at, workspace_id) WHERE state IN ('pending', 'sending', 'awaiting');
CREATE INDEX flow_step_runs_workspace_due ON flow_step_runs (workspace_id, due_at) WHERE state IN ('pending', 'sending', 'awaiting');
CREATE TABLE flow_workspace_usage (
  workspace_id text PRIMARY KEY,
  pilot_enrollments integer NOT NULL CONSTRAINT flow_workspace_usage_positive CHECK (pilot_enrollments >= 0)
);
