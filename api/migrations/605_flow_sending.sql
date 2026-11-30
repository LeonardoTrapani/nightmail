SET LOCAL lock_timeout='2s';
-- Flows: what a send step keeps once it sends (src/flows/runner.ts; switched off by NIGHTMAIL_FLOWS, and by
-- NIGHTMAIL_CLAIM_FENCE, without which it parks).
-- - flow_step_runs: a send step's intent (state sending) keeps the exact request it admits (decision) and when it was
--   recorded (started_at), so every attempt (after a crash, or a refusal for now) sends the same body under the same key.
--   The request is cleared in the transaction that links its email (email_id and admitted_at, for the per-person daily
--   cap) or ends the step with its key closed, and the code refuses one over 4 MiB of compact JSON. checks counts the looks
--   at a step that waits.
-- - flow_send_tally: one row per email a flow's step admitted, with its time and no contact: the per-flow daily cap counts
--   it across all the flow's versions, and a contact's deletion leaves it, so the room is not given back. Kept 25 hours
--   (retention, maintenance.ts).
-- Foreign keys only among flow tables.
--
-- On a live database: flow_step_runs has no row in any stage (flows have never been on), so the checks and indexes read an
-- empty table, and the new columns rewrite nothing in any case. It waits at most 2 seconds for a lock.
ALTER TABLE flow_step_runs
  ADD COLUMN started_at timestamptz,
  ADD COLUMN email_id text,
  ADD COLUMN admitted_at timestamptz,
  ADD COLUMN checks integer NOT NULL DEFAULT 0,
  ADD CONSTRAINT flow_step_runs_decision_size CHECK (octet_length(decision::text) <= 5242880),
  -- Rendered content is kept only while a send is under way.
  ADD CONSTRAINT flow_step_runs_request CHECK (state = 'sending' OR NOT coalesce(decision ? 'request', false));
CREATE UNIQUE INDEX flow_step_runs_email ON flow_step_runs (workspace_id, email_id) WHERE email_id IS NOT NULL;
-- The daily caps: a person's admitted emails in a flow, and a flow's sends under way.
CREATE INDEX flow_step_runs_admitted ON flow_step_runs (workspace_id, flow_id, admitted_at) WHERE admitted_at IS NOT NULL;
CREATE INDEX flow_step_runs_in_doubt ON flow_step_runs (workspace_id, flow_id) WHERE state = 'sending';
CREATE TABLE flow_send_tally (
  workspace_id text NOT NULL,
  flow_id text NOT NULL,
  at timestamptz NOT NULL,
  FOREIGN KEY (workspace_id, flow_id) REFERENCES flows (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX flow_send_tally_flow ON flow_send_tally (workspace_id, flow_id, at);
