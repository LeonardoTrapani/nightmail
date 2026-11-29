SET LOCAL lock_timeout='2s';
-- Flows (src/flows/activation.ts, switched off by NIGHTMAIL_FLOWS): the human gate in front of sending.
-- - flow_reviews: an agent's (or a person's) request to activate a flow's draft, or to resume a paused flow on its live
--   version, waiting for a signed-in owner or admin to confirm it in the dashboard. digest is everything a recipient would
--   see (src/flows/validate.ts flowDigest): a person confirms only that. One open review per flow: a new request
--   consumes the one before it. requester says which credential asked.
-- - flow_versions: what a confirmation activated, kept as it was approved: the definition, its own copy of each email,
--   the postal address and the names of its topics (artifacts), their digest and the approver (authority). A version is
--   what a person approved and what the people enrolled in it are sent, so nothing may change or remove it: the
--   triggers below refuse every UPDATE and every TRUNCATE (of it, or of flows with CASCADE), and its foreign key does
--   not cascade, so a flow that has a version cannot be deleted. The one exception is erasing its whole workspace
--   (src/flows/erase.ts eraseWorkspaceFlows): that transaction names the workspace in the transaction-local setting
--   nightmail.erasing_workspace, and only that workspace's versions may then be deleted, in that transaction only.
--
-- On a live database: two new empty tables, their indexes and two triggers, nothing else. Until the switch is on,
-- nothing writes them.
CREATE TABLE flow_versions (
  workspace_id text NOT NULL,
  flow_id text NOT NULL,
  version integer NOT NULL CONSTRAINT flow_versions_version_positive CHECK (version >= 1),
  definition jsonb NOT NULL,
  artifacts jsonb NOT NULL,
  digest text NOT NULL CONSTRAINT flow_versions_digest_format CHECK (digest ~ '^[0-9a-f]{64}$'),
  renderer_version integer NOT NULL,
  authority jsonb NOT NULL,
  approved_by text NOT NULL,
  published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (workspace_id, flow_id, version),
  FOREIGN KEY (workspace_id, flow_id) REFERENCES flows (workspace_id, id)
);
CREATE FUNCTION flow_versions_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- Nested: a TRUNCATE (a statement trigger) has no OLD row to read.
  IF TG_OP = 'DELETE' THEN
    -- nullif: a setting once set and then ended reads as '' on that connection, which must never match.
    IF nullif(current_setting('nightmail.erasing_workspace', true), '') = OLD.workspace_id THEN RETURN OLD; END IF;
  END IF;
  RAISE EXCEPTION 'flow_versions rows are never changed or deleted, except by erasing their workspace' USING ERRCODE = 'restrict_violation';
END $$;
CREATE TRIGGER flow_versions_immutable BEFORE UPDATE OR DELETE ON flow_versions FOR EACH ROW EXECUTE FUNCTION flow_versions_immutable();
CREATE TRIGGER flow_versions_no_truncate BEFORE TRUNCATE ON flow_versions FOR EACH STATEMENT EXECUTE FUNCTION flow_versions_immutable();
CREATE TABLE flow_reviews (
  workspace_id text NOT NULL,
  id text NOT NULL,
  flow_id text NOT NULL,
  kind text NOT NULL CONSTRAINT flow_reviews_kind CHECK (kind IN ('activate', 'resume')),
  revision integer NOT NULL,
  version integer,
  digest text NOT NULL CONSTRAINT flow_reviews_digest_format CHECK (digest ~ '^[0-9a-f]{64}$'),
  requester jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, flow_id) REFERENCES flows (workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT flow_reviews_resume_version CHECK ((kind = 'resume') = (version IS NOT NULL))
);
CREATE UNIQUE INDEX flow_reviews_open ON flow_reviews (workspace_id, flow_id) WHERE consumed_at IS NULL;
-- Retention (src/core/maintenance.ts) deletes a review 30 days after it was consumed or expired, oldest first.
CREATE INDEX flow_reviews_retired ON flow_reviews ((coalesce(consumed_at, expires_at)));
