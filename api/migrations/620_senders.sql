-- Senders: sub-tenants inside a workspace (src/senders/), for a platform whose own customers each send from their own
-- domains under one workspace. Every workspace has one root sender, made with it (the trigger below) and here for every
-- workspace that exists now; children hang under the root (one level for now), each with a daily limit carved from the
-- workspace's own: their limits together never exceed it, and a child's sends count against both. A child is the
-- workspace's mail in every other way (its score, bounces, complaints and ladder) and shares its SES tenant.
--
-- Then, one hot table to a migration so none holds a lock while it waits for another: api_keys.sender_id (621) binds a
-- key to a child, which then sends only as that child; domain_claims.sender_id (622) assigns a domain to one, whose mail
-- then goes only through it; sending_emails.sender_id (623) records the child a send went through. NULL is the root:
-- every key, domain and email before this. Sends are judged by them in 624, and 625 indexes a child's sends.
--
-- Locks: a new table; a trigger on workspaces (a short SHARE ROW EXCLUSIVE); the backfill writes only the new table, one
-- row per workspace.
CREATE TABLE senders (
  id text PRIMARY KEY,
  workspace_id text NOT NULL,
  parent_id text,
  name text NOT NULL,
  client_reference text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused')),
  daily_limit int CHECK (daily_limit >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  -- The root has no limit of its own (the workspace's is its) and is never paused; a child always has one.
  CHECK ((parent_id IS NULL) = (daily_limit IS NULL)),
  CHECK (parent_id IS NOT NULL OR status = 'active')
);
CREATE UNIQUE INDEX senders_root ON senders (workspace_id) WHERE parent_id IS NULL;
CREATE UNIQUE INDEX senders_client_reference ON senders (workspace_id, client_reference) WHERE client_reference IS NOT NULL;
CREATE INDEX senders_children ON senders (workspace_id, id) WHERE parent_id IS NOT NULL;

CREATE FUNCTION senders_root_for_workspace() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO senders(id, workspace_id, name) VALUES (row_id('snd'), NEW.id, NEW.name) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
CREATE TRIGGER workspaces_root_sender AFTER INSERT ON workspaces FOR EACH ROW EXECUTE FUNCTION senders_root_for_workspace();
INSERT INTO senders(id, workspace_id, name) SELECT row_id('snd'), id, name FROM workspaces ON CONFLICT DO NOTHING;

