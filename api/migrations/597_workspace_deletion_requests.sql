SET LOCAL lock_timeout='2s';
-- A workspace owner's request to have the workspace and its data deleted (src/auth/workspace-deletion.ts: the Delete
-- workspace card in Settings). One open request per workspace: asking again changes nothing, and cancelling deletes the
-- row (the audit log keeps both). Nothing here stops sending or deletes anything: the operators are told (an operator
-- alert) and carry the request out as the Terms' "Ending the agreement" says. The address is the owner's at the time,
-- kept for the confirmation they are sent; the row goes with its workspace.
CREATE TABLE workspace_deletion_requests (
  workspace_id text PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  requested_by text NOT NULL,
  requested_email text NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now()
);
