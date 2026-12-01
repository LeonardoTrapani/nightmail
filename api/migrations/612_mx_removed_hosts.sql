SET LOCAL lock_timeout='2s';
-- The removal belongs to the host and the domain that received there. Adding that domain again creates a new
-- operation_domains.id, even on a reconnect that keeps the old claim. Reusing its mailbox row cannot erase the old name.
CREATE TABLE mx_removed_hosts (
  host text NOT NULL,
  workspace_id text NOT NULL,
  domain_id text NOT NULL,
  removed_at timestamptz NOT NULL,
  PRIMARY KEY (host, workspace_id, domain_id)
);
-- A DNS check can rewrite updated_at long after a removal. The sentinel denotes an unknown transition time, not a known expiration.
-- Read the existing table without locking out its writers. Sandbox inbox rows were never receiving hosts.
INSERT INTO mx_removed_hosts(host,workspace_id,domain_id,removed_at)
SELECT DISTINCT coalesce(receiving_host,name),workspace_id,domain_id,'-infinity'::timestamptz FROM mailbox_domains
WHERE status IN ('disabled','disabling') AND region<>'sandbox'
UNION
SELECT child.name,child.workspace_id,child.domain_id,'-infinity'::timestamptz
FROM mailbox_domains parent JOIN mailbox_domains child ON child.parent_id=parent.id AND child.workspace_id=parent.workspace_id
WHERE parent.status IN ('disabled','disabling') AND child.receiving_host IS NULL AND child.region<>'sandbox';
