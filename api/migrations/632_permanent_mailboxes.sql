SET LOCAL lock_timeout='2s';

-- One permanent mailbox for a mail app. Until now only an inbox made by POST /v1/inboxes with type=persistent opened in
-- a mail app (IMAP, SMTP): a permanent receiving address (POST /v1/inbound/addresses, Mail routing > New address) has
-- had inbox_state, folders and filed mail since addresses_are_inboxes (324), and still was refused an app password for
-- what created it. Now any permanent mailbox (no expires_at, no delete_after) takes one. Nothing here rewrites a row:
-- an address already has its folders, UIDs and counters, and keeps them.
--
-- A mail app needs each message's raw kept (retention_mode='forever'; default raw expires after 90 days), and kept raw
-- is what storage meters. So an address moves to forever with its first app password (inbox_keep_for_mail_apps), never
-- before: an address no mail app opens stores, costs and deletes as it always did. Mail it received before that keeps
-- its 90 days of raw; a mail app is told the body is unavailable after them.
--
-- Expand only: the Worker this replaces keeps asking for kind='inbox' itself, so it serves unchanged while this runs.

-- Hosted, a workspace on its own AWS connection keeps mail only once its receiving stack's kept-v1 policy is verified
-- (149): ingest defers kept mail for an unverified one, so such an address must not move to forever.
CREATE OR REPLACE FUNCTION mail_keeps_forever(w text) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT NOT EXISTS (SELECT FROM provider_connections c WHERE c.workspace_id=w AND c.kind='byo'
   AND NOT EXISTS (SELECT FROM mail_kept_policy_v1 k JOIN mailbox_regions r ON r.workspace_id=c.workspace_id AND r.region=k.region AND r.bucket=k.bucket AND r.account_id=c.aws_account_id
     WHERE k.connection_id=c.id AND k.role_arn=c.role_arn AND k.region=c.region))
$$;

-- A mail client (persistent) needs a permanent mailbox that keeps its mail, whatever created it. An expiring inbox or
-- address, an ended inbox and a sandbox inbox (always a lease) are refused as before.
CREATE OR REPLACE FUNCTION inbox_lock_visible(w text,b text,persistent boolean DEFAULT false) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 PERFORM FROM inbox_state WHERE workspace_id=w AND inbox_id=b FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN EXISTS(SELECT FROM mailboxes WHERE workspace_id=w AND id=b AND
   (delete_after IS NULL OR delete_after>statement_timestamp()) AND
   (NOT persistent OR (expires_at IS NULL AND delete_after IS NULL AND retention_mode='forever')));
END $$;

-- Before a mailbox's first app password: 'ready' when it keeps its mail (a persistent inbox always does; a permanent
-- address is moved to forever here), 'policy' when its workspace's own AWS connection may not keep mail yet,
-- 'unavailable' for anything with a lease or an end. The ingest lane first, as every writer takes it before rows: a
-- receipt that chose 90-day storage for this address commits before the change or is claimed again after it
-- (mail_store_incoming refuses default mail for a forever mailbox). An address converted before it had inbox_state
-- (324's convert_addresses) gets it here.
CREATE OR REPLACE FUNCTION inbox_keep_for_mail_apps(wid text,bid text,hosted boolean) RETURNS text LANGUAGE plpgsql AS $$
DECLARE box mailboxes;
BEGIN
 SELECT * INTO box FROM mailboxes WHERE workspace_id=wid AND id=bid;
 IF NOT FOUND OR box.expires_at IS NOT NULL OR box.delete_after IS NOT NULL THEN RETURN 'unavailable'; END IF;
 IF box.retention_mode='forever' THEN RETURN 'ready'; END IF;
 IF box.kind<>'address' OR box.retention_mode<>'default' THEN RETURN 'unavailable'; END IF;
 IF hosted AND NOT mail_keeps_forever(wid) THEN RETURN 'policy'; END IF;
 PERFORM inbox_lock_ingest(wid);
 SELECT * INTO box FROM mailboxes WHERE workspace_id=wid AND id=bid FOR NO KEY UPDATE;
 IF NOT FOUND OR box.expires_at IS NOT NULL OR box.delete_after IS NOT NULL OR box.kind<>'address' THEN RETURN 'unavailable'; END IF;
 IF NOT EXISTS(SELECT FROM inbox_state WHERE inbox_id=bid) THEN PERFORM inbox_adopt(bid); END IF;
 UPDATE mailboxes SET retention_mode='forever' WHERE workspace_id=wid AND id=bid AND retention_mode='default';
 RETURN 'ready';
END $$;

-- Releasing an address deletes it with its threads, folders and inbox_state. Its 90-day mail is kept, as before. Mail
-- kept for a mail app has no expiry and is read only through its mailbox (Logs shows kept mail while a mailbox holds
-- it), so it is erased with the address, as a persistent inbox's is: left behind it was stored, metered and
-- unreachable for good. mail_gc_batch erases a candidate only when no other mailbox still holds it.
CREATE OR REPLACE FUNCTION inbox_end(wid text,bid text) RETURNS timestamptz LANGUAGE plpgsql AS $$
DECLARE ended timestamptz;
BEGIN
 INSERT INTO mailbox_write_lanes(workspace_id,lane) VALUES(wid,'ingest'),(wid,'address') ON CONFLICT(workspace_id,lane) DO UPDATE SET lane=excluded.lane WHERE false;
 IF EXISTS(SELECT FROM mailboxes WHERE workspace_id=wid AND id=bid AND kind='address') THEN
  -- FOR UPDATE now, not a weaker lock the delete must upgrade while a key share holder waits on inbox_state.
  PERFORM FROM mailboxes WHERE workspace_id=wid AND id=bid FOR UPDATE;
  PERFORM FROM inbox_state WHERE inbox_id=bid AND workspace_id=wid FOR UPDATE;
  INSERT INTO mail_gc_candidates(workspace_id,message_id)
   SELECT l.workspace_id,l.message_id FROM mailbox_messages l JOIN mail_messages m ON m.id=l.message_id AND m.workspace_id=l.workspace_id
   WHERE l.mailbox_id=bid AND m.lifecycle='kept' ON CONFLICT DO NOTHING;
  DELETE FROM mailbox_threads WHERE mailbox_id=bid;
  DELETE FROM mailboxes WHERE workspace_id=wid AND id=bid RETURNING statement_timestamp() INTO ended;
  RETURN ended;
 END IF;
 PERFORM FROM mailboxes WHERE workspace_id=wid AND id=bid FOR NO KEY UPDATE;
 PERFORM FROM inbox_state WHERE inbox_id=bid AND workspace_id=wid FOR UPDATE;
 UPDATE mailboxes SET retention_mode='ephemeral', expires_at=least(expires_at,now()),delete_after=now() WHERE workspace_id=wid AND id=bid AND kind='inbox' RETURNING delete_after INTO ended;
 IF NOT FOUND THEN RETURN NULL; END IF;
 DELETE FROM mailbox_addresses a USING mailboxes b WHERE a.workspace_id=wid AND a.mailbox_id=bid AND b.id=bid AND b.create_request->>'type'<>'sandbox';
 UPDATE mailbox_keys SET expires_at=ended WHERE workspace_id=wid AND inbox_id=bid AND (expires_at IS NULL OR expires_at>ended);
 RETURN ended;
END $$;