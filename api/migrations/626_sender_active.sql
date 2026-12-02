-- Whether a child sender's mail may be dispatched now (src/senders/gate.ts senderSends): the sender is this workspace's
-- and active. The dispatcher's lease asks it for each queued email that has a sender (sending_emails.sender_id), so a
-- paused sender's queued mail waits until it is resumed; mail of the workspace itself (sender_id NULL) never reaches it.
-- One lookup by the senders' key for each call: nothing it reads grows with the number of senders.
-- Its declared cost is the lowest there is, so the planner prices the lease as it did before the condition existed (a
-- subquery in its place cost it half the statement again and moved its joins); the call is only ever reached for mail
-- that has a sender.
--
-- Locks: none. CREATE FUNCTION takes no lock a send or the dispatcher waits on.
CREATE FUNCTION sender_active(wid text, sid text) RETURNS boolean LANGUAGE plpgsql STABLE PARALLEL SAFE COST 1 AS $$
BEGIN
  RETURN EXISTS (SELECT FROM senders s WHERE s.id = sid AND s.workspace_id = wid AND s.status = 'active');
END $$;