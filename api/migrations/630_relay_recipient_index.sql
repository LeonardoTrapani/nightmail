-- bane:no-transaction
-- Reply through forwards (629): the forwards of a workspace a sender's address may belong to, by the keyed hash of their
-- recipient (the address itself is stored encrypted). Only forwards that started a setup test have one.
CREATE INDEX CONCURRENTLY IF NOT EXISTS mailbox_webhooks_relay_recipient ON mailbox_webhooks(workspace_id,relay_replies_recipient_hash) WHERE relay_replies_recipient_hash IS NOT NULL;
