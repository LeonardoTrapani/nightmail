-- Reply through forwards. A forwarded copy can come From the business address the mail was sent to, so the recipient's
-- Reply or Reply all returns to Nightmail and leaves again from that address (src/mailbox/relay/).
--
-- Off for every workspace: workspaces.relay_replies_enabled is set per workspace by an operator
-- (PUT /v1/operator/workspaces/{id}/relay-replies), and a forward's own switch (mailbox_webhooks.relay_replies_enabled)
-- turns on only when its recipient's reply to a test copy passes the sender check. With either off, forwards and ingest
-- behave exactly as before.
--
-- mail_forward_copies is the lasting record of each such copy: which forward and recipient it went to, the address it
-- was From, and who was on the email it carried. It has no foreign key to mail_messages or mailbox_webhooks on purpose:
-- forward-only mail is pruned after 30 days (mail_unrouted_prune_batch, 451) and mail_forward_once goes with it (131),
-- while a reply can come up to two years later, also to a forward deleted and made again for the same recipient.
-- ses_message_id (the part of Amazon's Message-ID before the @) is written in the statement that records Amazon's
-- acceptance (sending/claim.ts recordOutcomes), not by the mailbox sync, so a fast reply finds it.
--
-- mail_relay_replies is one row per received message that the reply path decided on (relay, notice, setup test, drop),
-- written before the message is stored and finished by the mailbox.relayReply job. mail_relay_dkim_domains remembers a
-- recipient domain whose reply once carried aligned DKIM: it is never accepted on the SPF fallback again. A forward on
-- the fallback also keeps the provider signature its test carried (relay_replies_signer): a later reply must carry the same.
--
-- Locks: ADD COLUMN with a constant default changes only the catalog (no rewrite, no scan), under a brief ACCESS
-- EXCLUSIVE lock on workspaces and on mailbox_webhooks. The new tables and their indexes are empty. The one index on
-- an existing table (mailbox_webhooks, by recipient) is built concurrently in 630.

ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS relay_replies_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE mailbox_webhooks
  ADD COLUMN IF NOT EXISTS relay_replies_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS relay_replies_status text NOT NULL DEFAULT 'off',
  ADD COLUMN IF NOT EXISTS relay_replies_auth_mode text,
  ADD COLUMN IF NOT EXISTS relay_replies_signer text,
  ADD COLUMN IF NOT EXISTS relay_replies_test_copy text,
  ADD COLUMN IF NOT EXISTS relay_replies_test_at timestamptz,
  ADD COLUMN IF NOT EXISTS relay_replies_failure jsonb,
  ADD COLUMN IF NOT EXISTS relay_replies_recipient_hash text;

CREATE TABLE IF NOT EXISTS mail_forward_copies(
  copy_id text PRIMARY KEY,
  workspace_id text NOT NULL,
  endpoint_id text NOT NULL,
  email_id text,
  ses_message_id text,
  recipient text NOT NULL,
  business_address text NOT NULL,
  snapshot jsonb NOT NULL,
  thread_id text,
  is_setup_test boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT now() + interval '2 years'
);
CREATE UNIQUE INDEX IF NOT EXISTS mail_forward_copies_email ON mail_forward_copies(workspace_id,email_id) WHERE email_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS mail_forward_copies_ses ON mail_forward_copies(workspace_id,ses_message_id) WHERE ses_message_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS mail_forward_copies_expiry ON mail_forward_copies(expires_at);
-- Earlier copies of a conversation sent to one recipient, by the Message-ID of the email each carried.
CREATE INDEX IF NOT EXISTS mail_forward_copies_original ON mail_forward_copies(workspace_id,recipient,(snapshot->>'messageId'));
-- A forward's latest setup test (getEndpointReplyForwarding, polled while a test waits).
CREATE INDEX IF NOT EXISTS mail_forward_copies_test ON mail_forward_copies(workspace_id,endpoint_id,created_at DESC) WHERE is_setup_test;

CREATE TABLE IF NOT EXISTS mail_relay_replies(
  workspace_id text NOT NULL,
  message_id text NOT NULL,
  ses_message_id text NOT NULL,
  reply_key text NOT NULL,
  reply_message_id text,
  copy_id text,
  recipient text NOT NULL,
  decision text NOT NULL,
  reason text,
  auth_mode text,
  auth_signer text,
  outcome text,
  email_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  done_at timestamptz,
  PRIMARY KEY(workspace_id,message_id)
);
CREATE INDEX IF NOT EXISTS mail_relay_replies_key ON mail_relay_replies(workspace_id,reply_key);
CREATE INDEX IF NOT EXISTS mail_relay_replies_email ON mail_relay_replies(workspace_id,email_id) WHERE email_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS mail_relay_replies_created ON mail_relay_replies(created_at);
-- A recipient's relayed replies, for the IDs a later copy of the conversation refers to (inboxAncestors).
CREATE INDEX IF NOT EXISTS mail_relay_replies_recipient ON mail_relay_replies(workspace_id,recipient) WHERE email_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS mail_relay_dkim_domains(
  workspace_id text NOT NULL,
  domain text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(workspace_id,domain)
);