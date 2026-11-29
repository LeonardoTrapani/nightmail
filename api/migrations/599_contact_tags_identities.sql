SET LOCAL lock_timeout='2s';
-- Flows (src/flows/, switched off by NIGHTMAIL_FLOWS): what an app says about its own users through identifyContact
-- (POST /v1/contacts/identify), and the answers it is given when it retries.
-- - audience_contact_identities: the app's own ID for a contact (its external ID). One contact per ID and one ID per
--   contact, within a workspace; an ID is never moved to another contact.
-- - audience_contact_tags: a contact's tags, a set of lower-case slugs (at most 32 a contact, checked by the writer).
-- - flow_input_receipts: the answer to a request sent with an Idempotency-Key, by the key's SHA-256, so a retry with the
--   same key and body gets it again. Kept 30 days (src/core/maintenance.ts); contact_id is null until the answer is stored.
-- Deleting a contact deletes its rows in all three (src/flows/erase.ts); its consent and suppression stay on the contact.
-- No foreign keys to the audience tables, as elsewhere in them.
--
-- On a live database: three new empty tables and their indexes, nothing else. Until the switch is on, nothing writes them.
CREATE TABLE audience_contact_identities (
  workspace_id text NOT NULL,
  external_id text NOT NULL CONSTRAINT audience_contact_identities_external_id_format CHECK (octet_length(external_id) BETWEEN 1 AND 128 AND external_id ~ '^[!-~]+$'),
  contact_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, external_id)
);
CREATE UNIQUE INDEX audience_contact_identities_contact ON audience_contact_identities (workspace_id, contact_id);
CREATE TABLE audience_contact_tags (
  workspace_id text NOT NULL,
  contact_id text NOT NULL,
  tag text NOT NULL CONSTRAINT audience_contact_tags_tag_format CHECK (tag ~ '^[a-z0-9][a-z0-9_-]{0,47}$'),
  added_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, contact_id, tag)
);
CREATE INDEX audience_contact_tags_tag ON audience_contact_tags (workspace_id, tag, contact_id);
CREATE TABLE flow_input_receipts (
  workspace_id text NOT NULL,
  op text NOT NULL CONSTRAINT flow_input_receipts_op_length CHECK (char_length(op) BETWEEN 1 AND 32),
  key_digest text NOT NULL CONSTRAINT flow_input_receipts_key_digest_format CHECK (key_digest ~ '^[0-9a-f]{64}$'),
  request_hash text NOT NULL CONSTRAINT flow_input_receipts_request_hash_format CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  contact_id text,
  result jsonb CONSTRAINT flow_input_receipts_result_size CHECK (octet_length(result::text) <= 16384),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, op, key_digest)
);
CREATE INDEX flow_input_receipts_expiry ON flow_input_receipts (expires_at);
-- Deleting a contact finds its receipts by contact, not by key.
CREATE INDEX flow_input_receipts_contact ON flow_input_receipts (workspace_id, contact_id) WHERE contact_id IS NOT NULL;
