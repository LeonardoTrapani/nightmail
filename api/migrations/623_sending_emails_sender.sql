-- sending_emails.sender_id: the child sender a send went through (src/senders/, migration 620). NULL is the root, as for every row before this. Nullable without a default:
-- adding it is metadata only, its ACCESS EXCLUSIVE wait bounded by the runner's lock timeout and retried, alone in its
-- migration so it holds no other lock meanwhile.
ALTER TABLE sending_emails ADD COLUMN IF NOT EXISTS sender_id text;
