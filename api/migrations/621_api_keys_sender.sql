-- api_keys.sender_id: the child sender a key is bound to; it then only sends, as that child (src/senders/, migration 620). NULL is the root, as for every row before this. Nullable without a default:
-- adding it is metadata only, its ACCESS EXCLUSIVE wait bounded by the runner's lock timeout and retried, alone in its
-- migration so it holds no other lock meanwhile.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS sender_id text;
