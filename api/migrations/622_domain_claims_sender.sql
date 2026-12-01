-- domain_claims.sender_id: the child sender a domain is assigned to; its mail then goes only through that child (src/senders/, migration 620). NULL is the root, as for every row before this. Nullable without a default:
-- adding it is metadata only, its ACCESS EXCLUSIVE wait bounded by the runner's lock timeout and retried, alone in its
-- migration so it holds no other lock meanwhile.
ALTER TABLE domain_claims ADD COLUMN IF NOT EXISTS sender_id text;
