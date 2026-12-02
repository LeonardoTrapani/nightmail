-- sending_campaigns.sender_id: the child sender a campaign was launched as (src/senders/, migration 620): the sender its From
-- domain was assigned to at its launch. Its run releases as that sender (send_admission, migration 628) and its emails carry
-- it (sending_emails.sender_id). NULL is the workspace itself, as for every campaign before this. Nullable without a default:
-- adding it is metadata only, its ACCESS EXCLUSIVE wait bounded by the runner's lock timeout and retried, alone in its
-- migration so it holds no other lock meanwhile.
ALTER TABLE sending_campaigns ADD COLUMN IF NOT EXISTS sender_id text;
