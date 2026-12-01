-- bane:no-transaction
-- A child sender's rolling 24 hours (send_admission, migration 624): its sends by time. Only mail sent through a child is in it.
CREATE INDEX CONCURRENTLY IF NOT EXISTS sending_emails_sender_day ON sending_emails (sender_id, created_at) WHERE sender_id IS NOT NULL;
