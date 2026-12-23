-- bane:no-transaction
-- Support's deliverability reads (src/standing/deliverability.ts) scanned every event of a workspace's window through
-- sending_email_events_retention (workspace_id, created_at) to find the few they count, and a busy workspace's 14 days
-- (1.5M events) ran past their 3-second budget (422 SUPPORT_READ_TOO_LARGE). These hold only what each read counts:
-- - deliveryMetrics' human opens (opens SES did not flag as a bot), by email: an index-only read;
-- - bounceReasons' feedback events (about 2% of all events).
-- Each predicate is written as its query writes it, so the planner proves the index applies.
CREATE INDEX CONCURRENTLY IF NOT EXISTS sending_email_events_human_opens ON sending_email_events (workspace_id, created_at, email_id) WHERE type = 'open' AND NOT simulated AND coalesce(data->>'isBotEvent', 'Unknown') NOT IN ('true', 'Likely');
CREATE INDEX CONCURRENTLY IF NOT EXISTS sending_email_events_feedback ON sending_email_events (workspace_id, created_at) WHERE NOT simulated AND type IN ('bounce', 'validation_suppressed', 'non_permanent_bounce', 'delivery_delay', 'complaint', 'complaint_feedback');
