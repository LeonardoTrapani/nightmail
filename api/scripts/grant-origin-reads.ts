// Only the verified stage migrator owns the tables. Bootstrap the pinned, unprivileged
// login before the separate traffic release; the app and host never see its owner's URL.
import { readFileSync } from 'node:fs';
import { Client } from 'pg';
import { postgresConnection } from '../src/adapters/node.js';

const stage = process.env.STAGE;
if (stage !== 'dev' && stage !== 'production') throw Error('Unknown database stage');
const { bootstrapReaderRoleHash } = JSON.parse(readFileSync(new URL('../../infra/stages.json', import.meta.url), 'utf8'))[stage];
if (bootstrapReaderRoleHash) {
  const db = new Client(postgresConnection(process.env.DATABASE_URL));
  await db.connect();
  try {
    await db.query('BEGIN');
    await db.query("SET LOCAL lock_timeout = '2s'; SET LOCAL statement_timeout = '5s'");
    const { rows } = await db.query<{ rolname: string }>(`
      SELECT rolname FROM pg_catalog.pg_roles
      WHERE encode(sha256(convert_to(rolname, 'UTF8')), 'hex') = $1
        AND rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
        AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member = pg_roles.oid)
        AND NOT has_schema_privilege(oid, 'public', 'CREATE')`, [bootstrapReaderRoleHash]);
    const role = rows[0]?.rolname;
    if (rows.length !== 1 || !role || !/^pscale_api_[a-z0-9]+$/.test(role)) throw Error('Expected one restricted reader role');

    // No approval or identity table privileges: keys that need those locks stay with the Worker.
    // Columns are exactly what the reads-slot statements in gateway/api/src/reads (and the SQL functions they call) read.
    // Deferred from the reads slot: listApiKeys, listApiKeyChanges, getRuleVersion, getOverviewSetup and getBilling
    // (approval grants or identity tables); listWebhooks, getWebhook, listInboundWebhooks, getInboundWebhook, listEndpoints,
    // getEndpoint and getEndpointReplyForwarding (encrypted headers and targets); unsubscribeByLink (token_hash);
    // getCampaignStats and listInboxAppPasswords (they write jobs and deprecated_call_days).
    const grants = [
      'SELECT (id, workspace_id, permissions, domains, agent_setup_id, sender_id, expires_at, revoked_at, hash, last_used_at), UPDATE (last_used_at) ON public.api_keys',
      'SELECT (workspace_id, kind, resource, grant_id) ON public.mail_grant_objects',
      'SELECT (workspace_id, target_type, target_id, action, at, id, via) ON public.audit_events',
      'SELECT (workspace_id, sending_email_id, id, direction, thread_id, region, subject, from_address, from_name, "to", envelope_to, received_at, snippet, attachment_count, verdicts, spam, status, suppression_reason, lifecycle) ON public.mail_messages',
      'SELECT (workspace_id, id, draft) ON public.sending_campaign_reviews',
      'SELECT (workspace_id, id, region, campaign_id, from_address, snapshot, review_id, to_addresses, cc_addresses, bcc_addresses, subject, status, provider_id, simulated, attempt_started_at, error_code, suppression_reason, scheduled_at, created_at, updated_at, sender_id, event_outcomes) ON public.sending_emails',
      'SELECT, INSERT, UPDATE (used, window_start) ON public.api_request_budgets',
      'SELECT, INSERT, UPDATE (n, errors, ms, slowest, hist) ON public.health_minutes',
      'SELECT (id, workspace_id, grant_id, permissions, domains, purpose, expires_at, revoked_at, created_at, last_used_at) ON public.agent_tokens',
      'SELECT (id, workspace_id, contact_id, email, status, source, policy_version, evidence, actor_key_id, occurred_at, created_at, import_id, topic_id) ON public.audience_consent_audit',
      'SELECT (workspace_id, contact_id, topic_id, subscribed, updated_at) ON public.audience_contact_topics',
      'SELECT (id, workspace_id, email, name, properties, marketing_consent, suppressed, suppression_reason, last_open_at, last_click_at, observed_since, open_observed_since, click_observed_since, deleted_at, created_at, updated_at, risk, risk_allowed) ON public.audience_contacts',
      'SELECT (id, workspace_id, list_id, status, rows, errors, imported, created_at, updated_at, rows_scrubbed_at, errors_scrubbed_at, risk_summary) ON public.audience_imports',
      'SELECT (workspace_id, list_id, subscribed, unsubscribed, unknown, suppressed) ON public.audience_list_counts',
      'SELECT (workspace_id, list_id, contact_id) ON public.audience_list_members',
      'SELECT (id, workspace_id, name, description, created_at, updated_at, newsletter_from, newsletter_from_name) ON public.audience_lists',
      'SELECT (id, workspace_id, name, rule, created_at, updated_at) ON public.audience_segments',
      'SELECT (id, workspace_id, name, description, subscribed_by_default, archived_at, created_at, updated_at) ON public.audience_topics',
      'SELECT (singleton, mode) ON public.billing_config',
      'SELECT (workspace_id, source_id, expires_at) ON public.billing_credit_lots',
      'SELECT (id, workspace_id, kind, source_id, paid_uc, promo_uc, balance_after_uc, promo_after_uc, detail, created_at) ON public.billing_ledger',
      'SELECT (id, workspace_id, kind, status, amount_uc, charged_cents, tax_cents, invoice_url, invoice_pdf, receipt_url, card_brand, card_last4, failure_code, failure_message, created_at) ON public.billing_payment_attempts',
      'SELECT (workspace_id, hour, meter, quantity) ON public.billing_usage_hourly',
      'SELECT (workspace_id, campaign_id, domain, stopped_at) ON public.campaign_stopped_domains',
      'SELECT (id, workspace_id, revision, draft, published, published_revision, archived_at, created_at, updated_at) ON public.campaign_templates',
      'SELECT (name, workspace_id, token, connection_id, sending_state, receiving_state, receiving_host, receiving_lost_since, identity, claim_scope, created_at, ever_proven, receiving_proved_at, receiving_identity_at, receiving_proof_missed_at, dns_first, proof_label, setup_check, mx_host) ON public.domain_claims',
      'SELECT (domain_id, connection_id, region) ON public.domain_sending_bindings',
      'SELECT (workspace_id, created_at, pause_reason, send_cap_override, pending_cap_override, exempt_hosted_quotas, restore_until, restore_cap, marketing_held_at, marketing_hold_reason) ON public.hosted_admission_policy_read',
      'SELECT (growth_key, minute, used) ON public.hosted_growth_minutes',
      'SELECT (workspace_id, hour, recipients, marketing) ON public.hosted_usage_hourly',
      'SELECT (id, inbox_id, name, protocols, created_at, revoked_at) ON public.inbox_app_passwords',
      'SELECT (inbox_id, role, uid_validity, uid_next, highest_modseq, total, unseen, custom_path, subscribed) ON public.inbox_folders',
      'SELECT (inbox_id, workspace_id, messages, bytes, held, modseq, changes_floor, unread) ON public.inbox_state',
      'SELECT (inbox_id, message_id, modseq) ON public.inbox_vanished',
      'SELECT (id, workspace_id, type, payload, status, last_error) ON public.jobs',
      'SELECT (host, day, recipients) ON public.link_fallback_days',
      'SELECT (workspace_id, domain, status, detail, public_dns) ON public.link_hosts',
      'SELECT (workspace_id, spam_policy) ON public.mail_receive_limits',
      'SELECT (workspace_id, config) ON public.mail_ritual_configs',
      'SELECT (workspace_id, version, config, actor) ON public.mail_ritual_versions',
      'SELECT (id, workspace_id, key, match, destinations, subaddresses, enabled, note, created_at) ON public.mail_routes',
      'SELECT (workspace_id, version, resource_id, before, after, actor_type, actor_id, request_id, note, created_at) ON public.mail_routing_audit',
      'SELECT (workspace_id, version) ON public.mail_routing_state',
      'SELECT (workspace_id, version, created_at, route_ids, changed_ids, actor_type, actor_id, note) ON public.mail_routing_versions',
      'SELECT (workspace_id, address, mailbox_id, kind) ON public.mailbox_addresses',
      'SELECT (id, workspace_id, domain_id, name, region, status, catch_all, mx, last_error, enabled_at, checked_at, created_at, updated_at, parent_id, accept_subdomains, metadata, receiving_host, lost_since, issue) ON public.mailbox_domains',
      'SELECT (seq, workspace_id, type, mailbox_id, thread_id, message_id, data, created_at) ON public.mailbox_events',
      'SELECT (mailbox_id, message_id, workspace_id, thread_id, read, received_at, held_reason, modseq) ON public.mailbox_messages',
      'SELECT (mailbox_id, thread_id, workspace_id, message_count, unread_count, last_message_at, archived, starred, spam, trashed_at) ON public.mailbox_threads',
      'SELECT (id, workspace_id, webhook_id, payload, status, attempt_count, last_status_code, last_error, created_at, updated_at) ON public.mailbox_webhook_deliveries',
      'SELECT (id, workspace_id, key, type, verified, declined_at) ON public.mailbox_webhooks',
      'SELECT (id, workspace_id, domain_id, address, display_name, rules, metadata, origin, created_at, updated_at, send_limits, expires_at, require_dmarc, kind, retention_mode, delete_after, quota_messages, quota_bytes, client_id, created_by, create_request, key) ON public.mailboxes',
      'SELECT (id, workspace_id, webhook_id, event_id, payload, synthetic, status, attempt_count, last_status_code, last_error, created_at, updated_at) ON public.operation_deliveries',
      'SELECT (id, workspace_id, delivery_id, status_code, error, duration_ms, created_at) ON public.operation_delivery_attempts',
      'SELECT (id, workspace_id, name, region) ON public.operation_domains',
      'SELECT (lane, oldest_ms, updated_at) ON public.operation_feedback_lag',
      'SELECT (workspace_id, name, postal_address, focus) ON public.operation_settings',
      'SELECT (id, workspace_id) ON public.operation_webhooks',
      'SELECT (aws_account_id, max_send_rate) ON public.provider_account_limits',
      'SELECT (connection_id, region, sending_state) ON public.provider_connection_regions',
      'SELECT (id, workspace_id, kind, region, aws_account_id, state, tenant_state, paused_at, pause_reason, restore_until, restore_cap, marketing_held_at, resume_pending_at, health) ON public.provider_connections',
      'SELECT (singleton, stats) ON public.public_stats',
      'SELECT (id, workspace_id, kind, region, legacy, state, template_version) ON public.regional_connections',
      'SELECT (workspace_id, day, accepted, score) ON public.sender_score_daily',
      'SELECT (workspace_id, phase, first_recipients, calibrated_at, score, day_score, score_day, target, quality, volume, factors, band_limit, daily_limit, step, reasons, since, clear_since, pause_kind, marketing_hold, release_until, release_percent, last_release_at, last_self_resume_at, strikes, strike_until, watch, notified, evidence_at, computed_at, version, sequence, growth_until, growth_cap, growth_hour, growth_quality, history_before) ON public.sender_standing',
      'SELECT (id, workspace_id, filename, content_type, size, disposition, content_id, created_at, uploaded_by) ON public.sending_attachments',
      'SELECT (workspace_id, campaign_id, status, email_count) ON public.sending_campaign_tallies',
      'SELECT (id, workspace_id, revision, draft, review_id, scheduled_at, created_at, updated_at, archived_at, source_template_id, source_template_revision, state, total, prepared, expanded, canceled, error, pace_per_day, auto_pause, rate_share, window_started_at, window_expanded, paused_at, pause_reason, waiting_reason, waiting_until, delivered_only, stats, list_id, pace_plan, window_index, consent, pace_first_batch, pace_first_wait_minutes, plan_held) ON public.sending_campaigns',
      'SELECT (id, workspace_id, email_id, type, provider_id, data, simulated, created_at) ON public.sending_email_events',
      'SELECT (workspace_id, kind, hour, emails, accepted, delivered, bounced, complained, opened, clicked, failed, delivery_delayed, simulated) ON public.sending_metrics_hourly',
      'SELECT (workspace_id, kind, bucket, emails, accepted, delivered, bounced, complained, opened, clicked, failed, delivery_delayed, simulated) ON public.sending_metrics_ten_minute',
      'SELECT (workspace_id, default_region, enabled_regions) ON public.ses_installation_settings',
      'SELECT (workspace_id, region, report, credentials_fingerprint, public_url, last_discovered_at, provision_job_id) ON public.ses_region_discovery',
      'SELECT (id, workspace_id, filename, content_type, size, disposition, content_id, created_at) ON public.template_assets',
      'SELECT (id, name, send_cap_override, exempt_hosted_quotas, quota_sponsor, send_cap_override_expires_at, domain_limit, postal_address, required_notices, focus) ON public.workspaces',
    ];
    for (const grant of grants) await db.query(`GRANT ${grant} TO "${role}"`);
    await db.query('COMMIT');
  } finally {
    await db.end();
  }
}
