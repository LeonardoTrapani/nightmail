import { sql } from 'drizzle-orm';

/**
 * The bits of sending_emails.event_outcomes: every outcome an email's events ever reported, kept even when a
 * higher-ranked status hides it (a hard bounce, then a complaint, leaves status 'complained' with the bounced bit set).
 * Feedback stamps them (src/sending/events.ts, src/sending/claim.ts) and migration 407's tally triggers count them.
 */
export const EMAIL_OUTCOME_BITS = { accepted: 1, delivered: 2, bounced: 4, complained: 8, opened: 16, clicked: 32, failed: 64, delayed: 128 } as const;

// The predicates migration 407 counts with (sending_tally_insert), for sending_emails under `alias` ('' for no alias).
const column = (alias: string, name: string) => sql.raw(alias ? `${alias}.${name}` : name);
const has = (alias: string, bit: number) => sql`(${column(alias, 'event_outcomes')} & ${sql.raw(String(bit))}) <> 0`;
/** Provider acceptance evidence: a provider ID, an accepted-or-later status, or the accepted bit. Suppressed mail is never accepted. Callers leave out simulated mail themselves. */
export const emailAccepted = (alias = 'e') => sql`(${column(alias, 'status')} <> 'suppressed' AND (${column(alias, 'provider_id')} IS NOT NULL OR ${column(alias, 'status')} IN ('accepted','sent','delivered','bounced','complained','delayed') OR ${has(alias, EMAIL_OUTCOME_BITS.accepted)}))`;
export const emailDelivered = (alias = 'e') => sql`(${column(alias, 'status')} = 'delivered' OR ${has(alias, EMAIL_OUTCOME_BITS.delivered)})`;
export const emailBounced = (alias = 'e') => sql`(${column(alias, 'status')} = 'bounced' OR ${has(alias, EMAIL_OUTCOME_BITS.bounced)})`;
export const emailComplained = (alias = 'e') => sql`(${column(alias, 'status')} = 'complained' OR ${has(alias, EMAIL_OUTCOME_BITS.complained)})`;
/** An outcome bit alone (opened, clicked, delayed, ...). */
export const emailHas = (alias: string, outcome: keyof typeof EMAIL_OUTCOME_BITS) => has(alias, EMAIL_OUTCOME_BITS[outcome]);
/**
 * Whether an email has at least one real (non-SES-simulator) recipient: equivalent to
 * hosted_real_cost(to_addresses || cc_addresses || bcc_addresses) > 0, but short-circuits in SQL without
 * calling the non-inlinable SQL function or expanding JSON arrays for ordinary single- and multi-recipient mail.
 */
export function hasRealRecipient(alias = 'e') {
  const to = column(alias, 'to_addresses'), cc = column(alias, 'cc_addresses'), bcc = column(alias, 'bcc_addresses');
  return sql`CASE
    WHEN jsonb_typeof(${to}) = 'array' AND lower(${to}->>0) NOT LIKE '%@simulator.amazonses.com' THEN true
    WHEN jsonb_typeof(${cc}) = 'array' AND lower(${cc}->>0) NOT LIKE '%@simulator.amazonses.com' THEN true
    WHEN jsonb_typeof(${bcc}) = 'array' AND lower(${bcc}->>0) NOT LIKE '%@simulator.amazonses.com' THEN true
    WHEN jsonb_typeof(${to}) = 'array' AND jsonb_typeof(${cc}) = 'array' AND jsonb_typeof(${bcc}) = 'array'
      AND jsonb_array_length(${to}) <= 1 AND jsonb_array_length(${cc}) <= 1 AND jsonb_array_length(${bcc}) <= 1 THEN false
    ELSE EXISTS (
      SELECT 1 FROM jsonb_array_elements_text(${to} || ${cc} || ${bcc}) a
      WHERE lower(a) NOT LIKE '%@simulator.amazonses.com'
    )
  END`;
}
