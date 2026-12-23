import { createHash } from 'node:crypto';
import { z } from 'zod';

// The lines sender observations (sender-observations.ts) are made by. They come only from the private setting
// NIGHTMAIL_SENDER_OBSERVATIONS (JSON of the shape below); without it no mail is read and nothing is recorded. What a rule
// measures is here; the lines are not, and no value of one belongs in the repository or a log.
export const SENDER_RULES = ['FIRST_CONTACT_TRANSACTIONAL', 'NEW_ACCOUNT_BROADCAST'] as const;
export type SenderRule = (typeof SENDER_RULES)[number];
const Count = z.number().int().positive(), Share = z.number().min(0).max(1);
/** Sent mail is kept 30 days, and a workspace's first emails must all still be there to be counted. */
const ACCOUNT_DAYS_MOST = 30, EMAILS_MOST = 5000;
export const SenderObservationLines = z.object({
  /** How many of a workspace's first emails are read, and for how many days after it was created. */
  emails: Count.max(EMAILS_MOST), accountDays: Count.max(ACCOUNT_DAYS_MOST),
  /** The daily limit to compare a match's later days with, in recipients. Nothing applies it. Unset: not compared. */
  recipientsPerDay: Count.optional(),
  /** Mail labelled transactional that reads like first contact: most of it to a new person each time, few of it labelled
   *  marketing, most of it plain text alone, little of it with a way to unsubscribe. */
  FIRST_CONTACT_TRANSACTIONAL: z.object({ people: Count, peoplePerEmail: Share, marketingUnder: Share, plainText: Share, unsubscribeUnder: Share }).strict().optional(),
  /** A new account whose mail is mostly marketing, most of it to a new person each time. */
  NEW_ACCOUNT_BROADCAST: z.object({ accountDays: Count.max(ACCOUNT_DAYS_MOST), people: Count, peoplePerEmail: Share, marketing: Share }).strict().optional(),
}).strict();
export type SenderObservationLines = z.infer<typeof SenderObservationLines>;
/** The setting's lines, or null when it is unset or not valid JSON of this shape. */
export function parseSenderObservationLines(raw: unknown): SenderObservationLines | null {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  try { return SenderObservationLines.parse(JSON.parse(raw)); } catch { return null; }
}
/** Which lines a workspace was read under. The schema orders the keys, so equal lines agree. The compared limit reads no mail, so it is left out. */
export const linesDigest = ({ recipientsPerDay: _, ...read }: SenderObservationLines) => createHash('sha256').update(JSON.stringify(read)).digest('hex').slice(0, 16);

/** A workspace's mail counted up to and including one email: people are distinct first recipients. */
export type SenderCounts = { emails: number; people: number; marketing: number; plain: number; unsubscribe: number };
/** Whether the counts, `days` after the account was created, meet a rule's lines. "Under" lines are exclusive, the rest inclusive. */
export function meetsRule(lines: SenderObservationLines, rule: SenderRule, c: SenderCounts, days: number): boolean {
  if (c.emails <= 0) return false;
  const share = (n: number) => n / c.emails;
  if (rule === 'FIRST_CONTACT_TRANSACTIONAL') {
    const l = lines.FIRST_CONTACT_TRANSACTIONAL;
    return !!l && c.people >= l.people && share(c.people) >= l.peoplePerEmail && share(c.marketing) < l.marketingUnder && share(c.plain) >= l.plainText && share(c.unsubscribe) < l.unsubscribeUnder;
  }
  const l = lines.NEW_ACCOUNT_BROADCAST;
  return !!l && days < l.accountDays && c.people >= l.people && share(c.people) >= l.peoplePerEmail && share(c.marketing) >= l.marketing;
}