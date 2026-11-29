import { Buffer } from 'node:buffer';
import type { EmailTemplateContent, SendBulkEmailCommandInput } from '@aws-sdk/client-sesv2';
import type { Prepared } from './quota.js';
import { formattedSender } from './mime.js';

// Campaign copies of one review go out through SES SendBulkEmail, up to 50 per call, instead of one SendEmail each
// (src/sending/dispatcher.ts). A call carries one inline template and, per recipient, its destination, headers, tags and
// the values of the template's variables. SES renders the template with Handlebars, so a copy is sent this way only when
// the template provably renders it byte for byte:
//
// - Every copy of a group splits into the same sequence of "separators", runs of characters Handlebars escapes or
//   treats specially (& < > " ' ` = { } \, controls and the like), with "words" between them: letters, digits, spaces
//   and plain punctuation. Copies of one campaign differ only in words (the recipient's unsubscribe token, a merge field
//   such as a first name), so their separators match.
// - A word that is the same in every copy stays in the template as is; one that differs becomes a variable {{vN}}. A
//   word has no character any escaping changes, so {{vN}} renders the same whether SES escapes it or not.
// - The template has no {{ of its own, and no variable touches a { or \ before it or a } after it, so the only
//   mustaches are the variables.
//
// Anything else (raw MIME, attachments, transactional mail, a separator that differs, a copy too large) is sent with
// SendEmail as before.

/** SES SendBulkEmail takes at most 50 entries per call. */
export const BULK_MAX_ENTRIES = 50;
/** Ceilings under SES's own: the inline template (SES templates are limited to 500 KB), one entry's variable values (SES
 *  allows 262,144 characters) and the whole request as JSON (SES documents 1 MB for inline-template input; this counts
 *  the exact request, every entry's escaped-again variable JSON included). A group over one is split in half until it fits. */
export const BULK_TEMPLATE_BYTES = 400 * 1024, BULK_ENTRY_BYTES = 64 * 1024, BULK_REQUEST_BYTES = 768 * 1024;
/** After SES refused a bulk call outright (an IAM policy without ses:SendBulkEmail, say), the shard sends one by one this long. */
export const BULK_REFUSED_MS = 60 * 60_000;

/** One call's inline template and each copy's variable values (as JSON), by email ID. `defaults` names every variable with
 *  an empty value: no copy ever needs it, and it never holds another recipient's link. */
export type BulkPlan = { template: EmailTemplateContent; defaults: string; data: Map<string, string> };
/** Mail that goes out in one provider call: one SendEmail, or one SendBulkEmail when it has a plan. */
export type SendUnit = { items: Prepared[]; plan?: BulkPlan };

const SEPARATOR = /([^\p{L}\p{N} _.,:;!?@#$%()*+/~[\]|^-]+)/u;
type Field = 'Subject' | 'Html' | 'Text';
const FIELDS: Field[] = ['Subject', 'Html', 'Text'];
/** The parts SendEmail would send, read from the prepared Simple content itself. */
function parts(item: Prepared): Record<Field, string | undefined> {
  const simple = item.content?.Simple;
  return { Subject: simple?.Subject?.Data, Html: simple?.Body?.Html?.Data, Text: simple?.Body?.Text?.Data };
}
const split = (value: string) => value.split(SEPARATOR);
const separators = (value: string) => split(value).filter((_, i) => i % 2 === 1);

const ids = new WeakMap<object, number>();
let lastId = 0;
const idOf = (value: object) => { let id = ids.get(value); if (id === undefined) ids.set(value, id = ++lastId); return id; };
const cost = (item: Prepared) => item.snapshot.to.length + item.snapshot.cc.length + item.snapshot.bcc.length;

/** The tags and tracking override every send carries, SendEmail and SendBulkEmail alike. */
export const emailTags = (item: Prepared) => [{ Name: 'bane_email_id', Value: item.mail.id }, { Name: 'bane_workspace_id', Value: item.owner.a.workspaceId }, { Name: 'bane_priority', Value: item.snapshot.kind }];
export const trackingOverrides = (item: Prepared) => ({ Tracking: { OpenTrackingEnabled: item.snapshot.tracking ? 'ENABLED' as const : 'DISABLED' as const, ClickTrackingEnabled: item.snapshot.tracking ? 'ENABLED' as const : 'DISABLED' as const } });
/** The SendBulkEmail request for copies that share a plan: the one the dispatcher sends, and the one bulkPlan measures. */
export function bulkRequest(items: Prepared[], plan: Pick<BulkPlan, 'template' | 'defaults' | 'data'>): SendBulkEmailCommandInput {
  const first = items[0]!, s = first.snapshot;
  return { FromEmailAddress: formattedSender(s.from, s.fromName), ReplyToAddresses: s.replyTo,
    ConfigurationSetName: first.owner.runtime.config.configurationSets[s.kind], DefaultEmailTags: emailTags(first).slice(1), ConfigurationOverrides: trackingOverrides(first),
    ...(first.owner.tenantName ? { TenantName: first.owner.tenantName } : {}),
    DefaultContent: { Template: { TemplateContent: plan.template, TemplateData: plan.defaults } },
    // Every entry names all of its tags and headers: whether SES merges them with the defaults or replaces them, each email is tagged and headed as its SendEmail would be.
    BulkEmailEntries: items.map(item => { const headers = item.content?.Simple?.Headers ?? []; return { Destination: { ToAddresses: item.snapshot.to, CcAddresses: item.snapshot.cc, BccAddresses: item.snapshot.bcc },
      ReplacementTags: emailTags(item), ...(headers.length ? { ReplacementHeaders: headers } : {}),
      ReplacementEmailContent: { ReplacementTemplate: { ReplacementTemplateData: plan.data.get(item.mail.id)! } } }; }),
  };
}
/** The request's size on the wire: SES's JSON protocol sends the input as JSON, UTF-8. */
export const bulkRequestBytes = (request: SendBulkEmailCommandInput) => Buffer.byteLength(JSON.stringify(request));

/**
 * Copies that may share one SendBulkEmail call have the same key: one campaign, owner, SES client, sender, reply-to,
 * tracking and tenant, and the same separators in each part. Undefined: this email goes out with SendEmail.
 */
export function bulkKey(item: Prepared, client: object): string | undefined {
  const { snapshot: s, mail, content } = item;
  // Once SES refused this email in a bulk call it goes as SendEmail until it settles, whatever later deferrals wrote (Leased.bulkRefused).
  if (s.kind !== 'marketing' || !mail.campaignId || item.bulkRefused || mail.errorCode === 'SES_BULK_REFUSED') return;
  if (!content?.Simple || content.Raw || content.Template || content.Simple.Attachments?.length) return;
  const headers = content.Simple.Headers ?? [], names = headers.map(h => h.Name?.toLowerCase());
  // Entry headers replace a template's by name, so a repeated name would not survive; none may hold a mustache.
  if (new Set(names).size !== names.length || headers.some(h => `${h.Name}${h.Value}`.includes('{{'))) return;
  const shapes = FIELDS.map(field => { const value = parts(item)[field]; return value === undefined ? null : separators(value); });
  if (shapes.some(list => list?.some(separator => separator.includes('{{')))) return;
  return JSON.stringify([idOf(item.owner), idOf(client), mail.campaignId, mail.workspaceId, s.region, s.from, s.fromName ?? null, s.replyTo, s.tracking, item.owner.tenantName ?? null, shapes]);
}

/** The template and values for copies that share a key, 'large' when they exceed a ceiling, or undefined when no
 *  template renders every copy exactly. */
export function bulkPlan(items: Prepared[]): BulkPlan | 'large' | undefined {
  const template: EmailTemplateContent = {}, data = items.map(() => ({} as Record<string, string>)), names: string[] = [];
  for (const field of FIELDS) {
    const values = items.map(item => parts(item)[field]);
    if (values.every(value => value === undefined)) continue;
    if (values.some(value => value === undefined)) return;
    const pieces = values.map(value => split(value!)), first = pieces[0]!;
    if (pieces.some(p => p.length !== first.length || p.some((piece, i) => i % 2 === 1 && piece !== first[i]))) return;
    let out = '';
    for (let i = 0; i < first.length; i++) {
      if (i % 2 === 1 || pieces.every(p => p[i] === first[i])) { out += first[i]; continue; }
      const before = first[i - 1] ?? '', after = first[i + 1] ?? '';
      if (/[{\\]$/.test(before) || after.startsWith('}')) return;
      const name = `v${names.length}`;
      names.push(name); out += `{{${name}}}`;
      pieces.forEach((p, n) => { data[n]![name] = p[i]!; });
    }
    template[field] = out;
  }
  const json = data.map(values => JSON.stringify(values));
  const templateBytes = FIELDS.reduce((n, field) => n + Buffer.byteLength(template[field] ?? ''), 0);
  if (templateBytes > BULK_TEMPLATE_BYTES || json.some(value => Buffer.byteLength(value) > BULK_ENTRY_BYTES)) return 'large';
  const plan = { template, defaults: JSON.stringify(Object.fromEntries(names.map(name => [name, '']))), data: new Map(items.map((item, i) => [item.mail.id, json[i]!])) };
  return bulkRequestBytes(bulkRequest(items, plan)) > BULK_REQUEST_BYTES ? 'large' : plan;
}

function planned(items: Prepared[]): SendUnit[] {
  if (items.length < 2) return [{ items }];
  const plan = bulkPlan(items);
  if (plan === undefined) return items.map(item => ({ items: [item] }));
  if (plan !== 'large') return [{ items, plan }];
  const half = Math.ceil(items.length / 2);
  return [...planned(items.slice(0, half)), ...planned(items.slice(half))];
}

/**
 * Groups prepared mail, in order, into provider calls. Copies with the same key share a call of at most
 * BULK_MAX_ENTRIES entries and `limit` recipients (the shard's send rate, so one call never outruns a second of it);
 * everything else, and a group of one, is a call of its own.
 */
export function sendUnits(items: Prepared[], limit: number, keyOf: (item: Prepared) => string | undefined): SendUnit[] {
  if (limit < 2) return items.map(item => ({ items: [item] }));
  const groups: Prepared[][] = [], open = new Map<string, { group: Prepared[]; recipients: number }>();
  for (const item of items) {
    const key = keyOf(item);
    if (key === undefined) { groups.push([item]); continue; }
    let current = open.get(key);
    if (!current || current.group.length >= BULK_MAX_ENTRIES || current.recipients + cost(item) > limit) {
      current = { group: [], recipients: 0 }; open.set(key, current); groups.push(current.group);
    }
    current.group.push(item); current.recipients += cost(item);
  }
  return groups.flatMap(planned);
}
