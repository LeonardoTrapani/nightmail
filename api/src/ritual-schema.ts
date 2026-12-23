import { productName } from './brand.js'
import { NOT_EVALUATED_FORWARDS } from './mailbox/dmarc-policy.js'
/**
 * The rule language surface: email and ctx fields, built-ins, endpoint calls and templates.
 * Shared by the compiler, the API (typings, templates) and the dashboard editor, so it has no
 * runtime imports and ships to browsers.
 */

export type EndpointType = 'slack' | 'discord' | 'webhook' | 'forward';

/** A field of `email` or `ctx`. `record` means any string key (headers); `array` has `items`. `renamed` marks an
 * earlier name that rules saved before the rename still compile with; docs and completions leave it out. */
export type Field = {
  type: 'string' | 'number' | 'boolean' | 'object' | 'array' | 'record';
  doc: string;
  nullable?: boolean;
  renamed?: string;
  fields?: Record<string, Field>;
  items?: Field;
};
const s = (doc: string, nullable = false): Field => ({ type: 'string', doc, ...(nullable ? { nullable } : {}) });
const n = (doc: string): Field => ({ type: 'number', doc });
const b = (doc: string): Field => ({ type: 'boolean', doc });
const o = (doc: string, fields: Record<string, Field>): Field => ({ type: 'object', doc, fields });
const list = (doc: string, items: Field): Field => ({ type: 'array', doc, items });
const mailbox = o('A parsed address.', {
  name: s('Display name, if any. Unverified unless auth.fromVerified.', true),
  address: s('Lowercase email address.'),
  local: s('The part before @.'),
  domain: s('The part after @.'),
});
const attachment = o('Attachment metadata. Content is never available to a rule.', {
  id: s('Attachment ID.'),
  filename: s('File name as sent.'),
  contentType: s('MIME type.'),
  size: n('Size in bytes.'),
  inline: b('True for inline parts such as embedded images.'),
  contentId: s('Content-ID for inline parts.', true),
  sha256: s('SHA-256 of the content.', true),
  isImage: b('True for image/* types.'),
  safe: b('True when the virus scan passed.'),
});

export const emailFields: Record<string, Field> = {
  id: s(`${productName} message ID (msg_…).`),
  messageId: s('The Message-ID header.', true),
  subject: s('Subject line.'),
  from: mailbox,
  to: list('To recipients.', mailbox),
  cc: list('Cc recipients.', mailbox),
  replyTo: list('Reply-To addresses.', mailbox),
  envelope: o('SMTP envelope.', { from: s('MAIL FROM.', true), to: list('RCPT TO addresses.', s('Recipient.')) }),
  date: s('The Date header (ISO 8601).', true),
  receivedAt: s(`When ${productName} received it (ISO 8601).`),
  size: n('Raw size in bytes.'),
  headers: { type: 'record', doc: 'Headers by lowercase name. Prefer email.headers.get(name).', items: list('Values in order.', s('Header value.')) },
  text: s('Plain-text body.'),
  visibleText: s('Text a reader would see, with hidden content removed (64 KiB max).'),
  hiddenContent: b('True when the HTML hides text from readers.'),
  links: list('Visible links.', s('URL.')),
  html: s('Sanitized HTML body.', true),
  attachments: list('All attachments.', attachment),
  images: list('Image attachments.', attachment),
  auth: o('Sender authentication from SES.', {
    fromVerified: b('True when DMARC-aligned SPF or DKIM authenticates the From domain.'),
    spf: s('pass, fail, gray, processing_failed (not evaluated) or none.'),
    dkim: s('pass, fail, gray, processing_failed (not evaluated) or none.'),
    dmarc: s('pass, fail, gray, processing_failed (not evaluated) or none.'),
  }),
  spam: o('Spam verdict.', { ses: s('SES spam verdict: pass, fail, gray or none.'), junk: b(`True when ${productName} already marked it junk.`), reason: s('Why it is junk.', true) }),
  flags: o('Message traits.', {
    automated: b('Auto-generated or bulk mail.'),
    autoReply: b('Has Auto-Submitted.'),
    bulk: b('Has List-Id.'),
    listId: s('The List-Id header.', true),
    forwardHops: n(`${productName} forwarding hops already taken.`),
    baneHops: { ...n('Earlier name of forwardHops.'), renamed: 'forwardHops' },
  }),
  thread: o('Conversation.', {
    id: s('Thread ID.', true),
    isReply: b('True when it replies to an earlier message.'),
    inReplyTo: s('In-Reply-To Message-ID.', true),
    references: list('References Message-IDs.', s('Message-ID.')),
  }),
  parsed: b('False when the MIME could not be parsed; only headers are reliable.'),
  truncated: b('True when the stored body was cut at the size limit.'),
};
export const ctxFields: Record<string, Field> = {
  recipient: s('The address this run is for (one run per recipient).'),
  local: s('Local part of the recipient.'),
  host: s('Domain of the recipient.'),
  subaddress: s('Text after + in the local part.', true),
  route: o('The route this rule runs on.', { id: s('Route ID.', true), tier: s('exact, address, pattern, subaddress, catchall or default.') }),
  defaults: list('Destinations routing already chose (inbox and webhook IDs).', s('Destination ID.')),
  junk: b('True when the message is junk so far.'),
  now: s('Receipt time (ISO 8601). Rules have no clock.'),
};

/** Resolves a static path such as ['email','from','address'] to its field, or explains the miss. */
export function fieldAt(path: readonly string[]): { field: Field } | { missing: string; options: string[]; at: string } | null {
  const root = path[0] === 'email' ? emailFields : path[0] === 'ctx' ? ctxFields : null;
  if (!root) return null;
  let fields: Record<string, Field> | undefined = root, field: Field | undefined;
  for (let i = 1; i < path.length; i++) {
    const key = path[i]!;
    if (field?.type === 'record') { field = field.items; fields = field?.fields; continue; }
    if (field?.type === 'array') {
      if (/^\d+$/.test(key)) { field = field.items; fields = field?.fields; continue; }
      if (key === 'length') return { field: n('Number of items.') };
      return { missing: key, options: ['length', '[index]'], at: path.slice(0, i).join('.') };
    }
    if (field?.type === 'string') return key === 'length' ? { field: n('Number of characters.') } : { missing: key, options: ['length'], at: path.slice(0, i).join('.') };
    if (!fields || !Object.hasOwn(fields, key)) return { missing: key, options: Object.entries(fields ?? {}).filter(([, f]) => !f.renamed).map(([name]) => name), at: path.slice(0, i).join('.') };
    field = fields[key]!;
    fields = field.fields;
  }
  return field ? { field } : null;
}

/** Closest candidate by edit distance, for "did you mean" hints. */
export function closest(word: string, options: readonly string[]): string | null {
  // Hints are optional. Bound both candidate count and edit-matrix cells, including workspace names.
  if (word.length > 64 || options.length > 128) return null;
  const lower=word.toLowerCase(); let cells=8192;
  let best: string | null = null, score = Math.max(2, Math.floor(word.length / 3)) + 1;
  for (const option of options) {
    if (option.length>64 || Math.abs(option.length-word.length)>3) continue;
    if ((cells-=word.length*option.length)<0) break;
    const d = distance(lower, option.toLowerCase());
    if (d < score) { score = d; best = option; }
  }
  return best;
}
function distance(a: string, b: string) {
  if (Math.abs(a.length - b.length) > 3) return 99;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(prev[j]! + 1, next[j - 1]! + 1, prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = next;
  }
  return prev[b.length]!;
}

/** Built-in calls. Arity is [min, max]. Everything else is a compile error. */
export const builtins: Record<string, { args: [number, number]; signature: string; doc: string; action?: boolean }> = {
  block: { args: [0, 1], signature: 'block(reason?: string)', doc: 'Reject this message for this recipient. Nothing is stored or delivered.', action: true },
  drop: { args: [0, 1], signature: 'drop(reason?: string)', doc: 'Discard this message for this recipient without storing it.', action: true },
  junk: { args: [0, 1], signature: 'junk(reason?: string)', doc: 'Store it as junk: kept, but not delivered to webhooks without junk include.', action: true },
  allow: { args: [0, 0], signature: 'allow()', doc: 'Clear the junk flag. Ignored unless the sender is authenticated (email.auth.fromVerified).', action: true },
  label: { args: [1, 1], signature: 'label(name: string)', doc: 'Add a label to the stored message (up to 10).', action: true },
  'inbox.deliver': { args: [1, 1], signature: 'inbox.deliver(key: string)', doc: 'Also deliver to the inbox with this key.', action: true },
  decisions: { args: [2, 2], signature: 'decisions(email, { name: "question" })', doc: 'Ask the AI each question once per message. Returns a 0–1 score per name, or a boolean for type "boolean". Questions must be literal text.' },
  'lists.has': { args: [2, 2], signature: 'lists.has(list: string, value: string)', doc: 'True when the sender list contains the address, or "@domain" covers it.' },
  'addr.matches': { args: [2, 2], signature: 'addr.matches(address: string, pattern: string)', doc: 'Glob match on an address: "*@example.com", "billing+*@acme.io".' },
  'text.snippet': { args: [2, 2], signature: 'text.snippet(text: string, maxChars: number)', doc: 'The first maxChars characters (at most 4,096).' },
  'email.headers.get': { args: [1, 1], signature: 'email.headers.get(name: string)', doc: 'First value of a header, or null.' },
  'email.headers.getAll': { args: [1, 1], signature: 'email.headers.getAll(name: string)', doc: 'Every value of a header, in order.' },
  'email.headers.has': { args: [1, 1], signature: 'email.headers.has(name: string)', doc: 'True when the header is present.' },
};
/** Methods callable on strings. Regex literals support only .test(). */
export const stringMethods: Record<string, { args: [number, number]; signature: string }> = {
  includes: { args: [1, 1], signature: 'text.includes(part)' },
  startsWith: { args: [1, 1], signature: 'text.startsWith(prefix)' },
  endsWith: { args: [1, 1], signature: 'text.endsWith(suffix)' },
  toLowerCase: { args: [0, 0], signature: 'text.toLowerCase()' },
  toUpperCase: { args: [0, 0], signature: 'text.toUpperCase()' },
  trim: { args: [0, 0], signature: 'text.trim()' },
};

/** What each endpoint type accepts. The compiler checks literal payloads against this at save time. */
export const endpointPayloads: Record<EndpointType, { args: [number, number]; fields: string[] | null; signature: (name: string) => string; doc: string }> = {
  slack: { args: [1, 1], fields: ['text'], signature: name => `endpoints.${name}({ text })`, doc: 'Posts plain text to a Slack incoming webhook. Mentions and link previews are off.' },
  discord: { args: [1, 1], fields: ['content'], signature: name => `endpoints.${name}({ content })`, doc: 'Posts plain text to a Discord webhook. Mentions are off.' },
  webhook: { args: [0, 1], fields: null, signature: name => `endpoints.${name}(payload?)`, doc: 'Posts a signed JSON request: your payload as its body, or the message.received event without one.' },
  forward: { args: [0, 0], fields: [], signature: name => `endpoints.${name}()`, doc: 'Forwards the message (text, HTML and attachments) from the receiving address. The recipient must have confirmed.' },
};

export type RitualWorkspace = {
  endpoints: { name: string; type: EndpointType; status: string }[];
  inboxes: string[];
  lists: string[];
};
const ident = (name: string) => /^[A-Za-z_$][\w$]*$/.test(name);
export const endpointCall = (name: string) => (ident(name) ? `endpoints.${name}` : `endpoints[${JSON.stringify(name)}]`);
const union = (values: string[]) => (values.length ? values.map(v => JSON.stringify(v)).join(' | ') : 'never');

const named = new Map<Field, string>([[mailbox, 'Mailbox'], [attachment, 'Attachment']]);
function tsType(field: Field, indent: string): string {
  const nullable = field.nullable ? ' | null' : '';
  if (named.has(field)) return named.get(field)! + nullable;
  if (field.type === 'array') return `${tsType(field.items!, indent)}[]`;
  if (field.type === 'record') return `Record<string, ${tsType(field.items!, indent)}>`;
  if (field.type === 'object') return `{\n${tsFields(field.fields!, indent + '  ')}${indent}}${nullable}`;
  return field.type + nullable;
}
function tsFields(fields: Record<string, Field>, indent: string, skip: string[] = []) {
  return Object.entries(fields).filter(([name]) => !skip.includes(name)).map(([name, field]) => `${indent}/** ${field.renamed ? `@deprecated Use ${field.renamed}. ` : ''}${field.doc} */\n${indent}${name}: ${tsType(field, indent)};\n`).join('');
}

/** TypeScript declarations for editors and agents, generated from the workspace's endpoints, inboxes and lists. */
export function ritualTypings(workspace: RitualWorkspace): string {
  const endpointLines = workspace.endpoints.map(e => {
    const p = endpointPayloads[e.type];
    const param = e.type === 'slack' ? 'message: { text: string }' : e.type === 'discord' ? 'message: { content: string }' : e.type === 'webhook' ? 'payload?: Record<string, unknown>' : '';
    return `  /** ${e.type} · ${e.status}. ${p.doc} */\n  ${ident(e.name) ? e.name : JSON.stringify(e.name)}(${param}): void;\n`;
  }).join('');
  const fn = (name: string) => builtins[name]!;
  const ruleNoun = 'Rule', context = 'RuleContext';
  const result = '{ [K in keyof T]: T[K] extends { type: "boolean" } ? boolean : number }', question = 'string | { prompt: string; type?: "score" | "boolean"; threshold?: number; onError?: number | boolean | "defer" }';
  // The earlier names are declared too, deprecated, so a stored source that still calls omens(…) type-checks.
  const asks = `type Decision = ${question};\n/** ${fn('decisions').doc} */\ndeclare function decisions<T extends Record<string, Decision>>(email: Email, questions: T): ${result};\n`
      + `/** @deprecated The earlier name for Decision. */\ntype Omen = Decision;\n/** @deprecated The earlier name for decisions(). ${fn('decisions').doc} */\ndeclare function omens<T extends Record<string, Decision>>(email: Email, questions: T): ${result};\n`;
  const text = `// ${ruleNoun} declarations. ${ruleNoun}s are a deterministic subset of JavaScript: one default
// function, const bindings, if/else, ternaries, templates and the calls below. No loops,
// clock, randomness or network access. Reference: docs/${ruleNoun.toLowerCase()}s.md.

export default function route(email: Email, ctx: ${context}): void;

interface Mailbox {
${tsFields(mailbox.fields!, '  ')}}
interface Attachment {
${tsFields(attachment.fields!, '  ')}}
interface Email {
${tsFields(emailFields, '  ', ['headers'])}  /** ${emailFields.headers!.doc} */
  headers: Record<string, string[]> & {
    /** ${fn('email.headers.get').doc} */
    get(name: string): string | null;
    /** ${fn('email.headers.getAll').doc} */
    getAll(name: string): string[];
    /** ${fn('email.headers.has').doc} */
    has(name: string): boolean;
  };
}
interface ${context} {
${tsFields(ctxFields, '  ')}}

/** Endpoints configured in this workspace. Call them by name; type decides the payload. */
declare const endpoints: {
${endpointLines}};
declare const inbox: {
  /** ${fn('inbox.deliver').doc} */
  deliver(key: ${union(workspace.inboxes)}): void;
};
declare const lists: {
  /** ${fn('lists.has').doc} */
  has(list: ${union(workspace.lists)}, value: string): boolean;
};
declare const addr: {
  /** ${fn('addr.matches').doc} */
  matches(address: string, pattern: string): boolean;
};
declare const text: {
  /** ${fn('text.snippet').doc} */
  snippet(text: string, maxChars: number): string;
};
${['block', 'drop', 'junk'].map(name => `/** ${fn(name).doc} */\ndeclare function ${name}(reason?: string): void;\n`).join('')}/** ${fn('allow').doc} */
declare function allow(): void;
/** ${fn('label').doc} */
declare function label(name: string): void;
${asks}`;
  return text;
}

export type Completion = { label: string; type: 'function' | 'property' | 'variable' | 'keyword'; detail: string; info: string; apply?: string };
/** Editor completions: the same facts as the typings, flattened for CodeMirror. */
export function ritualCompletions(workspace: RitualWorkspace): Completion[] {
  const out: Completion[] = [];
  const walk = (prefix: string, fields: Record<string, Field>) => {
    for (const [name, field] of Object.entries(fields)) {
      if (field.renamed) continue;
      const label = `${prefix}.${name}`;
      out.push({ label, type: 'property', detail: field.type === 'object' ? 'object' : tsType(field, '').replace(/\s+/g, ' '), info: field.doc });
      if (field.type === 'object') walk(label, field.fields!);
      if (field.type === 'array' && field.items?.type === 'object') walk(`${label}[0]`, field.items.fields!);
    }
  };
  walk('email', emailFields);
  walk('ctx', ctxFields);
  for (const [name, fn] of Object.entries(builtins)) out.push({ label: name, type: 'function', detail: fn.signature, info: fn.doc, apply: fn.signature.replace(/\(.*$/, '(') });
  for (const e of workspace.endpoints) {
    const p = endpointPayloads[e.type];
    out.push({ label: endpointCall(e.name), type: 'function', detail: `${e.type} · ${e.status}`, info: `${p.signature(e.name)} — ${p.doc}`, apply: `${endpointCall(e.name)}(${e.type === 'slack' ? '{ text: `` }' : e.type === 'discord' ? '{ content: `` }' : ''})` });
  }
  for (const key of workspace.inboxes) out.push({ label: `inbox.deliver(${JSON.stringify(key)})`, type: 'function', detail: 'inbox', info: `Deliver to the inbox ${key}.` });
  for (const name of workspace.lists) out.push({ label: `lists.has(${JSON.stringify(name)}, email.from.address)`, type: 'function', detail: 'sender list', info: `True when ${name} contains the sender.` });
  return out;
}

export type RitualTemplate = { id: string; name: string; description: string; needs?: EndpointType; source: (endpoint?: string) => string };
/** The shared preset keeps its original script unless incomplete checks are treated as failures for both sources. */
const JUNK_DMARC = 'if (email.auth.dmarc === "fail") junk("DMARC failed")\nelse if (email.auth.dmarc === "processing_failed") junk("DMARC not evaluated")';
const JUNK_DMARC_EARLIER = 'if (email.auth.dmarc === "fail") junk("DMARC failed")';
const allReceiving = NOT_EVALUATED_FORWARDS === 'all';
const dmarcPreset = allReceiving ? JUNK_DMARC : JUNK_DMARC_EARLIER;
const wrap = (body: string) => `export default function route(email, ctx) {\n${body.trim().split('\n').map(line => (line ? '  ' + line : line)).join('\n')}\n}\n`;
/** Starting points. Each one compiles; endpoint templates take the name of an endpoint of the right type. */
export const ritualTemplates: RitualTemplate[] = [
  {
    id: 'slack-summary', name: 'Post to Slack', needs: 'slack',
    description: 'Post the sender and subject of authenticated mail to a Slack channel.',
    source: (name = 'support') => wrap(`
if (!email.auth.fromVerified) return
${endpointCall(name)}({ text: \`New mail from \${email.from.address}: \${email.subject}\` })`),
  },
  {
    id: 'discord-alert', name: 'Alert on Discord', needs: 'discord',
    description: 'Post urgent-looking subjects to a Discord channel.',
    source: (name = 'alerts') => wrap(`
if (/urgent|outage|down/i.test(email.subject)) {
  ${endpointCall(name)}({ content: \`\${email.from.address}: \${email.subject}\` })
}`),
  },
  {
    id: 'json-webhook', name: 'Send JSON to a webhook', needs: 'webhook',
    description: 'Reshape the message into the record your service expects.',
    source: (name = 'crm') => wrap(`
${endpointCall(name)}({
  sender: email.from.address,
  verified: email.auth.fromVerified,
  subject: email.subject,
  preview: text.snippet(email.visibleText, 280),
  recipient: ctx.recipient,
})`),
  },
  {
    id: 'forward-team', name: 'Forward to a team address', needs: 'forward',
    description: 'Forward authenticated, non-bulk mail to a confirmed address.',
    source: (name = 'team') => wrap(`
if (email.auth.fromVerified && !email.flags.bulk) ${endpointCall(name)}()`),
  },
  {
    id: 'junk-newsletters', name: 'Junk newsletters',
    description: 'Store bulk mail with List-Unsubscribe as junk.',
    source: () => wrap(`
if (email.headers.has("list-unsubscribe") || email.flags.bulk) junk("newsletter")`),
  },
  {
    id: 'refund-decision', name: 'Label refund requests',
    description: `Ask ${productName}’s AI whether the sender wants a refund, then label it. Needs AI decisions turned on for the domain.`,
    source: () => wrap(`
const result = decisions(email, { refund: "Is the sender asking for a refund?" })
if (result.refund >= 0.7) label("refund")`),
  },
  {
    id: 'block-domain', name: 'Block a domain',
    description: 'Reject everything from one sending domain.',
    source: () => wrap(`
if (email.from.domain === "spam.example") block("blocked domain")`),
  },
  {
    id: 'vip-allow-list', name: 'Always accept VIP senders',
    description: 'Clear junk for authenticated senders on the vip list and label them.',
    source: () => wrap(`
if (lists.has("vip", email.from.address)) {
  allow()
  label("vip")
}`),
  },
  {
    id: 'junk-failed-dmarc', name: 'Junk failed DMARC',
    description: allReceiving ? 'Store mail whose From domain failed DMARC, or wasn’t evaluated for it, as junk.' : 'Store mail whose From domain failed DMARC as junk.',
    source: () => wrap(dmarcPreset),
  },
];

/** Rules that run on one address: up to this many, in order. */
export const RITUALS_PER_ADDRESS = 10;

// ---------------------------------------------------------------- recipes
// A recipe is a ready-made rule: a sentence with one or two blanks, compiled to an ordinary rule script. The rule
// keeps { recipe: { id, params } } beside its source for as long as the source is what the recipe writes (recipeWrote),
// so the dashboard can show the sentence and reopen the form; editing the source by hand makes it the workspace's own
// script.

export type RecipeGroup = 'notify' | 'pass' | 'junk' | 'ai';
export const recipeGroups: { id: RecipeGroup; title: string }[] = [
  { id: 'notify', title: 'Tell your team' },
  { id: 'pass', title: 'Pass it on' },
  { id: 'junk', title: 'Keep out junk' },
  { id: 'ai', title: 'Sort with AI' },
];
/** slack, discord, chat (either), forward and webhook name an endpoint; meaning is what the AI looks for; label is one
 *  label; senders is a list of addresses and @domains. The two-way rules (split, split-by-meaning) add test (what is
 *  checked: always, from, subject, text or attachment), words (what it looks for: words, or senders for from) and
 *  destination (inbox:<key>, an endpoint name, store or drop). */
export type RecipeFieldType = 'slack' | 'discord' | 'chat' | 'forward' | 'webhook' | 'meaning' | 'label' | 'senders' | 'test' | 'words' | 'destination';
/** optional: may be left out (words for always and attachment, otherwise for always). */
export type RecipeField = { name: string; type: RecipeFieldType; label: string; placeholder?: string; hint?: string; optional?: boolean };
export type RecipeParams = Record<string, string | string[]>;
/** Where a recipe's attachment goes on an address: keep-out recipes first, then allow-lists, then the rest, and every
 *  recipe before the address's own scripts, so a script's "stop the rest" never silences a recipe. */
export type RecipeStage = 0 | 1 | 2;
export type RitualRecipe = {
  id: string; group: RecipeGroup; name: string; description: string;
  /** What it does, with {field} where each parameter goes. */
  sentence: string;
  fields: RecipeField[];
  /** Asks the AI about each email (a decision, free). */
  decisions: boolean;
  stage: RecipeStage;
  /** false: not in listRuleRecipes (the dashboard's two-way rules, built by its address builder); createRuleFromRecipe takes it. */
  listed?: false;
  source: (params: Record<string, string>, lists: Record<string, string[]>, kind: (endpoint: string) => EndpointType | undefined) => string;
};
const chatPost = (name: string, kind: EndpointType | undefined, message: string) => `${endpointCall(name)}({ ${kind === 'discord' ? 'content' : 'text'}: \`${message}\` })`;
const SENDER = '`${email.from.address}: ${email.subject}`'.slice(1, -1);
/** One condition per sender: an address, or @domain for everyone at that domain. */
const fromAny = (senders: string[]) => senders.map(s => s.startsWith('@') ? `email.from.domain === ${JSON.stringify(s.slice(1))}` : `email.from.address === ${JSON.stringify(s)}`).join(' || ');
const question = (meaning: string) => `Does this email look like ${meaning}?`;
const askAi = (meaning: string) => `const asks = decisions(email, { match: ${JSON.stringify(question(meaning))} })`;

// ---------------------------------------------------------------- two-way rules
// "If <test>, send to <then>; otherwise to <otherwise>": what the dashboard's address builder draws as a fork. The
// address they run on stores its mail without an inbox (its route is []), so each side gets exactly its destination:
// an inbox through inbox.deliver, a Slack, Discord, webhook or forward endpoint (not for junk), kept (store) or dropped.
export const splitTests = ['always', 'from', 'subject', 'text', 'attachment'] as const;
const deliverTo = (destination: string, kind: (endpoint: string) => EndpointType | undefined) => {
  if (destination === 'store') return 'return';
  if (destination === 'drop') return 'drop("sorted out")';
  if (destination.startsWith('inbox:')) return `inbox.deliver(${JSON.stringify(destination.slice(6))})`;
  const type = kind(destination);
  return `if (!ctx.junk) ${type === 'slack' || type === 'discord' ? chatPost(destination, type, SENDER) : `${endpointCall(destination)}()`}`;
};
const mentions = (field: string, words: string[]) => words.map(w => `${field}.toLowerCase().includes(${JSON.stringify(w)})`).join(' || ');
const splitCondition = (test: string, words: string[]) =>
  test === 'from' ? fromAny(words)
  : test === 'subject' ? mentions('email.subject', words)
  : test === 'text' ? `${mentions('email.subject', words)} || ${mentions('email.visibleText', words)}`
  : 'email.attachments.length > 0';
const fork = (condition: string, then: string, otherwise: string) => wrap(`if (${condition}) {\n  ${then}\n} else {\n  ${otherwise}\n}`);
const sides = [{ name: 'then', type: 'destination' as const, label: 'Send to' }, { name: 'otherwise', type: 'destination' as const, label: 'Otherwise', optional: true }];
export const splitRecipes: RitualRecipe[] = [
  {
    id: 'split', group: 'pass', name: 'Send mail two ways', stage: 2, decisions: false, listed: false,
    description: 'Mail that matches goes one way, the rest another.',
    sentence: 'If {test} {value}, send to {then}; otherwise to {otherwise}',
    fields: [{ name: 'test', type: 'test', label: 'If' }, { name: 'value', type: 'words', label: 'Mentions', optional: true }, ...sides],
    source: (p, l, kind) => p.test === 'always' ? wrap(deliverTo(p.then!, kind))
      : fork(splitCondition(p.test!, l.value ?? []), deliverTo(p.then!, kind), deliverTo(p.otherwise!, kind)),
  },
  {
    id: 'split-by-meaning', group: 'ai', name: 'Send mail two ways by meaning', stage: 2, decisions: true, listed: false,
    description: `${productName}’s AI reads each email: what matches goes one way, the rest another.`,
    sentence: 'If it looks like {meaning}, send to {then}; otherwise to {otherwise}',
    fields: [{ name: 'meaning', type: 'meaning', label: 'Looks like', placeholder: 'a refund request' }, ...sides.map(f => ({ ...f, optional: undefined }))],
    source: (p, _l, kind) => wrap(`${askAi(p.meaning!)}\nif (asks.match >= 0.7) {\n  ${deliverTo(p.then!, kind)}\n} else {\n  ${deliverTo(p.otherwise!, kind)}\n}`),
  },
];

export const ritualRecipes: RitualRecipe[] = [
  {
    id: 'slack', group: 'notify', name: 'Post to Slack', stage: 2, decisions: false,
    description: 'Each new email’s sender and subject, posted to a Slack channel.',
    sentence: 'Post new mail to {channel} in Slack',
    fields: [{ name: 'channel', type: 'slack', label: 'Slack channel' }],
    source: (p, _l, kind) => wrap(`if (ctx.junk) return\n${chatPost(p.channel!, kind(p.channel!), SENDER)}`),
  },
  {
    id: 'discord', group: 'notify', name: 'Post to Discord', stage: 2, decisions: false,
    description: 'Each new email’s sender and subject, posted to a Discord channel.',
    sentence: 'Post new mail to {channel} in Discord',
    fields: [{ name: 'channel', type: 'discord', label: 'Discord channel' }],
    source: (p, _l, kind) => wrap(`if (ctx.junk) return\n${chatPost(p.channel!, kind(p.channel!), SENDER)}`),
  },
  {
    id: 'forward', group: 'pass', name: 'Forward', stage: 2, decisions: false,
    description: 'Each new email, forwarded to a person or team once they agree.',
    sentence: 'Forward new mail to {to}',
    fields: [{ name: 'to', type: 'forward', label: 'Forward to' }],
    source: p => wrap(`if (ctx.junk) return\n${endpointCall(p.to!)}()`),
  },
  {
    id: 'webhook', group: 'pass', name: 'Send to your app', stage: 2, decisions: false,
    description: 'Each new email as signed JSON, posted to your URL.',
    sentence: 'Send new mail to {app}',
    fields: [{ name: 'app', type: 'webhook', label: 'Webhook' }],
    source: p => wrap(`if (ctx.junk) return\n${endpointCall(p.app!)}()`),
  },
  {
    id: 'junk-newsletters', group: 'junk', name: 'Junk newsletters', stage: 0, decisions: false,
    description: 'Newsletters and list mail are kept as junk and sent nowhere.',
    sentence: 'Junk newsletters',
    fields: [],
    source: () => wrap(`if (email.headers.has("list-unsubscribe") || email.flags.bulk) junk("newsletter")`),
  },
  {
    id: 'block-senders', group: 'junk', name: 'Block senders', stage: 0, decisions: false,
    description: 'Mail from these addresses or domains is rejected.',
    sentence: 'Block mail from {senders}',
    fields: [{ name: 'senders', type: 'senders', label: 'Senders', placeholder: 'ceo@example.com, @spam.example', hint: 'Addresses, or @domain for everyone at a domain.' }],
    source: (_p, l) => wrap(`if (${fromAny(l.senders!)}) block("blocked sender")`),
  },
  {
    id: 'allow-senders', group: 'junk', name: 'Always let VIPs in', stage: 1, decisions: false,
    description: 'Never junk these senders, once SPF or DKIM proves it’s them.',
    sentence: 'Never junk mail from {senders}',
    fields: [{ name: 'senders', type: 'senders', label: 'Senders', placeholder: 'ceo@example.com, @partner.example', hint: 'Addresses, or @domain for everyone at a domain.' }],
    source: (_p, l) => wrap(`if (${fromAny(l.senders!)}) {\n  allow()\n  label("vip")\n}`),
  },
  {
    id: 'junk-failed-dmarc', group: 'junk', name: 'Junk failed DMARC', stage: 0, decisions: false,
    description: allReceiving ? 'Mail that fakes its sender’s domain, or whose DMARC wasn’t evaluated, is kept as junk.' : 'Mail that fakes its sender’s domain is kept as junk.',
    sentence: 'Junk mail that fails DMARC',
    fields: [],
    source: () => wrap(dmarcPreset),
  },
  {
    id: 'label-by-meaning', group: 'ai', name: 'Label by meaning', stage: 2, decisions: true,
    description: `${productName}’s AI reads each email and labels the ones that match.`,
    sentence: 'Label mail that looks like {meaning} as {label}',
    fields: [{ name: 'meaning', type: 'meaning', label: 'Looks like', placeholder: 'a refund request' }, { name: 'label', type: 'label', label: 'Label', placeholder: 'refund' }],
    source: p => wrap(`${askAi(p.meaning!)}\nif (asks.match >= 0.7) label(${JSON.stringify(p.label)})`),
  },
  {
    id: 'alert-by-meaning', group: 'ai', name: 'Alert by meaning', stage: 2, decisions: true,
    description: `${productName}’s AI reads each email and posts the ones that match.`,
    sentence: 'Post mail that looks like {meaning} to {channel}',
    fields: [{ name: 'meaning', type: 'meaning', label: 'Looks like', placeholder: 'an outage report' }, { name: 'channel', type: 'chat', label: 'Slack or Discord channel' }],
    source: (p, _l, kind) => wrap(`if (ctx.junk) return\n${askAi(p.meaning!)}\nif (asks.match >= 0.7) ${chatPost(p.channel!, kind(p.channel!), SENDER)}`),
  },
  ...splitRecipes,
];

const ENDPOINT_FIELD: Partial<Record<RecipeFieldType, { types: EndpointType[]; noun: string }>> = {
  slack: { types: ['slack'], noun: 'Slack endpoint' }, discord: { types: ['discord'], noun: 'Discord endpoint' }, chat: { types: ['slack', 'discord'], noun: 'Slack or Discord endpoint' },
  forward: { types: ['forward'], noun: 'forward' }, webhook: { types: ['webhook'], noun: 'webhook endpoint' },
};
const SENDER_ENTRY = /^(?:[^\s@"\\]{1,64})?@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
export type BuiltRecipe = { ok: true; recipe: RitualRecipe; params: RecipeParams; source: string } | { ok: false; field: string; message: string };
/** Whether a stored source is what a recipe writes. AI recipes wrote omens(…), the earlier name of decisions(…), until
 *  the rename, and Junk failed DMARC junked a failure only until it junked a verdict that wasn't evaluated too; a rule
 *  saved then keeps its recipe (and its script, which is the workspace's: it isn't rewritten). */
const EARLIER: [now: string, then: string][] = [['const asks = decisions(', 'const asks = omens('], [JUNK_DMARC.split('\n').join('\n  '), JUNK_DMARC_EARLIER]];
export const recipeWrote = (built: { source: string }, source: string) =>
  source === built.source || EARLIER.some(([now, then]) => built.source.includes(now) && source === built.source.replace(now, then));
/**
 * Checks a recipe's parameters and writes its script. `kind` says what type an endpoint name has in this workspace
 * (undefined when there is none). Parameters come back normalized: trimmed, lowercased where it matters, deduplicated.
 */
export function buildRecipe(id: string, params: RecipeParams, kind: (endpoint: string) => EndpointType | undefined): BuiltRecipe {
  const recipe = ritualRecipes.find(r => r.id === id);
  if (!recipe) return { ok: false, field: 'recipe', message: `No recipe ${id}. listRuleRecipes lists them.` };
  const extra = Object.keys(params).find(name => !recipe.fields.some(f => f.name === name));
  if (extra) return { ok: false, field: `params.${extra}`, message: `${recipe.name} has no field ${extra}.` };
  const text: Record<string, string> = {}, lists: Record<string, string[]> = {}, out: RecipeParams = {};
  const test = typeof params.test === 'string' ? params.test.trim().toLowerCase() : '';
  for (const field of recipe.fields) {
    const raw = params[field.name], at = `params.${field.name}`;
    if (field.type === 'test') {
      if (!(splitTests as readonly string[]).includes(test)) return { ok: false, field: at, message: `Choose what to check: ${splitTests.join(', ')}.` };
      text[field.name] = out[field.name] = test;
      continue;
    }
    if (field.type === 'words') {
      // always and attachment check nothing in the message's words; from takes senders, subject and text words.
      if (test === 'always' || test === 'attachment') {
        if (raw !== undefined && (Array.isArray(raw) ? raw.length : String(raw).trim())) return { ok: false, field: at, message: `${test === 'always' ? 'Sending everything one way' : 'Has an attachment'} takes no words.` };
        continue;
      }
      const entries = [...new Set((Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(test === 'from' ? /[\s,;]+/ : /[,;\n]+/) : []).map(s => s.trim().toLowerCase()).filter(Boolean))];
      if (!entries.length) return { ok: false, field: at, message: test === 'from' ? 'Add at least one address or @domain.' : 'Add at least one word to look for.' };
      if (entries.length > 20) return { ok: false, field: at, message: 'List at most 20.' };
      const bad = test === 'from' ? entries.find(s => !SENDER_ENTRY.test(s)) : entries.find(s => s.length > 80);
      if (bad) return { ok: false, field: at, message: test === 'from' ? `${bad} isn’t an address or @domain.` : 'Keep each word or phrase under 80 characters.' };
      lists[field.name] = out[field.name] = entries;
      continue;
    }
    if (field.type === 'destination') {
      const value = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
      // One way only (always) has no otherwise.
      if (field.optional && test === 'always') {
        if (value) return { ok: false, field: at, message: 'Sending everything one way has no otherwise.' };
        continue;
      }
      if (!value) return { ok: false, field: at, message: 'Choose where it goes.' };
      if (value === 'store' || value === 'drop') { text[field.name] = out[field.name] = value; continue; }
      if (value.startsWith('inbox:')) {
        if (!/^inbox:[a-z0-9][a-z0-9_-]{0,63}$/.test(value)) return { ok: false, field: at, message: 'Name the inbox by its key, like inbox:support.' };
        text[field.name] = out[field.name] = value;
        continue;
      }
      if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(value) || !kind(value)) return { ok: false, field: at, message: `No inbox key or endpoint named ${value}. Use inbox:<key>, an endpoint name, store or drop.` };
      text[field.name] = out[field.name] = value;
      continue;
    }
    if (field.type === 'senders') {
      const entries = [...new Set((Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(/[\s,;]+/) : []).map(s => s.trim().toLowerCase()).filter(Boolean))];
      if (!entries.length) return { ok: false, field: at, message: 'Add at least one address or @domain.' };
      if (entries.length > 100) return { ok: false, field: at, message: 'List at most 100 senders.' };
      const bad = entries.find(s => !SENDER_ENTRY.test(s));
      if (bad) return { ok: false, field: at, message: `${bad} isn’t an address or @domain.` };
      lists[field.name] = out[field.name] = entries;
      continue;
    }
    const value = typeof raw === 'string' ? raw.trim() : '';
    if (!value) return { ok: false, field: at, message: `Fill in ${field.label.toLowerCase()}.` };
    const endpoint = ENDPOINT_FIELD[field.type];
    if (endpoint) {
      const found = /^[a-z0-9][a-z0-9-]{0,62}$/.test(value) ? kind(value) : undefined;
      if (!found || !endpoint.types.includes(found)) return { ok: false, field: at, message: `No ${endpoint.noun} named ${value}.` };
      text[field.name] = out[field.name] = value;
    } else if (field.type === 'label') {
      const label = value.toLowerCase();
      if (!/^[a-z0-9][a-z0-9:_-]{0,63}$/.test(label)) return { ok: false, field: at, message: 'Use letters, digits, :, - and _ (up to 64), like refund.' };
      text[field.name] = out[field.name] = label;
    } else {
      // It completes "Does this email look like …?": no closing punctuation, and a capital only where it is an acronym.
      const meaning = value.replace(/\s+/g, ' ').replace(/[.?!]+$/, '').replace(/^[A-Z](?=[a-z\s])/, c => c.toLowerCase());
      if (meaning.length < 3 || meaning.length > 120) return { ok: false, field: at, message: 'Describe it in 3 to 120 characters, like a refund request.' };
      text[field.name] = out[field.name] = meaning;
    }
  }
  return { ok: true, recipe, params: out, source: recipe.source(text, lists, kind) };
}
