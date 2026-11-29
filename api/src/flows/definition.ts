import { z } from 'zod';
import { mailAddress } from '../sending/outbound-content.js';
import { FLOW_EVENT_NAME, FLOW_LIMITS, FLOW_TAG } from './limits.js';

/**
 * A flow definition, schema version 1: exactly what this release runs. One trigger (an app event), a straight path of
 * send, wait and exit steps, a tag that skips one email. The schema is the validator's and the published JSON Schema's
 * single source, so the two cannot drift; checkDefinition adds the graph and limit checks a schema cannot express.
 */
// email is never a variable: the renderer always supplies the person's address under that name.
// __proto__ is refused too (preScan names it), so the published JSON Schema and the validator agree on it.
const STEP_KEY = /^[A-Za-z][A-Za-z0-9_]{0,47}$/, VARIABLE = /^(?!email$|__proto__$)[a-zA-Z_][a-zA-Z0-9_]*$/, DURATION = /^P(?:[1-9][0-9]*D|T[1-9][0-9]*[HM])$/;
const REF = /^(?:(?:contact|event)\.properties\.[A-Za-z][A-Za-z0-9_]{0,79}|contact\.email|contact\.name)$/;
const REF_MESSAGE = 'Use contact.email, contact.name, contact.properties.<key> or event.properties.<key>.';
type Raw = Record<string, unknown>;
const plain = (value: unknown): value is Raw => typeof value === 'object' && value !== null && !Array.isArray(value);
const StepKey = z.string().regex(STEP_KEY, 'Step names start with a letter and use only letters, digits and _, at most 48 characters.');
const Scalar = z.union([z.string().max(2000), z.number(), z.boolean()], { error: 'Use text (at most 2,000 characters), a number, or true or false.' });
const Binding = z.union([
  z.strictObject({ literal: Scalar }),
  z.strictObject({ ref: z.string().regex(REF, REF_MESSAGE), fallback: Scalar }),
]);
/** A send step sets at most this many variables: a template uses a handful, and the bound keeps a hostile step's answer small. */
export const FLOW_VARIABLES = 50;
// The count is checked before any entry is parsed, so a step with thousands of variables is one complaint, not thousands.
const Variables = z.unknown().refine(value => !plain(value) || Object.keys(value).length <= FLOW_VARIABLES, { message: `A send step sets at most ${FLOW_VARIABLES} variables. Remove some, or bind fewer placeholders.`, abort: true })
  .pipe(z.record(z.string().regex(VARIABLE, 'Variable names start with a letter or _ and use only letters, digits and _.'), Binding)).meta({ maxProperties: FLOW_VARIABLES });
const SendStep = z.strictObject({
  type: z.literal('send'), kind: z.literal('marketing'),
  template: z.strictObject({ id: z.string().min(1).max(120), revision: z.int().min(1).max(2_147_483_647) }),
  variables: Variables,
  skipIf: z.strictObject({ tag: z.string().regex(FLOW_TAG, 'Tags are lower-case letters, digits, _ and -, at most 48 characters.') }).optional(),
  topicId: z.string().min(1).max(120).optional(),
  next: StepKey,
});
const WaitStep = z.strictObject({ type: z.literal('wait'), duration: z.string().max(24).regex(DURATION, 'Use a duration such as P2D (days), PT6H (hours) or PT30M (minutes).'), next: StepKey });
const ExitStep = z.strictObject({ type: z.literal('exit'), reason: z.literal('completed') });
const FlowStep = z.discriminatedUnion('type', [SendStep, WaitStep, ExitStep]);
export const FlowDefinitionSchema = z.strictObject({
  schemaVersion: z.literal(1),
  // A name of only spaces is no name (the flow would be stored as Untitled flow): the pattern alone refuses it and an empty one, once.
  name: z.string().max(120).regex(/\S/, 'Give the flow a name.'),
  from: mailAddress(),
  trigger: z.strictObject({ type: z.literal('event'), name: z.string().max(80).regex(FLOW_EVENT_NAME, 'Event names are dotted lower-case words, such as user.signed_up.') }),
  reentry: z.literal('once'),
  caps: z.strictObject({ perContact24h: z.int().min(1).max(3), perFlow24h: z.int().min(1).max(30) }),
  start: StepKey,
  steps: z.record(StepKey, FlowStep).meta({ minProperties: 1, maxProperties: FLOW_LIMITS.steps }),
});
export type FlowDefinition = z.infer<typeof FlowDefinitionSchema>;
export type FlowStep = z.infer<typeof FlowStep>;
export type FlowSendStep = z.infer<typeof SendStep>;
export type FlowWaitStep = z.infer<typeof WaitStep>;
export type FlowScalar = z.infer<typeof Scalar>;
export type FlowBinding = z.infer<typeof Binding>;
export type FlowIssue = { pointer: string; node?: string; code: string; message: string; hint?: string };

let schemaCache: Record<string, unknown> | undefined;
/** The JSON Schema (2020-12) of exactly what checkDefinition's schema accepts, as getFlowSchema publishes it. */
export function flowJsonSchema(): Record<string, unknown> {
  if (!schemaCache) {
    const schema = z.toJSONSchema(FlowDefinitionSchema, { target: 'draft-2020-12' }) as Record<string, any>;
    // The address pattern is case-insensitive, which a JSON Schema pattern cannot say: publish the format and length instead.
    schema.properties.from = { type: 'string', format: 'email', maxLength: 254 };
    schemaCache = schema;
  }
  return structuredClone(schemaCache);
}

/** The welcome flow: three emails two and three days apart, the second skipped for a person tagged upgraded. */
export function flowExample(): FlowDefinition {
  return {
    schemaVersion: 1, name: 'Welcome to Acme', from: 'team@example.com',
    trigger: { type: 'event', name: 'user.signed_up' },
    reentry: 'once', caps: { perContact24h: 1, perFlow24h: 30 },
    start: 'welcome',
    steps: {
      welcome: { type: 'send', kind: 'marketing', template: { id: 'tpl_welcome', revision: 2 }, variables: { firstName: { ref: 'contact.properties.firstName', fallback: 'there' } }, next: 'waitTwo' },
      waitTwo: { type: 'wait', duration: 'P2D', next: 'upgrade' },
      upgrade: { type: 'send', kind: 'marketing', template: { id: 'tpl_upgrade', revision: 1 }, variables: {}, skipIf: { tag: 'upgraded' }, next: 'waitThree' },
      waitThree: { type: 'wait', duration: 'P3D', next: 'tip' },
      tip: { type: 'send', kind: 'marketing', template: { id: 'tpl_tip', revision: 4 }, variables: {}, next: 'done' },
      done: { type: 'exit', reason: 'completed' },
    },
  };
}

/** A wait's length in milliseconds. Only for a duration the schema accepted. */
export function durationMs(duration: string): number {
  const match = /^P(?:([1-9][0-9]*)D|T([1-9][0-9]*)([HM]))$/.exec(duration);
  if (!match) throw new Error(`Not a flow duration: ${duration}`);
  return match[1] ? Number(match[1]) * 86_400_000 : Number(match[2]) * (match[3] === 'H' ? 3_600_000 : 60_000);
}
/** The send steps a person meets, in order from start. A checked definition is one path, so this is every send on it. */
export function sendSteps(def: FlowDefinition): { node: string; step: FlowSendStep }[] {
  const sends: { node: string; step: FlowSendStep }[] = [], seen = new Set<string>();
  for (let node = def.start; Object.hasOwn(def.steps, node) && !seen.has(node);) {
    seen.add(node); const step = def.steps[node]!;
    if (step.type === 'exit') break;
    if (step.type === 'send') sends.push({ node, step });
    node = step.next;
  }
  return sends;
}
/** At most this many emails reach one person in one run (a skipped step sends nothing, so this is an upper bound). */
export function estimatedMaxSends(def: FlowDefinition): number { return sendSteps(def).length; }

// Issues past this many add nothing an author can act on, and keep a hostile definition's answer small. The schema's
// complaints are capped before they are filtered, so their number never sets the work.
const MAX_ISSUES = 100, SCHEMA_ISSUES = 1_000;
const pointerOf = (path: readonly PropertyKey[]) => path.map(part => '/' + String(part).replaceAll('~', '~0').replaceAll('/', '~1')).join('');
const nodeOf = (path: readonly PropertyKey[]) => path[0] === 'steps' && path.length > 1 ? String(path[1]) : undefined;
const issue = (path: readonly PropertyKey[], code: string, message: string, hint?: string): FlowIssue => {
  const node = nodeOf(path);
  return { pointer: pointerOf(path), ...node === undefined ? {} : { node }, code, message, ...hint ? { hint } : {} };
};
const utf8 = new TextEncoder();
/** JSON.stringify's UTF-8 length, counted without recursion and given up once past limit (a definition is bounded before anything else reads it). */
function jsonBytes(value: unknown, limit: number): number {
  let bytes = 0; const stack: unknown[] = [value];
  while (stack.length && bytes <= limit) {
    const item = stack.pop();
    if (typeof item === 'string') bytes += utf8.encode(JSON.stringify(item)).byteLength;
    else if (typeof item === 'number' || typeof item === 'boolean' || typeof item === 'bigint' || item === null) bytes += String(item).length;
    else if (Array.isArray(item)) { bytes += 1 + Math.max(item.length, 1); for (let i = 0; i < item.length && bytes <= limit; i++) stack.push(item[i]); }
    else if (typeof item === 'object') { const keys = Object.keys(item); bytes += 1 + Math.max(keys.length, 1); for (const key of keys) { if (bytes > limit) break; bytes += utf8.encode(JSON.stringify(key)).byteLength + 1; stack.push((item as Raw)[key]); } }
  }
  return bytes;
}

const later = (path: PropertyKey[], what: string, hint: string, fix = 'Remove it.') => issue(path, 'UNSUPPORTED_IN_THIS_RELEASE', `${what} is not available in this release. ${fix}`, hint);
const LATER_TRIGGERS = new Set(['tagAdded', 'listJoined', 'dateAttribute']);
const LATER_STEPS: Record<string, string> = {
  branch: 'To leave out one email, use skipIf {"tag": "<tag>"} on that send step.',
  webhook: 'Flows only send email in this release.',
  addTag: 'Change tags from your app with identifyContact.', removeTag: 'Change tags from your app with identifyContact.',
  setAttribute: 'Change properties from your app with identifyContact.', update: 'Change tags and properties from your app with identifyContact.',
};
const LATER_PREDICATES = new Set(['listId', 'attribute', 'eventProperty', 'pastEvent', 'all', 'any', 'not']);
/**
 * The problems a schema message would only half explain, found on the raw input at fixed depth: features of a later
 * release, a reference without a fallback, caps out of range, and keys the schema would silently drop. Each one covers
 * its pointer, so the schema's own complaint about the same place is not repeated.
 */
function preScan(raw: Raw): { issues: FlowIssue[]; covered: string[] } {
  const issues: FlowIssue[] = [], covered: string[] = [];
  const add = (found: FlowIssue, ...cover: PropertyKey[][]) => { issues.push(found); covered.push(found.pointer, ...cover.map(pointerOf)); };
  for (const [key, what] of [['goal', 'A goal'], ['exitWhen', 'exitWhen'], ['cooldown', 'A cooldown']] as const) if (Object.hasOwn(raw, key)) add(later([key], what, 'A person goes through a flow once and leaves at its exit step.'));
  if (raw.reentry === 'afterExit') add(later(['reentry'], 'Entering again after an exit', 'A person goes through a flow once.', 'Set reentry to "once".'));
  const trigger = raw.trigger;
  if (plain(trigger)) {
    if (typeof trigger.type === 'string' && LATER_TRIGGERS.has(trigger.type)) add(later(['trigger', 'type'], `A ${trigger.type} trigger`, 'Send an app event when it happens, and start the flow on that event.', 'Use {"type": "event", "name": "<event>"}.'), ['trigger']);
    if (Object.hasOwn(trigger, 'where')) add(later(['trigger', 'where'], 'A trigger condition', 'Every event with this name starts the flow; send the event only when it should.'));
  }
  const caps = raw.caps;
  if (plain(caps)) for (const [key, most, why] of [['perContact24h', 3, 'a person gets at most 3 emails from a flow in 24 hours'], ['perFlow24h', 30, 'a flow sends at most 30 emails in 24 hours during the pilot']] as const) {
    const value = caps[key];
    if (Number.isInteger(value) && ((value as number) < 1 || (value as number) > most)) add(issue(['caps', key], 'CAPS_OUT_OF_RANGE', `Set ${key} from 1 to ${most}: ${why}.`));
  }
  const reserved = (path: PropertyKey[]) => add(issue(path, 'SCHEMA_INVALID', 'Rename __proto__: the name is reserved.'));
  const steps = raw.steps;
  if (!plain(steps)) return { issues, covered };
  if (Object.hasOwn(steps, '__proto__')) reserved(['steps', '__proto__']);
  for (const node of Object.keys(steps)) {
    const step = steps[node];
    if (!plain(step)) continue;
    const type = step.type;
    if (typeof type === 'string' && Object.hasOwn(LATER_STEPS, type)) { add(later(['steps', node], `A ${type} step`, LATER_STEPS[type]!)); continue; }
    if (type === 'wait' && Object.hasOwn(step, 'window')) add(later(['steps', node, 'window'], 'A wait for a time window', 'Durations are P<n>D, PT<n>H or PT<n>M.', 'Use a duration such as P2D instead.'), ...Object.hasOwn(step, 'duration') ? [] : [['steps', node, 'duration']]);
    if (type !== 'send') continue;
    if (step.kind === 'transactional') add(later(['steps', node, 'kind'], 'A transactional step', 'Flow emails are marketing mail and go only to people who opted in.', 'Set kind to "marketing".'));
    if (plain(step.skipIf) && Object.keys(step.skipIf).some(key => LATER_PREDICATES.has(key))) add(later(['steps', node, 'skipIf'], 'This condition', 'The email is skipped when the person has the tag.', 'Use skipIf {"tag": "<tag>"}.'));
    const variables = step.variables;
    if (!plain(variables)) continue;
    if (Object.hasOwn(variables, '__proto__')) reserved(['steps', node, 'variables', '__proto__']);
    if (Object.hasOwn(variables, 'email')) add(issue(['steps', node, 'variables', 'email'], 'SCHEMA_INVALID', "Remove email: every email already has the person's address as {{email}}."));
    // Too many variables is the schema's one complaint; a note on each of them would bury it.
    const names = Object.keys(variables);
    if (names.length > FLOW_VARIABLES) continue;
    for (const name of names) {
      const binding = variables[name];
      if (!plain(binding) || !Object.hasOwn(binding, 'ref') || Object.hasOwn(binding, 'fallback')) continue;
      // The missing fallback covers the whole binding, so a bad ref beside it is named here or it would go unsaid.
      add(issue(['steps', node, 'variables', name, 'fallback'], 'FALLBACK_REQUIRED', `Add a fallback for ${name}: it is used when ${typeof binding.ref === 'string' ? binding.ref : 'the value it refers to'} is missing.`, 'For example {"ref": "contact.properties.firstName", "fallback": "there"}.'), ['steps', node, 'variables', name]);
      if (typeof binding.ref !== 'string' || !REF.test(binding.ref)) add(issue(['steps', node, 'variables', name, 'ref'], 'SCHEMA_INVALID', REF_MESSAGE));
    }
  }
  return { issues, covered };
}

const kinds: Record<string, string> = { string: 'text', number: 'a number', int: 'a whole number', boolean: 'true or false', object: 'an object', array: 'a list' };
const valueAt = (raw: unknown, path: readonly PropertyKey[]) => { let value = raw; for (const part of path) value = plain(value) && Object.hasOwn(value, part as string) ? value[part as string] : undefined; return value; };
/** One issue per schema complaint, each in plain words at its own pointer; a failed either-or reports the closer branch's complaints. */
function schemaIssues(raw: unknown, found: readonly z.core.$ZodIssue[], base: readonly PropertyKey[] = []): FlowIssue[] {
  return found.flatMap((problem): FlowIssue[] => {
    const path = [...base, ...problem.path], field = path.length ? String(path.at(-1)) : 'The definition';
    switch (problem.code) {
      case 'unrecognized_keys': return problem.keys.map(key => issue([...path, key], 'SCHEMA_INVALID', `Remove ${key}: it is not a field here.`));
      case 'invalid_key': return [issue(path, 'SCHEMA_INVALID', problem.issues[0]?.message ?? `Rename ${field}.`)];
      case 'invalid_union': {
        // A discriminated union names its options at runtime though its issue type does not say so.
        const union = problem as { note?: string; options?: unknown[] };
        if (union.note === 'No matching discriminator') return [issue(path, 'SCHEMA_INVALID', `Set ${field} to ${union.options?.map(option => JSON.stringify(option)).join(' or ') ?? 'a known value'}.`)];
        const branch = [...problem.errors].sort((a, b) => a.length - b.length)[0];
        return branch?.length && branch.every(nested => nested.path.length) ? schemaIssues(raw, branch, path) : [issue(path, 'SCHEMA_INVALID', problem.message === 'Invalid input' ? `${field} has the wrong shape.` : problem.message)];
      }
      case 'invalid_type': return [issue(path, 'SCHEMA_INVALID', valueAt(raw, path) === undefined ? `Add ${field}.` : `${field} must be ${kinds[problem.expected] ?? problem.expected}.`)];
      case 'invalid_value': return [issue(path, 'SCHEMA_INVALID', `Set ${field} to ${problem.values.map(value => JSON.stringify(value)).join(' or ')}.`)];
      case 'too_big': return [issue(path, 'SCHEMA_INVALID', problem.origin === 'string' ? `Shorten ${field} to at most ${problem.maximum} characters.` : `${field} must be at most ${problem.maximum}.`)];
      case 'too_small': return [issue(path, 'SCHEMA_INVALID', problem.origin === 'string' ? `${field} needs at least ${problem.minimum} character${problem.minimum === 1 ? '' : 's'}.` : `${field} must be at least ${problem.minimum}.`)];
      case 'invalid_format': return [issue(path, 'SCHEMA_INVALID', problem.format === 'email' ? `Use a valid email address for ${field}.` : problem.message)];
      default: return [issue(path, 'SCHEMA_INVALID', problem.message)];
    }
  });
}

const successors = (step: Raw): [string, string][] => (step.type === 'branch' ? ['then', 'else'] : step.type === 'exit' ? [] : ['next']).flatMap((field): [string, string][] => typeof step[field] === 'string' ? [[field, step[field] as string]] : []);
const waitMs = (step: Raw) => step.type === 'wait' && typeof step.duration === 'string' && step.duration.length <= 24 && DURATION.test(step.duration) ? durationMs(step.duration) : 0;
/** The checks on the steps as a graph and against the pilot's limits, read leniently from the raw input so they run alongside schema complaints. */
function graphIssues(raw: Raw): FlowIssue[] {
  const issues: FlowIssue[] = [], rawSteps = raw.steps;
  if (!plain(rawSteps)) return issues;
  const steps = new Map<string, Raw>(Object.keys(rawSteps).map(key => { const step = rawSteps[key]; return [key, plain(step) ? step : {}]; }));
  if (steps.size > FLOW_LIMITS.steps) issues.push(issue(['steps'], 'TOO_MANY_STEPS', `This flow has ${steps.size} steps; a flow may have at most ${FLOW_LIMITS.steps}. Remove ${steps.size - FLOW_LIMITS.steps}.`));
  const sends = [...steps.values()].filter(step => step.type === 'send').length;
  if (sends > FLOW_LIMITS.sends) issues.push(issue(['steps'], 'TOO_MANY_SENDS', `This flow has ${sends} send steps; a flow may send at most ${FLOW_LIMITS.sends} emails in this release. Remove ${sends - FLOW_LIMITS.sends}.`));
  for (const [node, step] of steps) {
    const ms = waitMs(step);
    if (ms && (ms < FLOW_LIMITS.waitMinMs || ms > FLOW_LIMITS.waitMaxMs)) issues.push(issue(['steps', node, 'duration'], 'WAIT_OUT_OF_RANGE', 'A wait is from 1 minute (PT1M) to 30 days (P30D).'));
    for (const [field, target] of successors(step)) if (!steps.has(target)) issues.push(issue(['steps', node, field], 'UNKNOWN_STEP', `${node}.${field} names ${target}, which is not a step. Add it, or point ${field} at an existing step.`));
  }
  const start = raw.start;
  if (typeof start !== 'string') return issues;
  if (!steps.has(start)) { issues.push(issue(['start'], 'UNKNOWN_STEP', `start names ${start}, which is not a step. Point it at the first step.`)); return issues; }
  // Depth-first from start without recursion: grey nodes are on the current path, so an edge to one closes a cycle.
  const colour = new Map<string, 'grey' | 'black'>(), order: string[] = [], stack: { node: string; edges: [string, string][]; i: number }[] = [];
  let cyclic = false;
  const visit = (node: string) => { colour.set(node, 'grey'); stack.push({ node, edges: successors(steps.get(node)!), i: 0 }); };
  visit(start);
  while (stack.length) {
    const top = stack.at(-1)!, edge = top.edges[top.i++];
    if (!edge) {
      stack.pop(); colour.set(top.node, 'black'); order.push(top.node);
      const step = steps.get(top.node)!;
      if ((step.type === 'send' || step.type === 'wait') && !top.edges.length) issues.push(issue(['steps', top.node], 'NO_EXIT', `${top.node} has no next step, so a person never reaches an exit. Set next to the following step or an exit step.`));
      continue;
    }
    const [field, target] = edge;
    if (!steps.has(target)) continue;
    if (colour.get(target) === 'grey') { cyclic = true; issues.push(issue(['steps', top.node, field], 'CYCLE', `${top.node}.${field} leads back to ${target}, so the flow would never end. Point it at a later step or an exit step.`)); }
    else if (!colour.has(target)) visit(target);
  }
  for (const node of steps.keys()) if (!colour.has(node)) issues.push(issue(['steps', node], 'UNREACHABLE_STEP', `No step leads to ${node}. Point a next at it, or remove it.`));
  if (cyclic) return issues;
  // The longest total wait from each step to an exit, children before parents (order is post-order); then the wait that crosses the limit.
  const longest = new Map<string, { ms: number; via?: string }>();
  for (const node of order) {
    let best: { ms: number; via?: string } = { ms: 0 };
    for (const [, target] of successors(steps.get(node)!)) { const ms = longest.get(target)?.ms; if (ms !== undefined && ms >= best.ms) best = { ms, via: target }; }
    longest.set(node, { ms: best.ms + waitMs(steps.get(node)!), via: best.via });
  }
  const total = longest.get(start)!.ms;
  if (total > FLOW_LIMITS.runMaxMs) {
    let node: string | undefined = start, sum = 0;
    while (node !== undefined) { sum += waitMs(steps.get(node)!); if (sum > FLOW_LIMITS.runMaxMs) break; node = longest.get(node)!.via; }
    issues.push(issue(node === undefined ? ['steps'] : ['steps', node, 'duration'], 'RUN_TOO_LONG', `The waits on the longest path add up to ${+(total / 86_400_000).toFixed(2)} days; a run may last at most 90 days. Shorten a wait.`));
  }
  return issues;
}

/**
 * Every structural problem with a candidate definition at once, never throwing, bounded on hostile input: the size is
 * counted first, nothing recurses deeper than the schema, and every pattern is linear. definition is the parsed value
 * when the shape is right (so contextual checks can add their issues to the same answer); it is valid only when issues is empty.
 */
export function checkDefinition(input: unknown): { definition: FlowDefinition | null; issues: FlowIssue[] } {
  if (jsonBytes(input, FLOW_LIMITS.definitionBytes) > FLOW_LIMITS.definitionBytes) return { definition: null, issues: [issue([], 'SCHEMA_INVALID', `The definition is larger than ${FLOW_LIMITS.definitionBytes / 1024} KiB. Remove steps or shorten text.`)] };
  const scan = plain(input) ? preScan(input) : { issues: [], covered: [] };
  const parsed = FlowDefinitionSchema.safeParse(input);
  // A pointer is covered when it or one of its parents is: a lookup per segment, not a scan of every cover.
  const covered = new Set(scan.covered);
  const isCovered = (pointer: string) => { for (let end = pointer.length; end > 0; end = pointer.lastIndexOf('/', end - 1)) if (covered.has(pointer.slice(0, end))) return true; return covered.has(''); };
  const fromSchema = parsed.success ? [] : schemaIssues(input, parsed.error.issues.slice(0, SCHEMA_ISSUES)).slice(0, SCHEMA_ISSUES).filter(found => !isCovered(found.pointer));
  // The limits come first so that the cap never hides why a huge definition fails.
  const graph = plain(input) ? graphIssues(input) : [], limit = (found: FlowIssue) => found.code === 'TOO_MANY_STEPS' || found.code === 'TOO_MANY_SENDS';
  const issues = [...graph.filter(limit), ...scan.issues, ...fromSchema, ...graph.filter(found => !limit(found))].slice(0, MAX_ISSUES);
  // The schema drops a __proto__ key without a word, so a parse that only succeeded by dropping one is not the right shape.
  return { definition: parsed.success && !scan.issues.some(found => found.code === 'SCHEMA_INVALID') ? parsed.data : null, issues };
}
