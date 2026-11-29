import { durationMs, type FlowBinding, type FlowDefinition, type FlowScalar, type FlowStep } from './definition.js';

/**
 * The step engine: one pure decision per due step, shared by the simulator and the runner so that the same version and
 * the same history give the same timeline. No clock, randomness or I/O here; callers pass the time and the facts. The
 * runner adds its own holds around a decision (a paused flow, the daily caps, the approver's authority), and the send
 * path re-checks the person when it admits and again when it dispatches.
 */
export type ContactFacts = { consent: 'subscribed' | 'unknown' | 'unsubscribed'; suppressed: boolean; suppressionReason?: string | null; deleted: boolean; risky: boolean; tags: readonly string[] };
/** Why a person does not enter or does not go on: a fixed word, or for a suppressed address its suppression reason when known (such as hard_bounce). */
export type FlowStopReason = 'contact_deleted' | 'unsubscribed' | 'suppressed' | 'consent_missing' | 'risky' | (string & {});
export type FlowDecision =
  | { kind: 'exit'; reason: FlowStopReason }
  | { kind: 'advance'; next: string }
  | { kind: 'skip'; reason: string; next: string }
  | { kind: 'send'; next: string }
  | { kind: 'complete' };

function stepOf(def: FlowDefinition, node: string): FlowStep {
  if (!Object.hasOwn(def.steps, node)) throw new Error(`Flow step ${node} does not exist`);
  return def.steps[node]!;
}
// A person who is gone, has opted out or cannot be mailed leaves at the next step, whatever that step is.
function safetyExit(facts: ContactFacts): FlowStopReason | null {
  if (facts.deleted) return 'contact_deleted';
  if (facts.consent === 'unsubscribed') return 'unsubscribed';
  if (facts.suppressed) return facts.suppressionReason || 'suppressed';
  return null;
}

/** Whether a person may enter a flow at all; null when they may. Earlier reasons win: deleted, unsubscribed, suppressed, no consent, risky. */
export function entryRefusal(facts: ContactFacts): FlowStopReason | null {
  return safetyExit(facts) ?? (facts.consent !== 'subscribed' ? 'consent_missing' : facts.risky ? 'risky' : null);
}

/** When a step just entered falls due: a wait after its duration, a send or exit at once. */
export function enter(def: FlowDefinition, node: string, at: Date): { dueAt: Date } {
  const step = stepOf(def, node);
  return { dueAt: step.type === 'wait' ? new Date(at.getTime() + durationMs(step.duration)) : new Date(at.getTime()) };
}

/**
 * What to do with a step that is due, given the person's facts read at that moment.
 * 1. Safety exits first, for every step type: deleted, unsubscribed or suppressed ends the run (so an unsubscribe during
 *    a wait ends it when the wait is over, and nothing is sent after it).
 * 2. A wait that is due advances to its next step.
 * 3. A send to a person without consent ends the run (consent_missing): consent unknown after entry is not an exit by
 *    itself, but no marketing email may go to it. Checked before skipIf, so the run stops rather than skipping on.
 * 4. A send whose skipIf tag the person has is skipped (reason tag:<tag>) and the run goes on; otherwise it is sent.
 * 5. An exit step completes the run.
 */
export function decide(def: FlowDefinition, node: string, facts: ContactFacts): FlowDecision {
  const step = stepOf(def, node), exit = safetyExit(facts);
  if (exit) return { kind: 'exit', reason: exit };
  switch (step.type) {
    case 'wait': return { kind: 'advance', next: step.next };
    case 'send':
      if (facts.consent !== 'subscribed') return { kind: 'exit', reason: 'consent_missing' };
      if (step.skipIf && facts.tags.includes(step.skipIf.tag)) return { kind: 'skip', reason: `tag:${step.skipIf.tag}`, next: step.next };
      return { kind: 'send', next: step.next };
    case 'exit': return { kind: 'complete' };
  }
}

export type BindingContext = { contact: { email: string; name?: string | null; properties: Readonly<Record<string, unknown>> }; event: { properties: Readonly<Record<string, unknown>> } };
const scalar = (value: unknown): value is FlowScalar => typeof value === 'string' || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value));
/**
 * A send step's template values: a literal as written; a reference read from the person or the event, with its fallback
 * when the value is missing, null or not a plain value. Built as own properties only, so a name such as __proto__ is data.
 */
export function bindValues(variables: Readonly<Record<string, FlowBinding>>, context: BindingContext): Record<string, FlowScalar> {
  const read = (ref: string): unknown => {
    if (ref === 'contact.email') return context.contact.email;
    if (ref === 'contact.name') return context.contact.name;
    const [source, key] = ref.startsWith('contact.properties.') ? [context.contact.properties, ref.slice(19)] : [context.event.properties, ref.slice(17)];
    return Object.hasOwn(source, key) ? source[key] : undefined;
  };
  return Object.fromEntries(Object.entries(variables).map(([name, binding]) => {
    if ('literal' in binding) return [name, binding.literal];
    const value = read(binding.ref);
    return [name, scalar(value) ? value : binding.fallback];
  }));
}
