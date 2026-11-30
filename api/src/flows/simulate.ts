import { ApiError } from '../core/errors.js';
import type { Config } from '../core/types.js';
import { interpolate } from '../sending/mime.js';
import type { FlowDefinition, FlowScalar, FlowSendStep } from './definition.js';
import { bindValues, decide, enter, entryRefusal, type ContactFacts } from './engine.js';
import { FLOW_LIMITS, flowsSend, FLOW_SENDS_NOTHING_YET } from './limits.js';

/**
 * A flow's timeline for one synthetic person, from the same enter and decide the runner uses, on a clock the caller
 * gives. Nothing is read or written: the person, the event and every later change come in the input. Two assumptions
 * make the times exact for the fixture: SES accepts a send at once, and a change at the same instant as a step comes first.
 */
export type SimulationEmail = { templateId: string; templateRevision: number; subject: string };
type Consent = ContactFacts['consent'];
export type SimulationPatch = { addTags?: string[]; removeTags?: string[]; properties?: Record<string, FlowScalar | null>; consent?: Consent; suppressed?: boolean; deleted?: boolean };
export type SimulationInput = {
  clock: string;
  contact: { email: string; name?: string; properties: Record<string, FlowScalar | null>; tags: string[]; consent: Consent; suppressed: boolean };
  trigger: { properties: Record<string, FlowScalar | null> };
  changes: { at: string; patch: SimulationPatch }[];
  until?: string;
};
export type SimulationRow = {
  at: string; node: string; result: 'sent' | 'skipped' | 'waited' | 'completed' | 'exited' | 'not_enrolled';
  reason?: string; subject?: string; templateId?: string; templateRevision?: number; nextAt?: string;
};
/** Changes one simulation may carry. */
export const SIMULATION_MAX_CHANGES = 100;

const invalid = (field: string, message: string) => new ApiError(422, 'SIMULATION_INPUT_INVALID', message, field);
const instant = (value: string, field: string) => {
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw invalid(field, `Use an ISO 8601 date and time for ${field}, such as 2026-11-29T09:00:00Z.`);
  return ms;
};

/**
 * A simulated timeline as it may be told. While flows send (flowsSend), as it is. Otherwise a person who reaches an email
 * waits there, so the email is one the step would send, and every row after the first one is the path the definition
 * takes once a send step sends (onceSending), its end included (would_complete); the first email's own row does not say
 * when the next step comes (nextAt), and a note says so. The decisions are the engine's, unchanged.
 */
export function simulationAnswer(config: Pick<Config, 'flows' | 'claimFence'>, timeline: SimulationRow[]) {
  if (flowsSend(config)) return { timeline };
  let waiting = false;
  return { note: `${FLOW_SENDS_NOTHING_YET} Rows with onceSending show the path once it does.`, timeline: timeline.map(({ nextAt, ...row }) => {
    const after = waiting ? { onceSending: true as const } : {}, next = nextAt === undefined || (row.result === 'sent' && !waiting) ? {} : { nextAt };
    if (row.result === 'sent') waiting = true;
    return { ...row, ...next, result: row.result === 'sent' ? 'would_send' as const : row.result === 'completed' && after.onceSending ? 'would_complete' as const : row.result, ...after };
  }) };
}

/** Walk a checked definition from its start at clock until it ends or until (at most 90 days after clock). */
export function simulate(def: FlowDefinition, emails: Readonly<Record<string, SimulationEmail>>, input: SimulationInput): { timeline: SimulationRow[]; truncated: boolean } {
  const clock = instant(input.clock, 'clock'), until = input.until === undefined ? clock + FLOW_LIMITS.runMaxMs : instant(input.until, 'until');
  if (until < clock || until > clock + FLOW_LIMITS.runMaxMs) throw invalid('until', 'Set until from clock to 90 days after it.');
  if (input.changes.length > SIMULATION_MAX_CHANGES) throw invalid('changes', `A simulation takes at most ${SIMULATION_MAX_CHANGES} changes.`);
  let previous = clock;
  const changes = input.changes.map((change, i) => {
    const at = instant(change.at, `changes.${i}.at`);
    if (at < previous) throw invalid(`changes.${i}.at`, 'List changes in time order, none before clock.');
    if (at > until) throw invalid(`changes.${i}.at`, 'Every change must be at or before until.');
    previous = at;
    return { at, patch: change.patch };
  });
  // The person as the simulation goes: a Map for properties so that any key, __proto__ included, stays data.
  const person = { consent: input.contact.consent, suppressed: input.contact.suppressed, deleted: false, tags: new Set(input.contact.tags), properties: new Map(Object.entries(input.contact.properties)) };
  let applied = 0;
  const applyUntil = (ms: number) => {
    for (; applied < changes.length && changes[applied]!.at <= ms; applied++) {
      const patch = changes[applied]!.patch;
      for (const tag of patch.addTags ?? []) person.tags.add(tag);
      for (const tag of patch.removeTags ?? []) person.tags.delete(tag);
      for (const [key, value] of Object.entries(patch.properties ?? {})) person.properties.set(key, value);
      if (patch.consent !== undefined) person.consent = patch.consent;
      if (patch.suppressed !== undefined) person.suppressed = patch.suppressed;
      if (patch.deleted !== undefined) person.deleted = patch.deleted;
    }
  };
  const facts = (): ContactFacts => ({ consent: person.consent, suppressed: person.suppressed, suppressionReason: null, deleted: person.deleted, risky: false, tags: [...person.tags] });
  const iso = (ms: number) => new Date(ms).toISOString();
  applyUntil(clock);
  const refused = entryRefusal(facts());
  if (refused) return { timeline: [{ at: iso(clock), node: def.start, result: 'not_enrolled', reason: refused }], truncated: false };
  const timeline: SimulationRow[] = [];
  // A step entered now: a wait is shown when it starts, with the time it ends.
  const entered = (node: string, at: number) => {
    const due = enter(def, node, new Date(at)).dueAt.getTime();
    if (def.steps[node]!.type === 'wait') timeline.push({ at: iso(at), node, result: 'waited', nextAt: iso(due) });
    return due;
  };
  let node = def.start, due = entered(node, clock);
  // A checked definition is acyclic, so a run visits each step at most once.
  for (let visits = 0; visits <= Object.keys(def.steps).length; visits++) {
    if (due > until) return { timeline, truncated: true };
    applyUntil(due);
    const decision = decide(def, node, facts()), at = iso(due);
    switch (decision.kind) {
      case 'exit': timeline.push({ at, node, result: 'exited', reason: decision.reason }); return { timeline, truncated: false };
      case 'complete': timeline.push({ at, node, result: 'completed' }); return { timeline, truncated: false };
      case 'advance': node = decision.next; due = entered(node, due); break;
      case 'skip': timeline.push({ at, node, result: 'skipped', reason: decision.reason }); node = decision.next; due = entered(node, due); break;
      case 'send': {
        const email = emails[node], step = def.steps[node] as FlowSendStep;
        if (!email || !Object.hasOwn(emails, node)) throw new Error(`No email for send step ${node}`);
        const values = bindValues(step.variables, { contact: { email: input.contact.email, name: input.contact.name, properties: Object.fromEntries(person.properties) }, event: { properties: input.trigger.properties } });
        // Text mode, one pass: only {{name}} placeholders in the subject are filled, and a value is never read as a template.
        // As at send time, the person's address is the one value the renderer adds to the step's own.
        const row: SimulationRow = { at, node, result: 'sent', subject: interpolate(email.subject, { ...values, email: input.contact.email }, false) ?? '', templateId: email.templateId, templateRevision: email.templateRevision };
        timeline.push(row);
        // SES acceptance is taken as immediate, so what follows counts from the send.
        node = decision.next; due = entered(node, due);
        if (def.steps[node]!.type === 'wait') row.nextAt = iso(due);
        break;
      }
    }
  }
  throw new Error('Flow definition has a cycle');
}
