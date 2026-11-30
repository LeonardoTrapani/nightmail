/**
 * Flows (automations), first release: every number the pilot is held to, in one place. They are code, not settings: a
 * change is a pull request. The switch itself is NIGHTMAIL_FLOWS (config.ts); with it off none of this is reachable.
 */
export const FLOW_LIMITS = {
  /** A flow definition. */
  definitionBytes: 64 * 1024, steps: 8, sends: 3,
  /** One wait step, and a whole run from entry to exit. */
  waitMinMs: 60_000, waitMaxMs: 30 * 86_400_000, runMaxMs: 90 * 86_400_000,
  /** Flows a workspace may keep, and active flows one event name may start. */
  flowsPerWorkspace: 20, flowsPerTrigger: 10,
  /** The pilot: enrollments a workspace gets in total, across all its flows and for life (deleting never gives one back). */
  pilotEnrollments: 30,
  /** How long a send step's email decided but refused for now (a held or paused workspace, an exhausted limit or
   *  balance) waits before it is not sent: long enough for a hold that needs a person, short enough that an email
   *  frozen when it was decided is not sent weeks stale. */
  intentMaxMs: 7 * 86_400_000,
  /** An activation review a person has not confirmed expires. */
  reviewMs: 24 * 3_600_000,
  /** Activation requests a workspace may make a minute (each keeps a review). */
  reviewsPerMinute: 10,
  /** What an enrollment keeps of its event (the properties its bindings read), and a send step's stored request, in
   *  bytes of compact JSON: a campaign's largest email (512 KiB characters each of html and text) fits. */
  triggerContextBytes: 3 * 1024, stepRequestBytes: 4 * 1024 * 1024,
  /** While flows do not send (flowsSend), a person who reaches a send step waits there, and is decided again this often, so
   *  that a tag, an unsubscribe or a deletion since still skips the email or ends the run. Hourly is soon enough for that
   *  and costs one short transaction an hour for each person waiting. */
  parkMs: 3_600_000,
} as const;
/**
 * Whether flows send email here: flows are on and so is the claim fence, without which a step that has ended could not stop
 * an attempt at its email already under way (keys.ts). The one place that decides it. Not so: a send step parks (runner.ts), and the answers
 * below say it.
 */
/** The two switches, as Config holds them. The dashboard reads this file (features/flows), so it imports nothing of the server's. */
type Switches = { flows?: boolean; claimFence?: boolean };
export const flowsSend = (config: Switches) => config.flows === true && config.claimFence === true;
/** What getFlowSchema, simulateFlow and requestFlowActivation answer with while flows do not send (note), so that an agent building a
 *  flow does not tell its person that people will now get emails. */
export const FLOW_SENDS_NOTHING_YET = 'In this release a send step does not send yet: people who reach it wait there, and the flow emails nobody.';
export const sendsNote = (config: Switches) => flowsSend(config) ? {} : { note: FLOW_SENDS_NOTHING_YET };
/** The path every flow step's send keeps its retry key under (keys.ts). No request can use it: no route has it. */
export const FLOW_STEP_PATH = '/v1/flows/steps';
export const FLOW_INPUT_LIMITS = {
  /** identifyContact calls per workspace per minute. */
  identifyPerMinute: 300,
  /** App events per workspace: per minute and per UTC day. */
  eventsPerMinute: 100, eventsPerDay: 10_000,
  /** One event: its body, and its properties. */
  eventBytes: 8 * 1024, eventProperties: 32,
  /** Tags on one contact, and an external ID's length in bytes. */
  tagsPerContact: 32, externalIdBytes: 128,
  /** Raw events and idempotency receipts are kept this long. */
  retentionDays: 30,
} as const;
/** A contact tag: a lower-case slug. */
export const FLOW_TAG = /^[a-z0-9][a-z0-9_-]{0,47}$/;
/** An app event's name: dotted lower-case words, at most 80 characters. */
export const FLOW_EVENT_NAME = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/;
/** Event names an app may not use: ours and the mail events'. */
export const FLOW_RESERVED_EVENT_PREFIX = /^(?:nightmail|email|contact|account|mailbox|system)\./;
