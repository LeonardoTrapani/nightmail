import { sql } from 'drizzle-orm';
import type { DbExecutor } from '../core/types.js';
import type { ClaimState, IdempotencyScope } from '../core/idempotency.js';
import { FLOW_STEP_PATH } from './limits.js';

/**
 * A flow email's idempotency key, on the one protocol every sender uses (core/idempotency.ts, migration 317's
 * idempotency_claim). Every attempt at a step's email is admitted under one key, flow:<enrollmentId>:<node>, on a path no
 * route has, under the version's authority, with the request frozen when the step was decided.
 *
 * A step leaves 'sending' only with its email linked or its key closed (runner.ts leaveSending; a contact's deletion,
 * erase.ts). Closing stores a constant marker under the key in the transaction that ends the step, whether the key is free
 * or an attempt holds it: that attempt completes its claim, in the transaction that writes its email, only while the claim
 * is pending and its own (the claim fence, core/idempotency.ts completeHeld), so whichever commits first wins and the other
 * sees it. A request's later attempts are refused IDEMPOTENCY_CONFLICT. The marker holds no content: no request, address
 * or value, only that the key is closed and the step's new state. A closed key is never deleted or reopened (retention
 * does not list this path, maintenance.ts SEND_PATH), except with its whole workspace (erase.ts); retention of closed keys
 * needs a design of its own.
 */
export const stepScope = (step: { workspaceId: string; enrollmentId: string; node: string }, actorKeyId: string): IdempotencyScope =>
  ({ workspaceId: step.workspaceId, actorKeyId, path: FLOW_STEP_PATH, key: flowStepKey(step.enrollmentId, step.node) });
export const flowStepKey = (enrollmentId: string, node: string) => `flow:${enrollmentId}:${node}`;
/** The marker's request hash. A request's hash is a SHA-256 digest (64 hex characters), so none can equal it. */
export const CLOSED_KEY = 'flow-step-closed';
/** A pending claim this old is from an attempt taken to have crashed: the replay rule's own limit (core/idempotency.ts replay). */
const CRASHED_SECONDS = 600;
const row = (s: IdempotencyScope) => sql`workspace_id = ${s.workspaceId} AND actor_key_id = ${s.actorKeyId} AND path = ${s.path} AND request_key = ${s.key}`;

/** The email a key's record says the step's request admitted, if it holds one. */
export function admittedUnder(state: ClaimState | null, hash: string) {
  const previous = state?.previous as { id?: unknown; unknown?: unknown; oversized?: unknown } | null | undefined;
  return state && !state.busy && state.hash === hash && typeof previous?.id === 'string' && previous.unknown !== true && previous.oversized !== true ? previous.id : null;
}
/**
 * What ending a step finds under its key: closed (no attempt can send any more), the email an attempt sent under it, busy
 * (another open transaction holds the key: ask again), or unexpected (a record the step's request cannot have made).
 */
export type KeyEnd = 'closed' | { emailId: string } | 'busy' | 'unexpected';
/**
 * Closes a step's key in the transaction that ends the step, as the last lock it takes. First a claim an attempt holds is
 * overwritten with the marker: this waits for an attempt that is committing, and then finds its result instead. Otherwise
 * the free key is claimed with the marker (a try-lock: it never waits). A claim committed between the two statements is
 * met once more.
 */
export async function closeKey(tx: DbExecutor, scope: IdempotencyScope, requestHash: string, step: string): Promise<KeyEnd> {
  const marker = JSON.stringify({ closed: true, step });
  for (let pass = 0; pass < 2; pass++) {
    const { rows: held } = await tx.execute(sql`UPDATE sending_idempotency SET request_hash = ${CLOSED_KEY}, result = ${marker}::jsonb WHERE ${row(scope)} AND result IS NULL RETURNING 1`);
    if (held.length) return 'closed';
    const { rows: [claimed] } = await tx.execute<{ state: ClaimState | null }>(sql`SELECT idempotency_claim(${scope.workspaceId}, ${scope.actorKeyId}, ${scope.path}, ${scope.key}, ${CLOSED_KEY}::text, ${marker}::jsonb) AS state`);
    const state = claimed!.state;
    if (!state) return 'closed';
    if (state.busy) return 'busy';
    if (state.previous) {
      if (state.hash === CLOSED_KEY) return 'closed';
      const emailId = admittedUnder(state, requestHash);
      return emailId === null ? 'unexpected' : { emailId };
    }
  }
  return 'busy';
}
/**
 * Frees the claim of an attempt that crashed: pending, of this request, and over ten minutes old by the database's clock.
 * Says whether it did. Safe under the fence even if that attempt is only slow: the request's hash is every attempt's, so a
 * late one may complete a newer attempt's claim, but a result is stored under a key at most once (completeHeld needs it
 * pending), in the transaction that writes the email, and is never deleted. At most one attempt commits an email; every
 * other rolls back, and a late one whose claim is gone commits nothing.
 */
export async function freeCrashedKey(tx: DbExecutor, scope: IdempotencyScope, requestHash: string) {
  return (await tx.execute(sql`DELETE FROM sending_idempotency WHERE ${row(scope)} AND result IS NULL AND request_hash = ${requestHash}
    AND created_at < clock_timestamp() - make_interval(secs => ${CRASHED_SECONDS}) RETURNING 1`)).rows.length > 0;
}
