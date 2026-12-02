import { createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {verifyMxKey, type MxAuth} from './mx-keys.js';
import { log } from '../log.js';

/** The ingress lane is authenticated, not a trusted header. The handler independently
 * checks the payload against the signed digest before any operation runs. A streamed body (an IMAP APPEND, or an SMTP
 * submission's raw message) carries its metadata in one header, x-bane-append or x-bane-submit, signed with the body;
 * a submission's signature also names its kind, so one kind's metadata can't be replayed as the other's. */
export function gatewayLane(method: string, path: string, h: Headers, key: unknown, now = Date.now()): string | null {
  if (method !== 'POST' || path !== '/internal/v1/mail') return null;
  const append = h.get('x-bane-append'), submit = h.get('x-bane-submit'), meta = append ?? submit;
  if ((append !== null && submit !== null) || (meta !== null && meta.length > 8192)) return null;
  const scope = signedScope(path, h, key, now,
    meta === null ? '' : (submit !== null ? '\nsubmit' : '') + '\n' + createHash('sha256').update(meta).digest('hex'));
  return scope && `bane:protocol:${scope}`;
}

/** On every answer to an authenticated config pull or recording probe of the inbound mail server: the Worker writes no runtime line for it
 *  (its one record is the app's own: none for a success, one line without a request ID for a failure). */
export const PROBE_HEADER = 'x-bane-probe';
/** Whether the Worker writes its runtime line for this answer, and takes the probe mark off it. */
export function runtimeLine(headers: Headers, status: number, feedbackIngress: boolean) {
  const probe = headers.get(PROBE_HEADER) === '1';
  headers.delete(PROBE_HEADER);
  return !probe && !(feedbackIngress && [400, 429].includes(status));
}

/** The inbound MX signs a lane for each recipient host and a distinct one for recording probes. When present,
 * x-bane-deadline and x-bane-try-ms are signed as part of the same request. */
export function mxLane(method: string, path: string, h: Headers, key: unknown, now = Date.now()): string | null {
  if (method !== 'POST' || path !== '/internal/v1/mx') return null;
  if (h.has('x-bane-key-id')) return null;
  const deadline = h.get('x-bane-deadline'), length = h.get('x-bane-try-ms');
  if ((deadline === null) !== (length === null) || deadline !== null && !(/^\d{13}$/.test(deadline) && /^\d{1,6}$/.test(length!))) return null;
  const scope = signedScope(path, h, key, now, deadline === null ? '' : `\n${deadline}\n${length}`);
  return scope && `bane:mx:${scope}`;
}

/** Admission and the RPC both authenticate the exact endpoint. A keyed request never falls back to HMAC. */
export async function mxIdentity(request: Request, auth: MxAuth|undefined) {
  if (!auth || request.method !== 'POST' || !request.url.endsWith('/internal/v1/mx')) return null;
  const url = new URL(request.url);
  if (url.pathname !== '/internal/v1/mx' || url.search || url.hash) return null;
  const h=request.headers;
  if (h.has('x-bane-key-id')) return auth.ring?.audience === url.origin ? verifyMxKey(h,auth.ring,Date.now()) : null;
  const lane=mxLane(request.method,url.pathname,h,auth.token);
  return lane ? {scope:h.get('x-bane-scope')!,slot:null} : null;
}
export async function mxRequestLane(request:Request, auth:MxAuth|undefined) {
  const identity=await mxIdentity(request,auth);
  return identity ? 'bane:mx:'+identity.scope : null;
}

/** Why a counter refused (the operator records' \`limiter\`): the key's own counter is spent, or the shared one it was given. */
export type Refusal = 'docker_lane' | 'docker_overflow';

/** A per-process request counter for each wall-clock minute (src/server.ts on Node/Docker; the Worker limits every key on its
 * own). The first `size` keys of a minute have a counter of their own; every later key shares one of `slots` counters, picked
 * by a keyed hash with a salt drawn when the counter is made, at the process's start, so which keys share one can't be worked
 * out in advance. It can be learned by trying: once a shared counter is spent, its refusals show which later keys share it,
 * and that holds until the process restarts. A key is refused once its counter passes `limit` in the minute: the answer says why, null admits. */
export function minuteCounter({ size = 1024, slots = 256, limit = 6000, salt = randomBytes(32), now = Date.now }: { size?: number, slots?: number, limit?: number, salt?: Buffer, now?: () => number } = {}) {
  const own = new Map<string, number>(), shared = new Array<number>(slots).fill(0);
  let minute = Math.floor(now() / 60000);
  return (key: string, at = now()): Refusal | null => {
    const current = Math.floor(at / 60000);
    if (current !== minute) { own.clear(); shared.fill(0); minute = current; }
    if (own.size < size || own.has(key)) { const count = (own.get(key) ?? 0) + 1; own.set(key, count); return count <= limit ? null : 'docker_lane'; }
    const slot = slots > 1 ? parseInt(createHmac('sha256', salt).update(key).digest('hex').slice(0, 8), 16) % slots : 0;
    return ++shared[slot]! <= limit ? null : 'docker_overflow';
  };
}

/** The signed lanes' admission on Node/Docker: our own MX's lanes (one per recipient host) count in counters of their own,
 * apart from the mail gateway's, so many lanes of one kind leave the other kind's as they were. A refusal names its counters
 * (`map`) and `limiter`. Only the first refusal of each in a minute is `logged` by its request; the rest are counted, and the
 * minute's count is one ADMISSION_REFUSALS line once the next minute's first signed request arrives. Each request is read at
 * one instant, so its minute is the same here and in its counters. */
export function laneAdmission({ now = Date.now, ...options }: Parameters<typeof minuteCounter>[0] = {}) {
  const counters = { mx: minuteCounter({ ...options, now }), gateway: minuteCounter({ ...options, now }) }, refused = new Map<string, number>();
  let minute = Math.floor(now() / 60000);
  return (lane: string): { map: keyof typeof counters, limiter: Refusal, logged: boolean } | null => {
    const at = now(), current = Math.floor(at / 60000);
    if (current !== minute) {
      for (const [key, count] of refused) { const [map, limiter] = key.split(' '); log('warn', { code: 'ADMISSION_REFUSALS', operation: 'admission', map, limiter, refused: count, minute: new Date(minute * 60000).toISOString() }); }
      refused.clear(); minute = current;
    }
    const map = lane.startsWith('bane:mx:') ? 'mx' : 'gateway', limiter = counters[map](lane, at);
    if (!limiter) return null;
    const key = `${map} ${limiter}`, count = (refused.get(key) ?? 0) + 1;
    refused.set(key, count);
    return { map, limiter, logged: count === 1 };
  };
}

/** The scope a request was signed for, or null. `extra` is what its signature covers after the scope. */
function signedScope(path: string, h: Headers, key: unknown, now: number, extra = ''): string | null {
  if (typeof key !== 'string' || key.length < 32) return null;
  const ts = h.get('x-bane-timestamp') ?? '',
    hash = h.get('x-bane-content') ?? '',
    sig = h.get('x-bane-signature') ?? '',
    scope = h.get('x-bane-scope') ?? '';
  if (
    !/^\d{10}$/.test(ts) ||
    Math.abs(now / 1000 - Number(ts)) > 60 ||
    ![hash, sig, scope].every((x) => /^[a-f0-9]{64}$/.test(x))
  )
    return null;
  const expected = createHmac('sha256', key).update(`POST\n${path}\n${ts}\n${hash}\n${scope}${extra}`).digest();
  return timingSafeEqual(expected, Buffer.from(sig, 'hex')) ? scope : null;
}
