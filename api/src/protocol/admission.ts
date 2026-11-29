import { createHmac, createHash, timingSafeEqual } from 'node:crypto';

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

/** Our own inbound mail server's lane (protocol/mx.ts): its own key, one lane per recipient host. */
export function mxLane(method: string, path: string, h: Headers, key: unknown, now = Date.now()): string | null {
  if (method !== 'POST' || path !== '/internal/v1/mx') return null;
  const scope = signedScope(path, h, key, now);
  return scope && `bane:mx:${scope}`;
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
