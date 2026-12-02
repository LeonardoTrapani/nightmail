// The API only holds public keys. A missing ring preserves legacy installs; a configured ring owns the cutover.
import {createHash} from 'node:crypto';
import {ed25519} from '@noble/curves/ed25519.js';
import {settingNames} from '../brand.js';

export type Slot = 'A'|'B';
type Owner = {slot: Slot; kid: string};
type PublicKey = Owner & {publicKey: string};
export type Ring = {audience:string; keys:PublicKey[]; retired:Owner[]; legacySlots:Slot[]};
const hex = /^[0-9a-f]{64}$/;
const slot = (v: unknown): v is Slot => v === 'A' || v === 'B';
const keysOf = (v: object, names: string[]) => Object.keys(v).length === names.length && names.every(n => Object.hasOwn(v,n));
/** Throws on a malformed list, including a key assigned twice or both active and retired. */
export function parseRing(text: string, audience: string): Ring {
  const r = JSON.parse(text), ids = new Set<string>();
  if (!r || !keysOf(r,['audience','keys','retired','legacySlots']) || r.audience !== audience || new URL(audience).origin !== audience || !audience.startsWith('https://')
    || !Array.isArray(r.keys) || r.keys.length > 16 || !Array.isArray(r.retired) || !Array.isArray(r.legacySlots)
    || !r.legacySlots.every(slot) || new Set(r.legacySlots).size !== r.legacySlots.length) throw new Error('Invalid MX key ring');
  const owner = (v: Owner) => {
    if (!slot(v.slot) || typeof v.kid !== 'string' || !hex.test(v.kid) || ids.has(v.kid)) throw new Error('Invalid MX key owner');
    ids.add(v.kid);
    return {slot:v.slot,kid:v.kid};
  };
  const keys = r.keys.map((v: PublicKey) => {
    if (!keysOf(v,['slot','publicKey']) || typeof v.publicKey !== 'string' || !hex.test(v.publicKey)) throw new Error('Invalid MX public key');
    const point = ed25519.Point.fromHex(v.publicKey);
    if (point.isSmallOrder() || !point.isTorsionFree()) throw new Error('Invalid MX public key');
    const kid = createHash('sha256').update(Buffer.from(v.publicKey,'hex')).digest('hex');
    return {...owner({slot:v.slot,kid}),publicKey:v.publicKey};
  });
  const retired = r.retired.map((v: Owner) => {
    if (!keysOf(v,['slot','kid'])) throw new Error('Invalid retired MX key');
    return owner(v);
  });
  return {audience,keys,retired,legacySlots:r.legacySlots};
}

// Only absence enables a legacy-only installation. In particular, a JSON null binding is present.
export function mxRingSetting(env:object):unknown {
  for (const name of settingNames('MX_INBOUND_PUBLIC_KEYS')) if (Object.hasOwn(env,name)) return Reflect.get(env,name);
  return undefined;
}

export type MxAuth = {token?: string; ring?: Ring};
let last: {text:unknown; origin:unknown; ring?:Ring} | undefined;
export function mxCredentials(token:unknown, text:unknown, origin:unknown): MxAuth | undefined {
  const legacy = typeof token === 'string' && token.length >= 32 ? token : undefined;
  if (text === undefined) return legacy ? {token:legacy} : undefined;
  if (!last || last.text !== text || last.origin !== origin) {
    last = {text,origin};
    if (typeof text === 'string' && typeof origin === 'string') {
      try { last.ring = parseRing(text,origin); } catch { /* The configured ring is authoritative. */ }
    }
  }
  const ring = last.ring;
  if (!ring || (!ring.keys.length && !(legacy && ring.legacySlots.length))) return undefined;
  return legacy && ring.legacySlots.length ? {ring,token:legacy} : {ring};
}

const imported = new WeakMap<PublicKey, Promise<CryptoKey>>();
/** Verify the wire fields in their canonical spelling. Only trusted key objects enter the cache. */
export async function verifyMxKey(h:Headers, ring:Ring, now:number) {
  const key = ring.keys.find(k => k.kid === h.get('x-bane-key-id'));
  if (!key) return null;
  const get = (name:string) => h.get('x-bane-'+name) ?? '';
  const at=get('timestamp'), content=get('content'), scope=get('scope'), deadline=get('deadline'), length=get('try-ms'), sig=get('signature');
  if (!/^\d{10}$/.test(at) || Math.abs(now/1000-Number(at)) > 60 || !hex.test(content) || !hex.test(scope) || !/^\d{13}$/.test(deadline)
    || !/^[1-9]\d{0,3}$/.test(length) || Number(length)>7000 || !/^[0-9a-f]{128}$/.test(sig)) return null;
  const bytes=Buffer.from(sig,'hex');
  // RFC 8032 encodes R canonically and S < the group order. Enforce both independently of the runtime.
  const y=Buffer.from(bytes.subarray(0,32)); y[31]! &= 127;
  const le=(b:Uint8Array)=>BigInt('0x'+Buffer.from(b).reverse().toString('hex'));
  if (le(y) >= (1n<<255n)-19n || le(bytes.subarray(32)) >= ed25519.Point.Fn.ORDER) return null;
  const message = ['nightmail-mx-request-v2',ring.audience,key.kid,'POST','/internal/v1/mx',at,content,scope,deadline,length].join('\n');
  try {
    let cryptoKey = imported.get(key);
    if (!cryptoKey) { cryptoKey = crypto.subtle.importKey('raw',Buffer.from(key.publicKey,'hex'),'Ed25519',false,['verify']); imported.set(key,cryptoKey); }
    return await crypto.subtle.verify('Ed25519',await cryptoKey,bytes,new TextEncoder().encode(message)) ? {scope,slot:key.slot} : null;
  } catch { return null; }
}
