import * as oidc from 'oauth4webapi';
import { sql } from 'drizzle-orm';
import { z } from 'zod';
import { ApiError, logError, wrapModuleLoad } from '../core/errors.js';
import { digest } from '../core/http.js';
import { log } from '../log.js';
import type { AccountRequestMetrics, Actor, Ctx, DbExecutor, Runtime } from '../core/types.js';
import { setCookie } from 'hono/cookie';
import { onboardNewUser, pendingInvitation } from './workspaces.js';
import { acceptedMethods, githubVerifiedAddress, isStaffSignIn, provenMailbox, PROVIDER_IDENTITY_CLAIM, providerIdentity, type ProviderIdentity } from './account-policy.js';
import { AUTH_STATE_SECONDS, SIGN_IN_SECONDS } from './state.js';
import { clientIpHeader, productName, requestHeader } from '../brand.js';
import { METHOD_ACR } from '../config.js';
import { ANALYTICS_SESSION_PARAM } from '../analytics-events.js';
import { requestNetwork, signInSignals, type RequestNetwork } from '../operator/abuse/monitor.js';
import { placeReady, readPlaces, recordSignup, sendSigninLink, spendSigninLink, spendSupportLink, takePlace, waitlistPosition } from './signups.js';

const verifiedEmail = z.email().max(320);
/** How long POST /api/auth/sign-in/link (and a support email's, support-conversations.ts) takes to answer, whatever the
 * address (far above the time a link takes to make). */
export const LINK_ANSWER_MS = 500;
const loginFailed = () => new ApiError(403, 'SIGN_IN_DENIED', 'This account cannot sign in.');
/**
 * Reserves one of a peer's pending sign-ins (reserve_auth_state: 8 at once, each for 11 minutes), or refuses with 429
 * AUTH_STATE_LIMIT and when the peer's oldest one ends, as Retry-After and in the error's details, so the page can say how
 * long to wait instead of inviting another press. The wait is about this peer's own slots only; the cap is unchanged.
 */
export async function reserveAuthState(db: DbExecutor, peerHash: string) {
  const reserved = await db.execute<{ ok: boolean }>(sql`SELECT reserve_auth_state(${peerHash}) AS ok`);
  if (reserved.rows[0]?.ok) return;
  const { rows: [next] } = await db.execute<{ wait: number | null }>(sql`SELECT ceil(extract(epoch FROM min(expires_at) - clock_timestamp()))::int AS wait
    FROM auth_state_slots WHERE peer = ${peerHash} AND expires_at > clock_timestamp()`);
  const seconds = Math.min(AUTH_STATE_SECONDS, Math.max(1, next?.wait ?? AUTH_STATE_SECONDS)), minutes = Math.ceil(seconds / 60);
  throw Object.assign(new ApiError(429, 'AUTH_STATE_LIMIT', `Too many pending sign-ins. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`),
    { retryAfterSeconds: seconds, details: [{ retryAfterSeconds: seconds }] });
}
/** A refused sign-in body: the schema's own top-level field names, in the answer and the request log, never a value or a key
 *  the caller made up (a body that isn't an object, or has unknown keys, is logged as body). */
function invalidAuthInput(issues: readonly { path: readonly PropertyKey[] }[], message: string) {
  const fields = [...new Set(issues.map(issue => issue.path[0]).filter((key): key is string => typeof key === 'string'))].join(', ');
  return Object.assign(new ApiError(422, 'AUTH_INPUT_INVALID', message, fields || undefined), { logField: fields || 'body' });
}
class AuthenticationMethodRequired extends Error {}
/** place: one held for its address or open, which a sign-in proving the mailbox could take (signups.ts placeReady).
 * staleLink: the sign-in link it followed was used, expired or not one of ours. */
type Refusal = { place?: 'held' | 'open' | null; staleLink?: boolean };
class NotAdmitted extends Error { constructor(readonly reason: string, readonly refusal: Refusal = {}) { super(reason); } }
/** A refused hosted sign-in whose verified address is now on the waitlist: the refusal screen names it, and where it
 *  stands in the order a raise lets the waitlist in (null: not known). */
class Waitlisted extends Error { constructor(readonly email: string, readonly refusal: Refusal, readonly position: number | null) { super('waitlist'); } }

function loginIssue(error: unknown, requiredAcr?: string[]) {
  const issuerError = error instanceof oidc.AuthorizationResponseError || error instanceof oidc.ResponseBodyError ? error.error : undefined;
  if (error instanceof AuthenticationMethodRequired || issuerError === 'unmet_authentication_requirements') {
    const methods = acceptedMethods(requiredAcr);
    if (methods === 'Google') return {reason:'google_required', message:`${productName} requires Google sign-in. Try again and choose Google at Anomaly account.`};
    return {reason:'method_required', message:methods ? `Sign in again with ${methods} at Anomaly account.` : 'Sign in again using the authentication method required by this installation.'};
  }
  if (issuerError === 'interaction_required') return {reason:'interaction_required', message:'Your identity provider needs you to complete sign-in. Try again and follow its prompts.'};
}

/**
 * One request to the account service: discovery, or a sign-in's pushed request. Unreachable, timed out, or answering that
 * it can't now (5xx or 429): a retryable 503 ACCOUNT_SERVICE_UNAVAILABLE, logged with the step and the error type or status, never a 500
 * that reads as a fault here. Any other answer is the caller's to read.
 */
async function accountService(step: 'discovery' | 'par', request: () => Promise<Response>) {
  const unavailable = (facts: { errorType?: string; status?: number }) => {
    log('warn', { code: 'ACCOUNT_SERVICE_UNAVAILABLE', step, ...facts });
    return new ApiError(503, 'ACCOUNT_SERVICE_UNAVAILABLE', 'The account service could not be reached. Try signing in again in a moment.', undefined, true);
  };
  let response: Response;
  try { response = await request(); }
  catch (error) {
    // oauth4webapi's own argument checks (a TypeError with an ERR_ code) are a fault here, not the service's.
    if (error instanceof ApiError || typeof (error as { code?: unknown } | null)?.code === 'string') throw error;
    throw unavailable({ errorType: error instanceof Error ? error.name : typeof error });
  }
  if (response.status >= 500 || response.status === 429) { await response.body?.cancel().catch(() => {}); throw unavailable({ status: response.status }); }
  return response;
}

// The issuer's discovery document and our client key, kept by this isolate for 10 minutes: every sign-in read them
// before, a round trip to the account service each. Keeping the same metadata object also lets oauth4webapi keep the
// issuer's JWKS (5 minutes), which it caches per metadata object, so an ID token's signature check stops fetching it.
type Provider = { metadata: oidc.AuthorizationServer; client: oidc.Client; authentication: oidc.ClientAuth; callback: string; options: { signal: () => AbortSignal } };
const PROVIDER_TTL_MS = 600_000;
/** How the dashboard's client proves itself at the issuer's endpoints: its client secret in the request body
 * (client_secret_post), or an ES256 assertion signed with its P-256 private JWK (private_key_jwt). */
export async function clientAuthentication(client: NonNullable<Runtime['config']['accountClient']>): Promise<oidc.ClientAuth> {
  if (client.clientSecret !== undefined) return oidc.ClientSecretPost(client.clientSecret);
  const jwk = JSON.parse(client.privateKey) as JsonWebKey & {kid:string};
  const signing = await crypto.subtle.importKey('jwk', jwk, {name:'ECDSA', namedCurve:'P-256'}, false, ['sign']);
  return oidc.PrivateKeyJwt({ key: signing, kid: jwk.kid });
}
let cachedProvider: { key: string; at: number; value: Promise<Provider> } | null = null;
async function provider(runtime: Runtime, metrics?: AccountRequestMetrics): Promise<Provider> {
  const { accountIssuer, accountClient, publicUrl } = runtime.config;
  if (!accountIssuer || !accountClient) throw new ApiError(503, 'AUTH_NOT_CONFIGURED', 'Configure the OIDC client to enable dashboard sign-in.');
  // Kept per configuration: a changed client, key or required sign-in method (which decides whether pushed requests apply) reads it again.
  const key = JSON.stringify([accountIssuer, accountClient.id, accountClient.algorithm, accountClient.privateKey ?? null, accountClient.clientSecret ?? null, publicUrl, runtime.config.accountRequiredAcr ?? null]);
  const cached = cachedProvider?.key === key && Date.now() - cachedProvider.at < PROVIDER_TTL_MS ? cachedProvider.value : null;
  if (metrics) metrics.discoveryCacheHit = cached !== null; // Includes joining an in-flight discovery.
  if (cached) return cached;
  const value = (async () => {
    const issuer = new URL(accountIssuer);
    const options = { signal: () => AbortSignal.timeout(6000) };
    const metadata = await oidc.processDiscoveryResponse(issuer, await accountService('discovery', () => oidc.discoveryRequest(issuer, options)));
    const client: oidc.Client = { client_id: accountClient.id, id_token_signed_response_alg: accountClient.algorithm };
    const authentication = await clientAuthentication(accountClient);
    const callback = new URL('/api/auth/callback/account',publicUrl).href;
    return { metadata, client, authentication, callback, options };
  })();
  cachedProvider = { key, at: Date.now(), value };
  // A failed read is not kept: the next sign-in asks again.
  value.catch(() => { if (cachedProvider?.value === value) cachedProvider = null; });
  return value;
}
// The account service's latest DPoP nonce: each sign-in proves its code exchange with a new key, which knew no nonce, so the
// service refused the first exchange (use_dpop_nonce) and it was sent again. A new key's first proof now carries the nonce
// the service last gave this isolate (a freshness value of the service's, not tied to a key); a stale one is refused and
// retried as before. Read from every answer (customFetch), put in a proof only when it has none (modifyAssertion).
let dpopNonce: { origin: string; value: string } | null = null;
const nonceFetch = async (url: string, init: RequestInit) => {
  const response = await fetch(url, init), value = response.headers.get('dpop-nonce');
  if (value) dpopNonce = { origin: new URL(url).origin, value };
  return response;
};
const seededProof = (origin: string) => ({ [oidc.modifyAssertion]: (_header: Record<string, unknown>, payload: Record<string, unknown>) => {
  if (payload.nonce === undefined && dpopNonce?.origin === origin) payload.nonce = dpopNonce.value;
} });

// A browser keeps one session per account it connected, in its own cookie (a slot): `nightmail.session_token` (slot 0, the
// name single-account builds used) and `session_token.1` to `.4`. Each request acts as exactly one of them, the account
// named by X-Nightmail-Account (one per tab) or, without the header, the browser's default (`nightmail.account`). Separate
// cookies, rather than one cookie listing every session, mean signing in, signing out or a session expiring only ever
// writes that account's own cookie: two tabs changing different accounts at once can't lose or bring back each other's
// session, and each cookie carries its own expiry.
export const MAX_ACCOUNTS = 5;
const accountId = /^[A-Za-z0-9._:-]{1,200}$/;
const POPUP_PATH = '/signed-in/';
type Jar = { slots: { slot: number; hash: string }[]; selected: string | null; preferred: string | null };
const cookieValue = (headers: Headers, name: string) => {
  const found = headers.get('cookie')?.split(';').map(c => c.trim()).filter(c => c.startsWith(`${name}=`)) ?? [];
  return found.length === 1 ? found[0]!.slice(name.length + 1) : null;
};
const slotName = (slot: number) => slot ? `session_token.${slot}` : 'session_token';
async function sessionJar(runtime: Runtime, headers: Headers): Promise<Jar> {
  const slots: Jar['slots'] = [];
  for (let slot = 0; slot < MAX_ACCOUNTS; slot++) {
    const token = readCookie(runtime, headers, slotName(slot));
    if (token && /^[A-Za-z0-9_-]{43}$/.test(token)) slots.push({ slot, hash: await digest(token) });
  }
  // An unknown or malformed account name matches no session: the request is refused rather than acting as another account.
  const header = requestHeader(headers, 'account'), preferred = readCookie(runtime, headers, 'account');
  return { slots, selected: header === null ? null : accountId.test(header) ? header : '', preferred: preferred && accountId.test(preferred) ? preferred : null };
}
const hashes = (jar: Jar) => sql.param(jar.slots.map(s => s.hash));
/** The one session a request acts as: the tab's account, else the browser's default, else the first connected slot. */
function activeSession(runtime: Runtime, jar: Jar) {
  return sql`SELECT s.* FROM nightmail_sessions s WHERE s.token_hash=ANY(${hashes(jar)}::text[]) AND s.issuer=${runtime.config.accountIssuer} AND s.expires_at>now()
    ${jar.selected === null ? sql`` : sql`AND s.user_id=${jar.selected}`}
    ORDER BY (s.user_id=${jar.preferred ?? ''}) DESC, array_position(${hashes(jar)}::text[], s.token_hash) LIMIT 1`;
}
/** Every account with a live session in this browser, in slot order, and the dead slots to clear. */
async function connectedAccounts(runtime: Runtime, jar: Jar, db: DbExecutor = runtime.db) {
  if (!jar.slots.length) return { accounts: [] as { slot: number; hash: string; id: string; name: string; email: string | null }[], dead: [] as number[] };
  const { rows } = await db.execute<{ token_hash: string; id: string; name: string; email: string | null }>(sql`SELECT s.token_hash,u.id,u.name,u.email
    FROM nightmail_sessions s JOIN nightmail_users u ON u.id=s.user_id WHERE s.token_hash=ANY(${hashes(jar)}::text[]) AND s.issuer=${runtime.config.accountIssuer} AND s.expires_at>now()`);
  const live = new Map(rows.map(row => [row.token_hash, row]));
  const accounts = jar.slots.flatMap(s => { const row = live.get(s.hash); return row ? [{ slot: s.slot, hash: s.hash, id: row.id, name: row.name, email: row.email }] : []; });
  return { accounts, dead: jar.slots.filter(s => !live.has(s.hash)).map(s => s.slot) };
}

// Count actual fetches, not calls into the OIDC library: signing can fail before a request goes out.
function countFetch(metrics: AccountRequestMetrics, key: 'parRequests' | 'tokenRequests', send: typeof nonceFetch) {
  let requests = 0;
  metrics[key] = requests;
  return (url: string, init: RequestInit) => {
    metrics[key] = ++requests;
    return send(url, init);
  };
}

export async function beginAccountLogin(runtime: Runtime, returnUrl: URL, peer: string, prompt?: 'select_account', method?: 'google',
  timings?: { name: string; durationMs: number }[], metrics: AccountRequestMetrics = {}) {
  const timer = (name: string) => {
    const start = performance.now();
    return () => { timings?.push({ name, durationMs: performance.now() - start }); };
  };
  const origin = new URL(runtime.config.publicUrl).origin;
  if (returnUrl.origin !== origin || returnUrl.username || returnUrl.password) throw loginFailed();
  const endReserve = timer('reserve-db');
  try { await reserveAuthState(runtime.db, await digest(peer)); } finally { endReserve(); }
  const endDiscovery = timer('oidc-discovery');
  let resolved: Provider;
  try { resolved = await provider(runtime, metrics); } finally { endDiscovery(); }
  const { metadata, client, authentication, callback, options } = resolved;
  const state = oidc.generateRandomState(), binding = oidc.generateRandomState();
  const verifier = oidc.generateRandomCodeVerifier(), nonce = oidc.generateRandomNonce();
  let params = new URLSearchParams({ client_id:client.client_id, response_type:'code', scope:'openid profile email', redirect_uri:callback,
    state, nonce, code_challenge_method:'S256', code_challenge:await oidc.calculatePKCECodeChallenge(verifier) });
  // Adding an account: the account service shows its chooser, and Nightmail learns only the account picked there.
  if (prompt) params.set('prompt', prompt);
  // The required authentication context, and the provider identity behind the sign-in (hosted: staff and what is bound
  // to an address are decided from it). The account service asks for a requested context's first method only, so an
  // installation that accepts several (hosted: GitHub, Google and email) requests none: the account service offers every
  // method it has, and the callback checks the one used. Staff tools ask for Google (`method`), the only proof of staff.
  const requiredAcr = runtime.config.accountRequiredAcr;
  if (method && requiredAcr && !requiredAcr.includes(METHOD_ACR[method])) throw loginFailed();
  const asked = method ? [METHOD_ACR[method]] : requiredAcr?.length === 1 ? requiredAcr : undefined;
  const idToken: Record<string, unknown> = {};
  if (asked) idToken.acr = {essential:true, values:asked};
  if (runtime.config.multiTenant || runtime.config.staffGoogleDomains.length) idToken[PROVIDER_IDENTITY_CLAIM] = {essential:true};
  if (Object.keys(idToken).length) params.set('claims', JSON.stringify({id_token:idToken}));
  if (metadata.pushed_authorization_request_endpoint) {
    const endPar = timer('oidc-par');
    try {
      const response = await accountService('par', () => oidc.pushedAuthorizationRequest(metadata, client, authentication, params, {
        ...options, [oidc.customFetch]: countFetch(metrics, 'parRequests', fetch),
      }));
      const pushed = await oidc.processPushedAuthorizationResponse(metadata, client, response);
      params = new URLSearchParams({client_id:client.client_id, request_uri:pushed.request_uri});
    } finally { endPar(); }
  } else if (metadata.require_pushed_authorization_requests) throw loginFailed();
  const url = new URL(metadata.authorization_endpoint!);
  if (url.protocol !== 'https:') throw loginFailed();
  for (const [key,value] of params) url.searchParams.set(key,value);
  const endInsert = timer('flow-insert-db');
  try {
    await runtime.db.execute(sql`INSERT INTO nightmail_login_flows(state_hash,cookie_hash,issuer,client_id,nonce,verifier,return_url,expires_at)
      VALUES (${await digest(state)},${await digest(binding)},${metadata.issuer},${client.client_id},${nonce},${verifier},${returnUrl.href},now()+make_interval(secs=>${SIGN_IN_SECONDS}::int))`);
  } finally { endInsert(); }
  return { url:url.href, binding };
}

// Every verified sign-in, refused or admitted: one row per subject for the operator (scripts/list-signin-attempts.ts),
// who may then bind that subject explicitly. The address and name are shown, never trusted.
async function recordAttempt(runtime: Runtime, claims: oidc.IDToken, upstream: ProviderIdentity | null, address: string | null, outcome: string,
  observed?: { email: string | null; network?: RequestNetwork }, refusal?: Refusal) {
  // Hosted, while abuse monitoring is on (src/operator/abuse/monitor.ts): what this sign-in shows, hashed here, rides the row this log
  // writes anyway. No other statement, connection or wait; the hourly job reads the log later. Off, the column is null.
  const noted = observed ? signInSignals(runtime.config, { outcome, provider: upstream, ...observed }) : null;
  const acr = typeof claims.acr === 'string' ? claims.acr.slice(0, 200) : null, name = typeof claims.name === 'string' ? claims.name.slice(0, 200) : null;
  if (outcome.startsWith('signed_in')) log('info', { code: 'SIGN_IN', outcome, subject: claims.sub, acr });
  // A refusal says which place it could have taken (held, open or none) and, for GitHub, what GitHub said of the address:
  // none, unverified, or verified and the same as the account's (the waitlist's) address or another. Never the address.
  else log('warn', { code: 'SIGN_IN_NOT_APPROVED', reason: outcome, subject: claims.sub, acr, place: refusal?.place ?? 'none',
    github: upstream?.provider !== 'github' ? undefined : !upstream.email ? 'none' : !upstream.emailVerified ? 'unverified'
      : !observed?.email ? 'verified' : upstream.email.toLowerCase() === observed.email.toLowerCase() ? 'same' : 'other' });
  await runtime.db.execute(sql`INSERT INTO nightmail_signin_attempts(issuer,subject,acr,provider,provider_hd,email,name,outcome,observed)
    VALUES(${claims.iss},${claims.sub},${acr},${upstream?.provider ?? null},${upstream?.hd ?? null},${address},${name},${outcome},${noted ? JSON.stringify(noted) : null}::jsonb)
    ON CONFLICT(issuer,subject) DO UPDATE SET acr=excluded.acr,provider=excluded.provider,provider_hd=excluded.provider_hd,email=excluded.email,
      name=excluded.name,outcome=excluded.outcome,observed=excluded.observed,attempts=nightmail_signin_attempts.attempts+1,last_at=now()`).catch(() => {});
}

// The waitlist (migration 366): a verified address nothing admitted, one row per address, every attempt counted. An
// address that is already a verified user's isn't added. True when the address is on it now.
async function joinWaitlist(runtime: Runtime, email: string, name: string | null) {
  const { rowCount } = await runtime.db.execute(sql`INSERT INTO nightmail_waitlist(email,name) SELECT lower(${email}),${name}
    WHERE NOT EXISTS (SELECT FROM nightmail_users WHERE email_verified AND lower(email)=lower(${email}))
    ON CONFLICT(email) DO UPDATE SET name=coalesce(excluded.name,nightmail_waitlist.name),attempts=nightmail_waitlist.attempts+1,last_at=now()`);
  return !!rowCount;
}

// One retry when the server asks for a DPoP nonce: the handle stored it from the refusal.
async function retryDPoPNonce<T>(attempt: () => Promise<T>) {
  try { return await attempt(); } catch (error) { if (!oidc.isDPoPNonceError(error)) throw error; return attempt(); }
}

class AccountLimit extends Error {}
/** The callback names no sign-in this browser started, or one already finished: a browser that asks for the same callback
 * twice gets this the second time. */
class FlowGone extends Error {}
export async function finishAccountLogin(runtime: Runtime, url: URL, binding: string, jar: Jar = { slots: [], selected: null, preferred: null }, onFlow?: (returnUrl: string) => void, network?: RequestNetwork, timings?: { name: string; durationMs: number }[], metrics: AccountRequestMetrics = {}) {
  // Where a sign-in's time goes, on its request log (timings): the account service's round trips and our own writes.
  const phase = async <T>(name: string, work: () => Promise<T>) => { const started = performance.now(); try { return await work(); } finally { timings?.push({ name, durationMs: performance.now() - started }); } };
  const state = url.searchParams.get('state');
  if (!state || state.length > 256 || !binding || binding.length > 256) throw new FlowGone();
  const stateHash = await digest(state), bindingHash = await digest(binding);
  const {rows:[flow]} = await phase('flow-db', () => runtime.db.execute<{nonce:string;verifier:string;return_url:string}>(sql`
    DELETE FROM nightmail_login_flows WHERE state_hash=${stateHash} AND cookie_hash=${bindingHash}
      AND issuer=${runtime.config.accountIssuer} AND client_id=${runtime.config.accountClient?.id} AND expires_at>now() RETURNING nonce,verifier,return_url`));
  if (!flow) throw new FlowGone();
  onFlow?.(flow.return_url);
  const { metadata, client, authentication, callback, options: base } = await phase('oidc-discovery', () => provider(runtime));
  const options = { ...base, [oidc.customFetch]: nonceFetch };
  const params = oidc.validateAuthResponse(metadata, client, url, state);
  // The account service refuses a first-party client's code exchange without a DPoP proof (invalid_dpop_proof) and
  // asks for its nonce first (use_dpop_nonce). One ephemeral key per sign-in proves the exchange and the userinfo
  // read; an issuer that doesn't advertise DPoP gets none.
  const DPoP = metadata.dpop_signing_alg_values_supported?.includes('ES256') ? oidc.DPoP(client, await oidc.generateKeyPair('ES256'), seededProof(new URL(metadata.token_endpoint ?? metadata.issuer).origin)) : undefined;
  const tokenFetch = countFetch(metrics, 'tokenRequests', nonceFetch);
  const { response, tokens } = await phase('oidc-token', () => retryDPoPNonce(async () => {
    const response = await oidc.authorizationCodeGrantRequest(metadata, client, authentication, params, callback, flow.verifier, { ...options, DPoP, [oidc.customFetch]: tokenFetch });
    return { response, tokens: await oidc.processAuthorizationCodeResponse(metadata, client, response, {requireIdToken:true,expectedNonce:flow.nonce}) };
  }));
  await phase('oidc-signature', () => oidc.validateApplicationLevelSignature(metadata, response, options));
  const claims = oidc.getValidatedIdTokenClaims(tokens)!;
  const requiredAcr = runtime.config.accountRequiredAcr;
  const needUserInfo = (claims.email === undefined || claims.email_verified === undefined || !providerIdentity(claims)) && !!metadata.userinfo_endpoint;
  const bound = tokens.token_type === 'dpop' ? { DPoP } : {};
  const profile = needUserInfo
    ? await phase('oidc-userinfo', () => retryDPoPNonce(async () => oidc.processUserInfoResponse(metadata, client, claims.sub, await oidc.userInfoRequest(metadata, client, tokens.access_token, { ...options, ...bound }))))
    : claims;
  const address = verifiedEmail.safeParse(profile.email).data ?? null;
  const emailAtLogin = profile.email_verified === true ? address : null;
  const upstream = providerIdentity(claims) ?? providerIdentity(profile as Record<string, unknown>);
  if (requiredAcr && (typeof claims.acr !== 'string' || !requiredAcr.includes(claims.acr))) {
    await recordAttempt(runtime, claims, upstream, address, 'method_required');
    throw new AuthenticationMethodRequired();
  }
  const returnUrl = new URL(flow.return_url);
  if (returnUrl.origin !== new URL(runtime.config.publicUrl).origin) throw loginFailed();
  // The invitation the page signing in carries, on any path: its link is /overview?invitation=… (workspaces.ts acceptUrl),
  // and the dashboard signs in with the page it is on as the return URL. It names an ID only; pendingInvitation checks
  // that it is for the address this sign-in proves.
  const invitation = returnUrl.searchParams.get('invitation');
  // A sign-in link (signups.ts sendSigninLink) rides in the return URL the same way: /overview?link=…, or a support email's
  // Continue page (/support/continue/…?link=…).
  const link = returnUrl.searchParams.get('link');
  // Identity is (issuer, subject). An email address is display and contact data only: it never links a subject to an
  // existing user. The account service gives an account one subject whichever of its linked methods (GitHub, Google)
  // signs in, so a person who uses both stays one user here; an account it keeps apart is another user.
  const staff = isStaffSignIn(runtime.config, claims.acr, upstream);
  // What is bound to an address (an invitation; the session's verified_email, which accepting one and claiming an emailed
  // support request read) needs a sign-in that proves its mailbox now: hosted, an emailed link or code, or Google for a
  // Google-hosted mailbox (provenMailbox).
  const mailbox = runtime.config.multiTenant ? provenMailbox(claims.acr, upstream, emailAtLogin) : emailAtLogin;
  const session = oidc.generateRandomState();
  let admitted = 'signed_in', slot = 0, userId = '', signedUp = false, created: string | null = null;
  try {
    await phase('signin-db', () => runtime.db.transaction(async db => {
      await db.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${JSON.stringify([claims.iss,claims.sub])},83062))`);
      const existing = await db.execute<{user_id:string}>(sql`SELECT user_id FROM nightmail_oidc_identities WHERE issuer=${claims.iss} AND subject=${claims.sub} FOR SHARE`);
      userId = existing.rows[0]?.user_id ?? '';
      if (!userId) {
        // A new subject is admitted only by a sub-bound decision: hosted staff (the provider identity, see
        // account-policy.ts), the invitation link it followed, a place under the operator's sign-up limit, or a
        // self-hosted subject allowlist. Operators bind anyone else by subject (a nightmail_oidc_identities row).
        // Only the invitation and the sign-up limit read the address, in a mailbox this sign-in proves (provenMailbox: an
        // emailed link or code, or a Google-hosted mailbox; never GitHub or a password): an invitation's target, or the
        // address a place was held for. Hosted, nothing is admitted without a verified address, whichever method signed in.
        if (runtime.config.multiTenant && !emailAtLogin) throw new NotAdmitted('email_unverified');
        const selfHosted = !runtime.config.multiTenant && runtime.config.allowedSubjects.includes(claims.sub);
        const invited = runtime.config.multiTenant && !staff && !!invitation && !!mailbox && await pendingInvitation(db, mailbox, invitation);
        // Signing up on its own (signups.ts): hosted, without an invitation link, while a place is held for an address this
        // sign-in shows, or open: the mailbox it proves, the address the sign-in link it followed was emailed to, or the
        // GitHub account's verified primary address. At the limit it is refused as before, and joins the waitlist.
        const own = runtime.config.multiTenant && !staff && !invitation;
        const linked = own && link ? await spendSigninLink(db, runtime.config, link) : null, github = own ? githubVerifiedAddress(claims.acr, upstream) : null;
        const signup = own && (mailbox || linked || github) ? await takePlace(db, [mailbox, linked, github]) : null;
        // GitHub without a verified primary address, or a password, shows nothing of its address: when a place is held for
        // it or open, the refusal offers a sign-in link to it.
        if (!staff && !invited && !selfHosted && !signup) throw new NotAdmitted(invitation ? 'invitation' : 'not_approved', {
          place: own && !mailbox && !!emailAtLogin ? await placeReady(db, emailAtLogin) : null, staleLink: own && !!link && !linked });
        userId = crypto.randomUUID();
        const name = typeof claims.name === 'string' && claims.name.trim() ? claims.name.slice(0,200) : address ?? `${productName} user`;
        if (emailAtLogin) await db.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(lower(${emailAtLogin}),80324))`);
        // The address is display and contact data. Verified addresses stay unique; a taken one is stored unverified.
        await db.execute(sql`INSERT INTO nightmail_users(id,name,email,email_verified) VALUES(${userId},${name},${address}::text,
          ${!!emailAtLogin} AND NOT EXISTS(SELECT FROM nightmail_users WHERE email_verified AND lower(email)=lower(${address}::text)))`);
        await db.execute(sql`INSERT INTO nightmail_oidc_identities(issuer,subject,user_id) VALUES(${claims.iss},${claims.sub},${userId})`);
        admitted = `signed_in:${staff ? 'staff' : invited ? 'invitation' : signup ? 'signup' : 'subject'}`;
        log('info', { code: 'SIGN_IN_USER_CREATED', userId, subject: claims.sub, admission: admitted });
        if (signup) { await recordSignup(db, userId, signup, typeof claims.name === 'string' ? claims.name : null); signedUp = true; }
        if (runtime.config.multiTenant) {
          const onboarded = await onboardNewUser(db,{id:userId,email:staff ? emailAtLogin : mailbox,name},staff || !!signup,runtime.config.regions[0]!,invitation,runtime.config);
          if (!onboarded) throw new NotAdmitted('invitation');
          if (typeof onboarded === 'string') created = onboarded;
        } else if (runtime.config.defaultWorkspaceOwners === '*' || runtime.config.defaultWorkspaceOwners.includes(claims.sub)) {
          await db.execute(sql`INSERT INTO workspace_members(id,user_id,workspace_id,role) VALUES(${crypto.randomUUID()},${userId},'default','owner')`);
        }
      }
      // Serialize email ownership changes separately from the stable subject. A
      // conflicting address must never transfer somebody else's user or memberships. An address the provider doesn't
      // vouch for (email_verified) never replaces a verified one: support and invitations read that as the person's.
      if (emailAtLogin) await db.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(lower(${emailAtLogin}),80324))`);
      const updated = await db.execute(sql`WITH observed AS (
        SELECT ${address}::text AS email, (${!!emailAtLogin} AND NOT EXISTS(SELECT FROM nightmail_users WHERE id<>${userId}
          AND email_verified AND lower(email)=lower(${address}))) AS verified
      ) UPDATE nightmail_users u SET email=o.email,email_verified=o.verified,updated_at=now() FROM observed o
        WHERE u.id=${userId} AND (u.email,u.email_verified) IS DISTINCT FROM (o.email,o.verified) AND (${!!emailAtLogin} OR NOT u.email_verified) RETURNING u.id`);
      if(updated.rowCount) await db.execute(sql`DELETE FROM nightmail_sessions WHERE user_id=${userId}`);
      // A support email's sign-in link (support-conversations.ts) it followed proves the mailbox it went to when that is the
      // account's verified address, as an emailed link of the account service's does: spent here, so a sign-in refused
      // after all, or another account's, leaves it unspent. It admits nobody: only an account already here gets it.
      const proven = existing.rows.length && link && emailAtLogin && runtime.config.multiTenant && mailbox !== emailAtLogin.toLowerCase()
        ? await spendSupportLink(db, runtime.config, link, emailAtLogin) ?? mailbox : mailbox;
      // This sign-in proves the account's address is a mailbox its person reads now: recorded for email support, which
      // speaks for the account only within MAILBOX_PROOF_DAYS of such a proof (account-policy.ts mailboxProven).
      if (proven) await db.execute(sql`UPDATE nightmail_users SET mailbox_proved=${proven},mailbox_proved_at=now() WHERE id=${userId} AND email_verified AND lower(email)=lower(${proven})`);
      // The account's own slot when this browser already has it (signing in again replaces that session), else the
      // first slot without a live session. A sixth account is refused before anything is written.
      const { accounts } = await connectedAccounts(runtime, jar, db);
      const same = accounts.filter(account => account.id === userId);
      const free = Array.from({ length: MAX_ACCOUNTS }, (_, i) => i).find(i => !accounts.some(account => account.slot === i));
      if (!same.length && free === undefined) throw new AccountLimit();
      slot = same[0]?.slot ?? free!;
      if (same.length) await db.execute(sql`DELETE FROM nightmail_sessions WHERE token_hash=ANY(${sql.param(same.map(account => account.hash))}::text[])`);
      await db.execute(sql`INSERT INTO nightmail_sessions(token_hash,user_id,issuer,subject,verified_email,staff,expires_at) VALUES
        (${await digest(session)},${userId},${claims.iss},${claims.sub},${proven ?? null},${staff},now()+interval '7 days')`);
    }));
  } catch (error) {
    if (!(error instanceof NotAdmitted)) throw error;
    await recordAttempt(runtime, claims, upstream, address, error.reason, { email: emailAtLogin, network }, error.refusal);
    // Hosted, and no invitation: the verified address joins the waitlist, and the refusal says we'll email it at launch.
    // Without a verified address, or when the write fails, nothing is promised.
    if (error.reason === 'not_approved' && runtime.config.multiTenant && emailAtLogin) {
      const name = [claims.name, profile.name].find((value): value is string => typeof value === 'string' && value.trim() !== '')?.trim().slice(0, 200) ?? null;
      if (await joinWaitlist(runtime, emailAtLogin, name).catch(() => false)) {
        // Where it waits, only when no place is ready for it: then the screen offers the way to take that one instead.
        const position = error.refusal.place ? null : await waitlistPosition(runtime.db, emailAtLogin).catch(() => null);
        throw new Waitlisted(emailAtLogin.toLowerCase(), error.refusal, position);
      }
    }
    throw loginFailed();
  }
  // A new workspace with a built-in domain gets its Hosted connection, its domain and their SES setup right after this
  // answers (startHostedMailAfter), so the domain is ready when onboarding opens: its first /v1/me waits for the rows.
  // Never fails or slows the sign-in: onboarding starts Hosted mail itself if this couldn't.
  if (created && runtime.config.multiTenant && runtime.config.builtinDomain) {
    const workspaceId = created, context = { actor: { type: 'member' as const, id: userId, userId, via: 'dashboard' as const }, requestId: null, ipNetwork: null, userAgent: null };
    void wrapModuleLoad(() => import('../ses/byo/connections.js')).then(m => m.startHostedMailAfter(runtime, workspaceId, context))
      .catch(e => { logError(e, { code: 'HOSTED_MAIL_START_FAILED', workspaceId }); });
  }
  await phase('attempt-db', () => recordAttempt(runtime, claims, upstream, address, admitted, { email: emailAtLogin, network }));
  // A sign-up is told to the operators (operator-alerts.ts) once it has committed, so the card can't block or fail it.
  // So is a sign-up that left ten or fewer places open, or none (signupPlacesAlert: once per level). After the answer
  // where the Worker can (deferNudge): Slack's latency is no part of the sign-up's.
  if (signedUp && runtime.config.operatorSlackWebhookUrl) {
    const tell = async (rt: Runtime) => {
      const alerts = await import('../operator/alerts.js');
      await readPlaces(rt.db).then(places => alerts.alertNewSignup(rt, rt.db, userId, places)).catch(() => false);
      await alerts.signupPlacesAlert(rt);
    };
    if (runtime.deferNudge) runtime.deferNudge(tell); else await tell(runtime);
  }
  // Admitted with a verified address: nothing is left to tell it at launch.
  if (emailAtLogin && runtime.config.multiTenant) await runtime.db.execute(sql`DELETE FROM nightmail_waitlist WHERE email=lower(${emailAtLogin})`).catch(() => {});
  return {session, slot, userId, returnUrl:returnUrl.href};
}

// Cookies are named nightmail.* (__Host- on HTTPS). A browser that still holds the bane.* cookies from before the rename
// is read through them, and its next dashboard request moves them over (migrateLegacyCookies): nobody is signed out.
// bane.*: remove after rename cleanup.
const cookieHost = (runtime: Runtime) => runtime.config.publicUrl.startsWith('https:') ? '__Host-' : '';
const cookieName = (runtime: Runtime, name: string) => `${cookieHost(runtime)}nightmail.${name}`;
const legacyCookieName = (runtime: Runtime, name: string) => `${cookieHost(runtime)}bane.${name}`;
const readCookie = (runtime: Runtime, headers: Headers, name: string) => cookieValue(headers, cookieName(runtime, name)) ?? cookieValue(headers, legacyCookieName(runtime, name));
const cookieOptions = (runtime: Runtime, maxAge: number) => ({ httpOnly:true, secure:runtime.config.publicUrl.startsWith('https:'), sameSite:'Lax' as const, path:'/', maxAge });
/** Clears a cookie under its current name and, when the browser still has it, its pre-rename one. */
const clearCookie = (c: Ctx, name: string) => {
  setCookie(c, cookieName(c.env, name), '', cookieOptions(c.env, 0));
  if (cookieValue(c.req.raw.headers, legacyCookieName(c.env, name)) !== null) setCookie(c, legacyCookieName(c.env, name), '', cookieOptions(c.env, 0));
};
const SESSION_SECONDS = 604800;

/** Moves a browser's pre-rename bane.* session and default-account cookies to nightmail.*, once, without signing it out. */
export function migrateLegacyCookies(c: Ctx) {
  for (const name of [...Array.from({ length: MAX_ACCOUNTS }, (_, slot) => slotName(slot)), 'account']) {
    const legacy = cookieValue(c.req.raw.headers, legacyCookieName(c.env, name));
    if (legacy === null) continue;
    if (cookieValue(c.req.raw.headers, cookieName(c.env, name)) === null) setCookie(c, cookieName(c.env, name), legacy, cookieOptions(c.env, SESSION_SECONDS));
    setCookie(c, legacyCookieName(c.env, name), '', cookieOptions(c.env, 0));
  }
}

/** The session this request acts as, or null. A tab naming an account this browser has no live session for gets null. */
async function currentSession(runtime: Runtime, headers: Headers, db: DbExecutor = runtime.db) {
  const jar = await sessionJar(runtime, headers);
  if (!jar.slots.length) return null;
  const { rows: [row] } = await db.execute<{ token_hash: string; user_id: string; subject: string; staff: boolean }>(activeSession(runtime, jar));
  return row ?? null;
}

export async function accountSessionUser(runtime: Runtime, headers: Headers, requireCurrentEmail = false) {
  const jar = await sessionJar(runtime, headers);
  if (!jar.slots.length) return null;
  const {rows:[user]} = await runtime.db.execute<{id:string;email:string}>(sql`SELECT u.id,u.email FROM (${activeSession(runtime, jar)}) s
    JOIN nightmail_users u ON u.id=s.user_id ${requireCurrentEmail ? sql`WHERE u.email_verified AND lower(u.email)=lower(s.verified_email)` : sql``}`);
  return user ?? null;
}

/** The address the current dashboard session's sign-in proved a mailbox (account-policy.ts provenMailbox), or null. */
export async function accountSessionMailbox(runtime: Runtime, headers: Headers) {
  const jar = await sessionJar(runtime, headers);
  if (!jar.slots.length) return null;
  const { rows: [row] } = await runtime.db.execute<{ verified_email: string | null }>(sql`SELECT s.verified_email FROM (${activeSession(runtime, jar)}) s`);
  return row?.verified_email ?? null;
}

/** The current dashboard session's subject and hosted staff status (decided at sign-in from the provider identity). */
export async function accountSessionPolicy(runtime: Runtime, headers: Headers) {
  const row = await currentSession(runtime, headers);
  return row && { subject: row.subject, staff: row.staff };
}

const signedOut = () => new ApiError(401, 'ACCOUNT_SIGNED_OUT', `This account is no longer signed in to ${productName} in this browser.`);
export async function accountSessionActor(runtime: Runtime, headers: Headers): Promise<Actor|null> {
  return resolveAccountSessionActor(runtime, headers, runtime.db, true);
}

/** Revalidate a parked dashboard facet request in its fresh read-only snapshot. A retry is not a workspace selection. */
export async function accountSessionActorOnFacetRetry(runtime: Runtime, headers: Headers, db: DbExecutor): Promise<Actor|null> {
  return resolveAccountSessionActor(runtime, headers, db, false);
}

async function resolveAccountSessionActor(runtime: Runtime, headers: Headers, db: DbExecutor, rememberSelection: boolean): Promise<Actor|null> {
  const jar = await sessionJar(runtime, headers);
  if (!jar.slots.length) return null;
  const selected = requestHeader(headers, 'workspace');
  const {rows:[m]} = await db.execute<{id:string;email:string;name:string;workspace:string;role:string;staff:boolean}>(sql`
    WITH active AS MATERIALIZED (${activeSession(runtime, jar)}),
    member AS (SELECT u.id,u.email,u.name,m.workspace_id AS workspace,m.role,s.staff FROM active s JOIN nightmail_users u ON s.user_id=u.id
      JOIN workspace_members m ON m.user_id=u.id WHERE m.role IN ('owner','admin','member')
      ${runtime.config.multiTenant ? sql`` : sql`AND m.role IN ('owner','admin') AND ${JSON.stringify(runtime.config.allowedSubjects)}::jsonb ? s.subject`}
      ${selected && runtime.config.multiTenant ? sql`AND m.workspace_id=${selected}` : sql``}
      ORDER BY (m.workspace_id=u.selected_workspace_id) DESC NULLS LAST,m.created_at,m.id LIMIT 1
    )${rememberSelection ? sql`, selected AS (UPDATE nightmail_users u SET selected_workspace_id=member.workspace FROM member WHERE u.id=member.id AND u.selected_workspace_id IS DISTINCT FROM member.workspace)` : sql``}
    SELECT * FROM member`);
  if (!m) {
    const session = await currentSession(runtime, headers, db);
    // The tab's account was signed out, expired or revoked: refuse, never fall back to another account's session.
    if (!session) { if (jar.selected !== null) throw signedOut(); return null; }
    if (selected && runtime.config.multiTenant) throw new ApiError(403,'WORKSPACE_ACCESS_DENIED','This workspace is not available to your session.');
    return null;
  }
  return { keyId:`user_${m.id}`, email:m.email, name:m.name, workspaceId:m.workspace, role:m.role, permissions:m.role==='member'?['read','send']:['manage'], domains:[],credential:'dashboard', staff:m.staff };
}

/**
 * A request without the tab's account acted as the browser default. When the default cookie named another account (one
 * signed out, expired or revoked since), it now names the account actually used, so a stale default never lingers.
 */
export function settleDefaultAccount(c: Ctx, userId: string) {
  if (requestHeader(c.req.raw.headers, 'account') !== null) return;
  const name = cookieName(c.env, 'account');
  if (readCookie(c.env, c.req.raw.headers, 'account') !== userId) setCookie(c, name, userId, cookieOptions(c.env, SESSION_SECONDS));
}

/** This browser's connected accounts, each with its own workspaces, read with that account's own session. */
async function accountList(runtime: Runtime, c: Ctx, jar: Jar, connection?: string) {
  const { accounts, dead } = await connectedAccounts(runtime, jar);
  // A session that expired or was revoked removes only its own account: clear just that cookie.
  for (const slot of dead) clearCookie(c, slotName(slot));
  const unique = accounts.filter((account, i) => accounts.findIndex(other => other.id === account.id) === i);
  const ids = sql.param(unique.map(account => account.id));
  const { rows: memberships } = unique.length ? await runtime.db.execute<{ user_id: string; id: string; name: string; slug: string; role: 'owner' | 'admin' | 'member' }>(sql`
    SELECT m.user_id,w.id,w.name,w.slug,m.role FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id
    WHERE m.user_id=ANY(${ids}::text[]) AND m.role IN ('owner','admin','member') ORDER BY w.name,w.id`) : { rows: [] };
  // Which connected account an MCP approval belongs to, so its page acts as that account and never as whichever is active.
  const owner = connection && unique.length ? (await runtime.db.execute<{ user_id: string }>(sql`SELECT user_id FROM nightmail_resource_grants WHERE id=${connection} AND user_id=ANY(${ids}::text[])`)).rows[0]?.user_id ?? null : null;
  const active = jar.selected !== null ? unique.find(account => account.id === jar.selected) : unique.find(account => account.id === jar.preferred) ?? unique[0];
  if (jar.selected === null && active && active.id !== jar.preferred) setCookie(c, cookieName(runtime, 'account'), active.id, cookieOptions(runtime, SESSION_SECONDS));
  return {
    accounts: unique.map(({ id, name, email }) => ({ id, name, email, workspaces: memberships.filter(m => m.user_id === id).map(({ id, name, slug, role }) => ({ id, name, slug, role })) })),
    active: active?.id ?? null, limit: MAX_ACCOUNTS, ...connection === undefined ? {} : { connection: { id: connection, account: owner } },
  };
}

/**
 * The dashboard origin of the host a request reached: an earlier origin this installation still serves
 * (PREVIOUS_PUBLIC_URLS) when the request was served on its host, else PUBLIC_URL's. Matched by host, so a TLS-terminating
 * proxy's http URL counts; a host that is neither (a proxy that rewrote Host) is PUBLIC_URL's, as before a switch.
 */
export function servedOrigin(runtime: Runtime, url: string) {
  const host = new URL(url).host;
  return runtime.config.previousOrigins?.find(origin => new URL(origin).host === host) ?? new URL(runtime.config.publicUrl).origin;
}
/**
 * Cookie-authenticated writes, signing in, switching and signing out: only the dashboard on the host the request reached
 * may ask. A tab still open on an earlier origin keeps working there; neither origin's page may act through the other.
 */
export function requireDashboardOrigin(runtime: Runtime, request: Request) {
  const origin = request.headers.get('origin'), served = servedOrigin(runtime, request.url);
  if (origin === served) return;
  const refusal = new ApiError(403,'CSRF_ORIGIN_INVALID','Use the dashboard.');
  // The request log says what kind of page asked (an embedded browser, an extension, another site), never which one.
  const site = request.headers.get('sec-fetch-site');
  refusal.origin = { originClass: originClass(origin, served), fetchSite: site && /^(?:same-origin|same-site|cross-site|none)$/.test(site) ? site : site ? 'other' : undefined };
  throw refusal;
}
/** An Origin header as a class: missing, null, an extension, another scheme, the same host on another scheme or port, another host of the same site, or another host. */
export function originClass(origin: string | null, served: string) {
  if (origin === null) return 'missing';
  if (origin === 'null') return 'null';
  let url: URL;
  try { url = new URL(origin); } catch { return 'invalid'; }
  if (/^(?:chrome|moz|safari-web|ms-browser)-extension:$/.test(url.protocol)) return 'extension';
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return 'other-scheme';
  const own = new URL(served), site = (host: string) => host.split('.').slice(-2).join('.');
  if (url.hostname === own.hostname) return url.protocol !== own.protocol ? 'same-host-other-scheme' : 'same-host-other-port';
  return site(url.hostname) === site(own.hostname) ? 'same-site-other-host' : 'other-host';
}

export async function accountBrowserRoute(c: Ctx) {
  const runtime = c.env, path = c.req.path, origin = new URL(runtime.config.publicUrl).origin;
  c.header('Cache-Control','no-store');
  if (c.req.method === 'POST') requireDashboardOrigin(runtime, c.req.raw);
  const jar = () => sessionJar(runtime, c.req.raw.headers);
  // An empty body is {} (earlier dashboards sign out without one).
  const body = async <T extends z.ZodType>(schema: T) => {
    const text = await c.req.text();
    let value: unknown = null;
    try { value = text.trim() ? JSON.parse(text) : {}; } catch { /* refused below */ }
    const input = schema.safeParse(value);
    if (!input.success) throw invalidAuthInput(input.error.issues, 'The request body is invalid.');
    return input.data as z.infer<T>;
  };
  if (path === '/api/auth/sign-in/account' && c.req.method === 'POST') {
    // method: staff tools ask for a Google sign-in (account-policy.ts), the only proof of staff.
    const input = z.object({ callbackURL:z.url().max(2048), prompt:z.literal('select_account').optional(), method:z.literal('google').optional() }).strict().safeParse(await c.req.json().catch(()=>null));
    if (!input.success) throw invalidAuthInput(input.error.issues,'Supply the dashboard return URL.');
    // A tab on an earlier origin signs in on the current one: it goes to the current origin's root, a constant built
    // from config alone (nothing of the request, so it can't be steered elsewhere). No flow starts on the earlier
    // origin. Remove after rename cleanup.
    if (servedOrigin(runtime, c.req.url) !== origin) return c.json({url:`${origin}/`});
    // A sixth account is refused before the account service is asked, on every sign-in; the callback checks again.
    if ((await connectedAccounts(runtime, await jar())).accounts.length >= MAX_ACCOUNTS) throw new ApiError(409,'ACCOUNT_LIMIT',`A browser can connect at most ${MAX_ACCOUNTS} accounts. Sign out of one to add another.`);
    const metrics: AccountRequestMetrics = {};
    c.set('accountRequestMetrics', metrics);
    const start = await beginAccountLogin(runtime,new URL(input.data.callbackURL),c.req.header(clientIpHeader) ?? 'unknown',input.data.prompt,input.data.method,c.get('serverTimings'),metrics).catch(error=>{
      const issue = loginIssue(error, runtime.config.accountRequiredAcr);
      if (issue) throw new ApiError(403,'SIGN_IN_DENIED',issue.message);
      throw error;
    });
    setCookie(c,cookieName(runtime,'login'),start.binding,cookieOptions(runtime,SIGN_IN_SECONDS));
    return c.json({url:start.url});
  }
  if (path === '/api/auth/callback/account' && c.req.method === 'GET') {
    const binding = readCookie(runtime,c.req.raw.headers,'login') ?? '';
    clearCookie(c,'login');
    let started: string | undefined;
    const metrics: AccountRequestMetrics = {};
    c.set('accountRequestMetrics', metrics);
    try {
      const { session,slot,userId,returnUrl } = await finishAccountLogin(runtime,new URL(c.req.url),binding,await jar(),url => { started = url; },requestNetwork(c.req.raw.headers),c.get('serverTimings'),metrics);
      setCookie(c,cookieName(runtime,slotName(slot)),session,cookieOptions(runtime,SESSION_SECONDS));
      // The account just signed in becomes this browser's default, and the page it returns to opens as it.
      setCookie(c,cookieName(runtime,'account'),userId,cookieOptions(runtime,SESSION_SECONDS));
      if (cookieValue(c.req.raw.headers,cookieName(runtime,'waitlist')) !== null) clearCookie(c,'waitlist');
      const target = new URL(returnUrl);
      target.searchParams.set('account', userId);
      // A sign-in link is spent or no longer needed: the page opens without it.
      target.searchParams.delete('link');
      // A signed-out page's analytics session (docs/analytics.md): linked to the account here, and never shown to the browser.
      const analyticsSession = target.searchParams.get(ANALYTICS_SESSION_PARAM);
      if (analyticsSession !== null) {
        target.searchParams.delete(ANALYTICS_SESSION_PARAM);
        // After the answer where the Worker can: it is an object write, and best-effort anyway.
        const record = async (rt: Runtime) => { await (await import('../analytics/routes.js')).recordSignIn(rt, analyticsSession, userId, target.pathname); };
        if (runtime.deferNudge) runtime.deferNudge(record); else await record(runtime);
      }
      return c.redirect(target.href,303);
    } catch (error) {
      // The same callback again (production saw one 120 ms after a refusal): the sign-in is spent, but the waitlist cookie
      // that refusal set says how it ended, so the browser lands on the waitlist screen and its sign-in link offer again,
      // not on "Sign-in didn't finish".
      const repeat = error instanceof FlowGone && readCookie(runtime,c.req.raw.headers,'waitlist') !== null;
      const issue = error instanceof AccountLimit ? {reason:'account_limit'} : error instanceof Waitlisted || repeat ? {reason:'waitlist'} : loginIssue(error, runtime.config.accountRequiredAcr);
      // The waitlist screen names the address it joined: readable by the page, for 10 minutes.
      if (error instanceof Waitlisted) setCookie(c,cookieName(runtime,'waitlist'),error.email,{...cookieOptions(runtime,600),httpOnly:false});
      // What failed, never a token or a claim: the error class, the issuer's error code and the library's message.
      const failure = error as { name?: string; error?: unknown; status?: unknown; message?: unknown };
      log('warn', { code: 'SIGN_IN_DENIED', reason: issue?.reason ?? (error instanceof FlowGone ? 'flow_gone' : error instanceof ApiError ? error.code : 'error'), repeat: repeat || undefined, errorType: failure?.name,
        issuerError: typeof failure?.error === 'string' ? failure.error.slice(0, 80) : undefined, issuerStatus: typeof failure?.status === 'number' ? failure.status : undefined,
        detail: error instanceof ApiError || error instanceof AccountLimit || error instanceof Waitlisted || error instanceof FlowGone ? undefined : String(failure?.message ?? '').slice(0, 200) });
      // An account added in a popup reports back to the page that opened it; every other failure lands on the homepage,
      // where a visitor's sign-in starts, with what went wrong.
      const back = started && new URL(started).pathname === POPUP_PATH ? new URL(started) : new URL(`${origin}/`);
      back.searchParams.set('auth', issue?.reason ?? 'error');
      // The waitlist screen says how to take a place held for the address (place=held: a sign-in link to it) or open
      // (place=ready), and that a sign-in link it followed no longer works (link=expired).
      if (error instanceof Waitlisted && error.refusal.place) back.searchParams.set('place', error.refusal.place === 'held' ? 'held' : 'ready');
      if (error instanceof Waitlisted && error.refusal.staleLink) back.searchParams.set('link', 'expired');
      // position=N: where the address waits, 1 next (signups.ts waitlistPosition).
      if (error instanceof Waitlisted && error.position) back.searchParams.set('position', String(error.position));
      return c.redirect(back.href,303);
    }
  }
  if (path === '/api/auth/sign-in/link' && c.req.method === 'POST') {
    // The waitlist screen asks for a sign-in link to an address with a place (signups.ts sendSigninLink). The answer is
    // the same whether one is sent or not, so it says nothing of an address. Requests have their own allowance per
    // browser, as many as pending sign-ins: someone who retried signing in until that ran out (production saw it) can
    // still ask for a link.
    if (!runtime.config.multiTenant) throw new ApiError(404,'NOT_FOUND','Authentication endpoint was not found.');
    const { email } = await body(z.object({ email: verifiedEmail }).strict());
    await reserveAuthState(runtime.db, await digest(`signin-link:${c.req.header(clientIpHeader) ?? 'unknown'}`));
    // Making a link writes more than finding no held place, so the answer waits until a fixed time after the request, and
    // a failure is logged rather than answered: neither its timing nor its status says whether a place is held.
    const answerAt = Date.now() + LINK_ANSWER_MS;
    await sendSigninLink(runtime, email).catch(error => log('error', { code: 'SIGNIN_LINK_FAILED', errorType: error instanceof Error ? error.name : typeof error }));
    await new Promise(resolve => setTimeout(resolve, Math.max(0, answerAt - Date.now())));
    return c.json({ requested: true }, 202);
  }
  if (path === '/api/auth/accounts' && c.req.method === 'GET') {
    const connection = c.req.query('connection');
    if (connection !== undefined && !/^[A-Za-z0-9_-]{1,200}$/.test(connection)) throw new ApiError(422,'AUTH_INPUT_INVALID','The connection ID is invalid.');
    return c.json(await accountList(runtime, c, await jar(), connection));
  }
  if (path === '/api/auth/accounts/switch' && c.req.method === 'POST') {
    // Only the browser's default (for new tabs and links) is stored; each tab sends its own account with X-Nightmail-Account.
    const { account } = await body(z.object({ account: z.string().regex(accountId) }).strict());
    const { accounts } = await connectedAccounts(runtime, await jar());
    if (!accounts.some(connected => connected.id === account)) throw signedOut();
    setCookie(c,cookieName(runtime,'account'),account,cookieOptions(runtime,SESSION_SECONDS));
    return c.json({account});
  }
  if (path === '/api/auth/sign-out' && c.req.method === 'POST') {
    // {} signs out of the account this request acts as (the tab's, or the default); {account} of that one; {all:true} of every one.
    const input = await body(z.object({ account: z.string().regex(accountId).optional(), all: z.literal(true).optional() }).strict());
    const browser = await jar();
    const { accounts } = await connectedAccounts(runtime, browser);
    const target = input.all ? null : input.account ?? (await currentSession(runtime, c.req.raw.headers))?.user_id;
    const leaving = input.all ? browser.slots : browser.slots.filter(s => accounts.some(account => account.hash === s.hash && account.id === target));
    if (leaving.length) await runtime.db.execute(sql`DELETE FROM nightmail_sessions WHERE token_hash=ANY(${sql.param(leaving.map(s => s.hash))}::text[])`);
    for (const s of leaving) clearCookie(c,slotName(s.slot));
    const remaining = accounts.filter(account => !leaving.some(s => s.slot === account.slot));
    const next = remaining.find(account => account.id === browser.preferred) ?? remaining[0];
    if (next) setCookie(c,cookieName(runtime,'account'),next.id,cookieOptions(runtime,SESSION_SECONDS));
    else clearCookie(c,'account');
    return c.json({success:true, accounts:[...new Set(remaining.map(account => account.id))], active:next?.id ?? null});
  }
  if (path === '/api/auth/get-session' && c.req.method === 'GET') return c.json(await accountSessionUser(runtime,c.req.raw.headers));
  throw new ApiError(404,'NOT_FOUND','Authentication endpoint was not found.');
}
