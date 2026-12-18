import type { SESv2Client } from '@aws-sdk/client-sesv2';
import type { ReadyConnection } from '../ses/byo/credentials.js';
import { addSesBodySplice } from '../ses/body.js';
import type { Runtime } from './types.js';
import { ApiError, lazyModule, wrapModuleLoad } from './errors.js';

export function region(runtime: Runtime, value: string) {
  if (!runtime.config.regions.includes(value)) throw new ApiError(422, 'REGION_NOT_CONFIGURED', 'The requested region is not configured for this deployment.', 'region');
  return value;
}
// Runtime identities are invocation-local in Workers; never reuse an I/O client
// across requests. Node drains also receive a fresh resolved runtime.
const sesClients = new WeakMap<Runtime, Map<string, SESv2Client>>();
export const isSimulatedSes = (runtime: Runtime) => !runtime.config.liveEnabled || !runtime.config.aws;
export function assertSesConfigured(runtime: Runtime) {
  if (isSimulatedSes(runtime)) throw new ApiError(503, 'SES_NOT_CONFIGURED', 'Live SES access is disabled or AWS credentials are missing.');
}
export function assertSharedAccount(runtime: Runtime, row: Pick<ReadyConnection, 'kind' | 'aws_account_id'>) {
  if (runtime.config.multiTenant && row.kind === 'shared' && runtime.config.platformAccount && row.aws_account_id !== null && row.aws_account_id !== runtime.config.platformAccount)
    throw new ApiError(503, 'AWS_ACCOUNT_MISMATCH', 'This Hosted binding belongs to a different platform account.', undefined, true);
}
// Old queued simulator jobs and SNS receipts retain their original topic as a deduplication key.
export function simulatedTopic(topic: unknown, region?: unknown) {
  if (typeof topic !== 'string') return false;
  return ['urn:bane:simulated-ses:', 'urn:opensend:simulated-ses:'].some(prefix => region === undefined ? topic.startsWith(prefix) : topic === prefix + region);
}
/** The bane_email_id tag the dispatcher stamps on every SES message (only meaningful after SNS signature verification). */
export function taggedEmailId(message: unknown): string | undefined {
  const tags = (message as { mail?: { tags?: Record<string, unknown> } } | undefined)?.mail?.tags;
  const tag = tags?.bane_email_id ?? tags?.opensend_email_id;
  const value = Array.isArray(tag) ? tag[0] : undefined;
  return typeof value === 'string' && /^email_[a-z0-9]{8,64}$/.test(value) ? value : undefined;
}
type FetchHandlerCtor = typeof import('@smithy/fetch-http-handler').FetchHttpHandler;
type FetchHandler = InstanceType<FetchHandlerCtor>;
type FetchHandlerOptions = import('@smithy/fetch-http-handler').FetchHttpHandlerOptions;
type SmithyAbortSignal = NonNullable<Parameters<FetchHandler['handle']>[1]>['abortSignal'];

function linkAbortSignal(caller: SmithyAbortSignal, timeoutSignal: AbortSignal): { signal: AbortSignal; cleanup: () => void } {
  if (!caller) return { signal: timeoutSignal, cleanup: () => {} };
  if (caller instanceof AbortSignal) return { signal: AbortSignal.any([caller, timeoutSignal]), cleanup: () => {} };
  const combined = new AbortController();
  const forward = (reason?: unknown) => { if (!combined.signal.aborted) combined.abort(reason); };
  const reasonOf = () => 'reason' in caller ? caller.reason : undefined;
  if (caller.aborted) { forward(reasonOf()); return { signal: combined.signal, cleanup: () => {} }; }
  const onCaller = () => forward(reasonOf());
  const onTimeout = () => forward(timeoutSignal.reason);
  const target = caller as unknown as Partial<EventTarget> & { onabort?: (() => void) | null };
  let prevOnAbort: (() => void) | null | undefined;
  let usedListener = false;
  let wrappedOnAbort: (() => void) | undefined;
  if (typeof target.addEventListener === 'function') {
    target.addEventListener('abort', onCaller, { once: true });
    usedListener = true;
  } else {
    prevOnAbort = target.onabort;
    wrappedOnAbort = () => { onCaller(); prevOnAbort?.(); };
    target.onabort = wrappedOnAbort;
  }
  timeoutSignal.addEventListener('abort', onTimeout, { once: true });
  return {
    signal: combined.signal,
    cleanup: () => {
      timeoutSignal.removeEventListener('abort', onTimeout);
      if (usedListener) target.removeEventListener?.('abort', onCaller);
      else if (target.onabort === wrappedOnAbort) target.onabort = prevOnAbort ?? null;
    },
  };
}

/**
 * Wraps `@smithy/fetch-http-handler` with `requestTimeout: 0` so timeouts abort the underlying `fetch()`
 * via an `AbortController` (chained with any caller `abortSignal`) and clear their timer on settlement,
 * avoiding leaked sockets and timers from Smithy's un-cancelled `Promise.race`. Preserves `TimeoutError`
 * (name and message) on timeout and the caller's `AbortError` when the caller aborts first.
 */
export function abortingFetchHandler(FetchHttpHandler: FetchHandlerCtor, defaultTimeoutMs: number, options: FetchHandlerOptions = {}): FetchHandler {
  const inner = new FetchHttpHandler({ ...options, requestTimeout: 0 });
  const rawHandle = inner.handle.bind(inner);
  inner.handle = async (request, handleOptions = {}) => {
    const callerSignal = handleOptions.abortSignal;
    if (callerSignal?.aborted) return rawHandle(request, { ...handleOptions, requestTimeout: 0 });
    const timeoutMs = handleOptions.requestTimeout ?? defaultTimeoutMs;
    if (!(timeoutMs > 0)) return rawHandle(request, { ...handleOptions, requestTimeout: 0 });
    const timeoutController = new AbortController();
    let timedOut = false;
    let timeoutError: Error | undefined;
    const timer = setTimeout(() => {
      timedOut = true;
      timeoutError = new Error(`Request did not complete within ${timeoutMs} ms`);
      timeoutError.name = 'TimeoutError';
      timeoutController.abort(timeoutError);
    }, timeoutMs);
    const { signal, cleanup } = linkAbortSignal(callerSignal, timeoutController.signal);
    try {
      return await rawHandle(request, { ...handleOptions, abortSignal: signal, requestTimeout: 0 });
    } catch (error) {
      if (timedOut && !callerSignal?.aborted && timeoutError) throw timeoutError;
      throw error;
    } finally {
      clearTimeout(timer);
      cleanup();
    }
  };
  return inner;
}

const loadSesClientDeps = lazyModule(() => Promise.all([import('@aws-sdk/client-sesv2'), import('@smithy/fetch-http-handler'), import('../ses/byo/credentials.js')]));
export async function preloadSesTransport(multiTenant = false) {
  const [sesv2, { FetchHttpHandler }, creds] = await wrapModuleLoad(() => loadSesClientDeps());
  if (multiTenant) await wrapModuleLoad(() => creds.loadStsSdk());
  const getSesSync = (runtime: Runtime, selectedRegion: string, connection?: ReadyConnection, runClients?: Map<string, SESv2Client>): SESv2Client => {
    region(runtime, selectedRegion);
    assertSesConfigured(runtime);
    if (runtime.config.multiTenant && connection) assertSharedAccount(runtime, connection); // Even a cached SDK client must not cross a rebind.
    let clients = runClients ?? sesClients.get(runtime);
    if (!clients) { clients = new Map(); sesClients.set(runtime, clients); }
    // The dispatcher leases the connection alongside the mail. One shared-account client can
    // sign for all Hosted tenants (TenantName is on the command); BYO role rotations must get
    // a new provider. Never put a request-bound client or pending STS promise across invocations.
    const key = runClients && connection
      ? JSON.stringify([selectedRegion, connection.kind, connection.aws_account_id, connection.role_arn, connection.external_id, connection.deliverySession])
      : connection ? JSON.stringify([selectedRegion, connection.id, connection.identitySession, connection.deliverySession]) : selectedRegion;
    let client = clients.get(key);
    if (!client) {
      client = new sesv2.SESv2Client({ region: selectedRegion, ...(runtime.config.multiTenant ? { credentials: () => creds.workspaceCredentials(runtime, selectedRegion, connection), ignoreConfiguredEndpointUrls: true } : { credentials: runtime.config.aws }), maxAttempts: 1, cacheMiddleware: !!runClients, requestHandler: abortingFetchHandler(FetchHttpHandler, 15000) });
      addSesBodySplice(client.middlewareStack);
      clients.set(key, client);
    }
    return client;
  };
  return { sesv2, getSesSync };
}
export async function getSes(runtime: Runtime, selectedRegion: string, connection?: ReadyConnection, runClients?: Map<string, SESv2Client>): Promise<SESv2Client> {
  region(runtime, selectedRegion);
  assertSesConfigured(runtime);
  if (runtime.config.multiTenant && connection) assertSharedAccount(runtime,connection); // Even a cached SDK client must not cross a rebind.
  const { getSesSync } = await preloadSesTransport(runtime.config.multiTenant);
  return getSesSync(runtime, selectedRegion, connection, runClients);
}
