import { Client, Pool } from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import dns from 'node:dns';
import { request } from 'node:https';
import { isIP, isIPv4, type LookupFunction } from 'node:net';
import type { Duplex } from 'node:stream';
import { loadConfig } from '../config.js';
import { ApiError } from '../core/errors.js';
import { log } from '../log.js';
import type { Runtime, WebhookFetch } from '../core/types.js';
import { s3Storage } from './storage.js';
import { InboxWaiters, MAX_WATCH_MS, onlyWhenWoken, readNotice, type InboxWake } from '../mailbox/inboxes/wake.js';

// Node can reach loopback, RFC1918, link-local (cloud metadata), CGNAT, ULA and other non-global
// ranges, so a webhook host is checked at connect time, after DNS, where rebinding cannot help.
const v4 = (ip: string) => ip.split('.').map(Number) as [number, number, number, number];
const nonGlobalV4 = (ip: string) => {
  const [a, b] = v4(ip);
  return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 0 || b === 168))
    || (a === 198 && (b === 18 || b === 19 || b === 51)) || (a === 203 && b === 0) || a >= 224;
};
export function isGlobalAddress(ip: string): boolean {
  if (isIPv4(ip)) return !nonGlobalV4(ip);
  const lower = ip.toLowerCase().replace(/%.*$/, '');
  const mapped = /^(?:::ffff:|64:ff9b::)(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (mapped) return isGlobalAddress(mapped[1]!);
  if (lower === '::' || lower === '::1' || lower.startsWith('::ffff:') || lower.startsWith('64:ff9b:')) return false;
  const first = parseInt(lower.split(':')[0] || '0', 16);
  return !((first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xffc0) === 0xfec0 || (first & 0xff00) === 0xff00 || first === 0x2002 || first === 0x0100 || lower.startsWith('2001:db8:'));
}
// The acceptance suite's Rust front (.github/scripts/acceptance.sh, API_TARGET=rust) connects over loopback and names the
// client in clientIpHeader. Trusting it is for that fixture only: server.ts refuses to start with the setting anywhere else.
// An address with a zone (fe80::1%en0) is never one of these.
const isLoopback = (address: string) => isIP(address) !== 0 && !address.includes('%') && /^(?:(?:::ffff:)?127\.|::1$)/i.test(address);
const loopbackOrigin = (url: string | undefined) => { try { const { protocol, hostname } = new URL(url ?? ''); return /^https?:$/.test(protocol) && isLoopback(hostname.replace(/^\[|\]$/g, '')); } catch { return false; } };
export function trustedFront(env: Record<string, string | undefined>): boolean {
  if (env.NIGHTMAIL_TEST_TRUSTED_FRONT === undefined) return false;
  // PUBLIC_URL too: an installation people reach by name behind a proxy on the same host listens on loopback as well.
  if (env.NIGHTMAIL_TEST_TRUSTED_FRONT !== '1' || !isLoopback(env.HOST ?? '') || !loopbackOrigin(env.PUBLIC_URL) || env.ENABLE_LIVE_SES !== 'false')
    throw new ApiError(503, 'TEST_TRUSTED_FRONT_REFUSED', 'NIGHTMAIL_TEST_TRUSTED_FRONT is for tests: it must be 1, with a loopback address in HOST and in PUBLIC_URL and ENABLE_LIVE_SES=false. Unset it.');
  return true;
}
/** The client's address: the socket's peer, or the one a trusted front on loopback names. */
export const clientAddress = (front: boolean, socket: string | undefined, header: string | null) =>
  front && header !== null && isLoopback(socket ?? '') && isIP(header) !== 0 && !header.includes('%') ? header : socket;
const guardedLookup: LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error, '');
    const list = addresses.filter(entry => isGlobalAddress(entry.address));
    if (!list.length) return callback(new ApiError(422, 'WEBHOOK_ADDRESS_BLOCKED', 'The webhook host resolves only to private or reserved addresses.'), '');
    if (options.all) callback(null, list); else callback(null, list[0]!.address, list[0]!.family);
  });
};
export const nodeWebhookFetch: WebhookFetch = (url, init) => new Promise((resolve, reject) => {
  const target = new URL(url);
  const req = request(target, { method: init.method, headers: init.headers, lookup: guardedLookup, signal: init.signal }, response => {
    response.resume(); resolve({ status: response.statusCode ?? 0,retryAfter:response.headers['retry-after'] });
  });
  req.on('error', reject);
  req.end(init.body);
});
// A client whose upload is refused for its size may still be sending the body. Closing the socket with those bytes unread
// makes the kernel reset the connection, and a client that writes again before it reads gets a broken pipe instead of the
// 413 (RFC 9112 section 9.6). Close in stages instead: send the answer and a FIN, read and discard at most 64 KiB more,
// then stop reading, and close once the client hangs up or 2 seconds after the answer.
const REFUSED_BODY_DISCARD_BYTES = 64 * 1024, REFUSED_BODY_LINGER_MS = 2000;
export function closeAfterRefusal(socket: Duplex & { destroySoon(): void; _paused?: boolean }) {
  let closing = false;
  // Node calls this once the answer is written to a socket it won't reuse (Hono's adapter may call it again later).
  socket.destroySoon = () => {
    if (closing || socket.destroyed) return;
    closing = true;
    const timer = setTimeout(() => socket.destroy(), REFUSED_BODY_LINGER_MS);
    timer.unref();
    socket.once('close', () => clearTimeout(timer));
    socket.once('end', () => socket.destroy());
    let left = REFUSED_BODY_DISCARD_BYTES;
    // The answer is finished. Only the discard listener may consume further input, never Node's HTTP parser.
    socket.removeAllListeners('data');
    socket.on('data', (chunk: Buffer) => {
      if ((left -= chunk.length) > 0) return;
      // The unfinished IncomingMessage can still ask to resume its socket during adapter cleanup.
      socket._paused = true;
      socket.pause();
    });
    socket.end();
  };
}

export function postgresConnection(connectionString: string | undefined) {
  if (!connectionString) throw new ApiError(503, 'CONFIG_INVALID', 'DATABASE_URL is required.');
  let url: URL; try { url = new URL(connectionString); } catch { throw new ApiError(503, 'CONFIG_INVALID', 'DATABASE_URL must be a PostgreSQL URL.'); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol)) throw new ApiError(503, 'CONFIG_INVALID', 'DATABASE_URL must use PostgreSQL.');
  const local = ['localhost', '127.0.0.1', '[::1]', 'postgres'].includes(url.hostname);
  if (!local && url.searchParams.get('sslmode') !== 'verify-full') throw new ApiError(503, 'DATABASE_TLS_REQUIRED', 'Remote PostgreSQL requires sslmode=verify-full. Only local development database hosts may omit TLS.');
  // libpq accepts "system" as a CA-store selector; node-postgres treats it as a filename.
  // Use Node's trusted CA store instead, retaining verify-full certificate/hostname checks.
  if (url.searchParams.get('sslrootcert') === 'system') { url.searchParams.delete('sslrootcert'); connectionString = url.toString(); }
  // A transaction left open and idle (a request that died between statements) is ended by the server after a minute,
  // releasing its locks and connection; no transaction here waits that long between statements.
  return { connectionString, connectionTimeoutMillis: 10000, idle_in_transaction_session_timeout: 60_000 };
}
/** Dedicated, lazy Node connections for a Logs nudge or runner tick. Neither a browser request
 * nor mail orchestration holds its own connection while the background source is read. */
export function nodeLogFacetLane(runtime:Runtime, connectionString:string|undefined) {
  let pool:Pool|undefined, worker:Runtime|undefined, stopping=false, closed:Promise<void>|undefined;
  const inflight=new Map<string,Promise<void>>(), again=new Set<string>();
  const aggregates=new Map<string,Promise<void>>(), repeatAggregate=new Set<string>();
  const get=()=>{
    if(!worker) {
      pool=new Pool({...postgresConnection(connectionString),max:5,idleTimeoutMillis:30000,application_name:'logs-facet-background'});
      pool.on('error',()=>log('warn',{code:'LOG_FACET_POOL_ERROR'}));
      worker={...runtime,db:drizzle(pool),startLogFacetFold:undefined,startLogFacetAggregate:undefined};
    }
    return worker;
  };
  const nudge=(slot:string)=>{
    if(stopping)return;
    if(inflight.has(slot)){again.add(slot);return;}
    const independent=get();
    const work=import('../logs/fold.js').then(m=>m.foldLogFacetSlot(independent,slot))
      .catch(()=>log('warn',{code:'LOG_FACET_SLOT_FAILED',jobId:slot})).finally(()=>{
        inflight.delete(slot);
        // A newly admitted run can reuse this PK while the previous promise is settling.
        if(again.delete(slot))nudge(slot);
      });
    inflight.set(slot,work);
  };
  const aggregate=(workspace:string)=>{
    if(stopping)return;
    if(aggregates.has(workspace)){repeatAggregate.add(workspace);return;}
    // The durable demand and runner survive a missed local hint; don't build an unbounded queue
    // of promises or connections when many hosted dashboards navigate at once.
    if(aggregates.size>=2)return;
    const independent=get();
    const work=import('../logs/worker.js').then(async m=>{await m.runFacetAggregateTurn(independent.db,workspace);})
      .catch(()=>log('warn',{code:'LOG_FACET_AGGREGATE_FAILED',workspaceId:workspace})).finally(()=>{
        aggregates.delete(workspace);if(repeatAggregate.delete(workspace))aggregate(workspace);
      });
    aggregates.set(workspace,work);
  };
  return {get,nudge,aggregate,close:()=>{stopping=true;return closed??=(async()=>{
    await Promise.all([...inflight.values(),...aggregates.values()]);await pool?.end();
  })();}};
}
const INBOX_CHANNEL = 'nightmail_inbox';
/**
 * Inbox long polls on Node (inbox-wake.ts): notify wakes this process's polls at once, and the statement that stored the
 * mail notifies INBOX_CHANNEL at its commit for every other process's, since the runner stores and the API serves the
 * poll. The listener starts with a process's first watch, so one that only stores never listens; a lost listener just
 * leaves the polls their second's read.
 */
export function nodeInboxWake(connection: ConstructorParameters<typeof Client>[0]): InboxWake & { close(): Promise<void> } {
  const local = new Map<string, InboxWaiters>();
  let listener: Promise<Client | null> | null = null, closed = false;
  const listen = () => listener ??= (async () => {
    const client = new Client(connection);
    client.on('error', () => { listener = null; void client.end().catch(() => {}); });
    client.on('notification', message => { const notice = readNotice(message.payload ?? ''); if (notice) local.get(notice.workspaceId)?.wake(notice.inboxIds); });
    await client.connect();
    await client.query(`LISTEN ${INBOX_CHANNEL}`);
    if (closed) { await client.end(); return null; }
    return client;
  })().catch(() => { listener = null; return null; });
  return {
    channel: INBOX_CHANNEL,
    watch(workspaceId, inboxId, ms) {
      if (!closed) void listen();
      const waiters = local.get(workspaceId) ?? local.set(workspaceId, new InboxWaiters()).get(workspaceId)!, controller = new AbortController();
      const woken = waiters.wait(inboxId, Math.min(MAX_WATCH_MS, ms), controller.signal).finally(() => { if (!waiters.size && local.get(workspaceId) === waiters) local.delete(workspaceId); });
      return { woken: onlyWhenWoken(woken), cancel: () => controller.abort() };
    },
    async notify(workspaceId, inboxIds) { local.get(workspaceId)?.wake(inboxIds); },
    async close() { closed = true; const client = await listener; listener = null; await client?.end().catch(() => {}); },
  };
}
const JOBS_CHANNEL = 'nightmail_jobs';
type WokenKind = 'ingest' | 'webhook';
/** One of the runner's lanes (runner.ts): sleep() ends at once when woken, and a wake that comes while the lane works ends
 *  its next sleep, so no wake is lost and any number of them make one more pass. One sleeper at a time. */
export class LaneWake {
  private pending = false;
  private end?: () => void;
  wake() { const end = this.end; if (end) { this.end = undefined; end(); } else this.pending = true; }
  /** True when woken, false when ms ran out. */
  sleep(ms: number): Promise<boolean> {
    if (this.pending) { this.pending = false; return Promise.resolve(true); }
    return new Promise(resolve => {
      const woken = () => { clearTimeout(timer); resolve(true); };
      const timer = setTimeout(() => { if (this.end === woken) this.end = undefined; resolve(false); }, Math.max(0, ms));
      this.end = woken;
    });
  }
}
export type NodeJobWake = { wake: NonNullable<Runtime['wake']>; lanes: Record<WokenKind, LaneWake>; listen(): void; close(): Promise<void> };
// Each hint connection owns one socket. The deadline covers connect and SQL together; it also
// retires the socket if PostgreSQL, TLS, or the driver's completion callback stops responding.
const HINT_TIMEOUT_MS = 1000, HINT_RETRY_MS = 15_000;
class JobHintConnection {
  client?: Client;
  private interrupted?: () => void;
  private retryAt = 0;
  private failed = false;
  constructor(private readonly config: ReturnType<typeof postgresConnection>, private readonly role: 'listen' | 'notify') {}
  get available() { return Date.now() >= this.retryAt; }

  close() {
    const client = this.client;
    if (!client) return;
    this.client = undefined; // A late error/end from this client cannot retire its replacement.
    this.interrupted?.();
    this.interrupted = undefined;
    // Best-effort hint, never a transaction. Do not wait for a graceful protocol close on a stalled socket.
    client.connection.stream.destroy();
    void client.end().catch(() => {});
  }
  private lost(client: Client | undefined) {
    if (this.client !== client) return;
    this.retryAt = Date.now() + HINT_RETRY_MS;
    this.close();
    if (!this.failed) log('warn', { code: 'QUEUE_WAKE_FAILED', reason: this.role + '_failed' });
    this.failed = true;
  }
  // The caller serializes operations; a listener only runs this once per physical connection.
  async run(query: (client: Client) => Promise<unknown>, ready?: () => void) {
    if (!this.available) return;
    const fresh = !this.client;
    let client: Client;
    try { client = this.client ??= new Client(this.config); }
    catch {
      // The driver can reject its configuration before a client exists. Treat it as the same hint outage.
      this.lost(undefined);
      return;
    }
    if (fresh) {
      client.on('error', () => this.lost(client));
      client.once('end', () => this.lost(client));
    }
    const interrupted = new Promise<void>(resolve => { this.interrupted = resolve; });
    const timer = setTimeout(() => this.lost(client), HINT_TIMEOUT_MS);
    try {
      const work = (async () => {
        if (fresh) await client.connect();
        if (this.client !== client) return;
        await query(client);
        if (this.client !== client) return;
        if (this.failed) log('info', { code: 'QUEUE_WAKE_RECOVERED', reason: this.role + '_restored' });
        this.failed = false;
        ready?.();
      })();
      await Promise.race([work, interrupted]);
    } catch { this.lost(client); }
    finally {
      clearTimeout(timer);
      if (this.client === client) this.interrupted = undefined;
    }
  }
}

/**
 * The API commits receipts and the runner files them, so an ingest hint crosses processes via pg_notify after commit.
 * Filing and webhook delivery both run in the runner: its webhook lane can wake locally without a database round trip.
 * Webhook jobs created by an API-only process still have the ordinary webhook poll. Neither hint is needed for recovery.
 */
export function nodeJobWake(connection: ReturnType<typeof postgresConnection>): NodeJobWake {
  const self = `${process.pid}.${Math.random().toString(36).slice(2, 10)}`, lanes = { ingest: new LaneWake(), webhook: new LaneWake() };
  const listener = new JobHintConnection(connection, 'listen'), sender = new JobHintConnection(connection, 'notify');
  let closed = false, again = false, sending: Promise<void> | undefined;

  const listen = () => {
    if (closed || listener.client) return;
    void listener.run(client => {
      client.on('notification', message => {
        if (listener.client !== client || message.channel !== JOBS_CHANNEL) return;
        const [kind, from] = (message.payload ?? '').split(':');
        if (kind === 'ingest' && from && from !== self) lanes.ingest.wake();
      });
      return client.query(`LISTEN ${JOBS_CHANNEL}`);
    }, () => { lanes.ingest.wake(); lanes.webhook.wake(); });
  };
  const flush = async () => {
    try {
      do {
        again = false;
        await sender.run(client => client.query('SELECT pg_notify($1,$2)', [JOBS_CHANNEL, `ingest:${self}`]));
      } while (again && !closed && sender.available);
    } finally { sending = undefined; }
  };
  return {
    lanes, listen,
    async wake(_readyJobs, kind) {
      if (closed || (kind !== 'ingest' && kind !== 'webhook')) return;
      lanes[kind].wake();
      if (kind !== 'ingest' || !sender.available) return;
      if (sending) again = true;
      else sending = flush();
    },
    async close() {
      closed = true;
      listener.close();
      await sending; // Finish the already-issued hint within its original deadline.
      sender.close();
    },
  };
}
/** The runner's lanes a wake starts at once (runner.ts), until stopped() says so. Webhook deliveries drain as before and
 *  sleep a second when idle, or until woken. Received mail drains only on a wake: one pass, and one more for wakes that came
 *  meanwhile. The runner's main loop still claims ingest jobs on its own poll, so a lost wake costs latency only. */
export function wokenLanes(wake: NodeJobWake, stopped: () => boolean, drain: (pool: 'ingest' | 'webhooks', limit: number, concurrency: number) => Promise<number>) {
  const webhooks = (async () => {
    while (!stopped()) {
      wake.listen();
      try { if (await drain('webhooks', 20, 2)) continue; } catch { log('warn', { code: 'WEBHOOK_DRAIN_FAILED' }); }
      await wake.lanes.webhook.sleep(1000);
    }
  })();
  const ingest = (async () => {
    while (!stopped()) {
      wake.listen();
      if (!await wake.lanes.ingest.sleep(1000) || stopped()) continue;
      try { await drain('ingest', 24, 3); } catch { log('warn', { code: 'MAILBOX_RECEIPT_DRAIN_FAILED' }); }
    }
  })();
  return Promise.all([webhooks, ingest]).then(() => {});
}
export function nodeRuntime(env: Record<string, string | undefined>): { runtime: Runtime; jobWake: NodeJobWake; close: () => Promise<void> } {
  const pool = new Pool({ ...postgresConnection(env.DATABASE_URL), max: 10, idleTimeoutMillis: 30000 });
  // pg evicts failed idle clients, but an unhandled pool error also terminates Node.
  // Keep the API/runner alive to reconnect; never log the error's client/config data.
  pool.on('error', () => log('error', { code: 'POSTGRES_POOL_ERROR', message: 'An idle PostgreSQL connection failed; the pool will reconnect.' }));
  const inboxWake = nodeInboxWake(postgresConnection(env.DATABASE_URL));
  const counters = new Pool({ ...postgresConnection(env.DATABASE_URL), max: 2, connectionTimeoutMillis: 1000, idleTimeoutMillis: 30000 });
  counters.on('error', () => log('error', { code: 'DEPRECATED_COUNTER_POOL_ERROR' }));
  const jobWake = nodeJobWake(postgresConnection(env.DATABASE_URL));
  const runtime: Runtime = { db: drizzle(pool), deprecatedCallDb: drizzle(counters), storage: s3Storage(env), config: loadConfig(env), webhookFetch: nodeWebhookFetch, inboxWake, wake: jobWake.wake };
  return { runtime, jobWake, close: async () => { await Promise.all([inboxWake.close(), jobWake.close()]); await Promise.all([pool.end(), counters.end()]); } };
}
