import type { Env } from './env.js';
import { readCapped } from './attachments.js';
import { MissingSecret } from './tokens.js';
import { productName } from '../../api/src/brand.js';
import type { AgentAnswer, Brief, ConversationEvidence, FeedbackReport, FiledConversation, GeneralAnswerDue, Handoff, HandoffCheck, InboxState, MirroredMessage, MirroredState, OutboxReply, PlatformReply, RegisteredConversation, StaffEmail, StaffReply, SupportMode as Mode, SupportPlatformRpc as SupportPlatform, SupportVerification as Verification, TriageNoteInput } from '../../api/src/support-contract.js';

// Nightmail, from the support Worker's side. Two bindings to the same Nightmail Worker in the same account:
//
// - `BANE` → the `SupportPlatform` entrypoint (api/src/support-platform.ts, shared contract api/src/support-contract.ts):
//   verify a handoff, register and close a conversation, its stamped /v1/support/* requests (Nightmail derives the person
//   from the conversation's row), and the staff inbox: mirror each conversation's transcript and state, read whether staff
//   paused the agent, and pull and acknowledge staff replies. No token: the binding is the credential.
// - `BANE_API` → the default entrypoint, Nightmail's public API, as a customer of Nightmail would use it: the support@nightmail.dev
//   inbound address's own API key (BANE_SUPPORT_INBOX_KEY, limited to that address) reads support mail and sends replies and ticket emails.

export type { AgentAnswer, Brief, ConversationEvidence, FeedbackReport, FiledConversation, GeneralAnswerDue, Handoff, HandoffCheck, InboxState, MirroredMessage, MirroredState, Mode, OutboxReply, PlatformReply, RegisteredConversation, StaffEmail, StaffReply, SupportPlatform, TriageNoteInput, Verification };
export type ScopeWorkspace = { id: string; name: string; role: 'owner' | 'admin' | 'member' };
/** GET /v1/support/scope: who the conversation is for and what it can read now, read at the start of every turn. */
export type Scope = {
  conversation: { id: string; channel: 'chat' | 'email'; mode: Mode; verification: Verification;
    /** An email conversation's messages its person confirmed signed in (the claim): each is answered once. */
    signedIn?: string[] };
  /** The person Nightmail stamps (id: never shown to the model), their mailbox proof and live dashboard session status. */
  user: { id?: string | null; name: string | null; email: string | null; mailboxProven?: boolean; activeSession?: boolean; sessionSince?: string | null };
  workspace: ScopeWorkspace | null; workspaces: ScopeWorkspace[]; contentWorkspaceId: string | null; page: string | null;
  /** The person lost a workspace this conversation read: end it without restating anything. */
  shrunk: boolean;
};

/**
 * A change proposed for a chat's person (POST and GET /v1/support/actions, api/src/support-actions.ts): Nightmail wrote its
 * summary and runs it only on the person's own signed-in Confirm. `result` and `error` are the public route's answer;
 * `delivery`, for a done test or retry of a webhook delivery, where that delivery stands now (done only means queued).
 */
export type SupportAction = {
  id: string; kind: string; status: 'proposed' | 'running' | 'done' | 'failed' | 'declined' | 'expired'; summary: string; url: string;
  result: Record<string, unknown> | null; error: { code: string; message: string } | null;
  delivery?: { status: 'pending' | 'delivered' | 'failed' | 'paused'; attempts: number; statusCode: number | null } | null;
  createdAt: string; expiresAt: string; resolvedAt: string | null;
};
/** A platform reply's body, or (any other status than `ok`) a NightmailError the work queue can classify. */
export function platformBody<T>(reply: PlatformReply<T>, ok = [200, 201]): T {
  if (ok.includes(reply.status)) return reply.body;
  const code = (reply.body as { error?: { code?: string } } | null)?.error?.code ?? `HTTP_${reply.status}`;
  throw new NightmailError(reply.status, code, `Nightmail answered ${reply.status} (${code})`, reply.requestId, reply.retryAfter);
}

export class NightmailError extends Error {
  readonly retryAt: number | null;
  constructor(readonly status: number, readonly code: string, message: string, readonly requestId: string | null = null, retryAfter: string | null = null) {
    super(message);
    const now = Date.now(), value = retryAfter?.trim() ?? '';
    const at = /^\d+$/.test(value) ? now + Number(value) * 1000 : /^[A-Za-z]{3}, /.test(value) ? Date.parse(value) : NaN;
    this.retryAt = at > now ? Math.min(at, now + 86_400_000) : null;
  }
}

export const NIGHTMAIL_TIMEOUT_MS = 15_000;
const MAX_API_RESPONSE_BYTES = 4 * 1024 * 1024;
/** Composes a deadline with an optional caller AbortSignal. */
export const timeoutSignal = (ms: number, signal?: AbortSignal): AbortSignal =>
  signal ? AbortSignal.any([signal, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms);

/**
 * Nightmail's public API over the BANE_API binding, with the support address's API key, or (`intake`) the key for the
 * abuse@, privacy@ and legal@ addresses.
 */
export function nightmailApi(env: Env, which: 'support' | 'intake' = 'support') {
  const key = which === 'intake' ? env.BANE_INTAKE_INBOX_KEY : env.BANE_SUPPORT_INBOX_KEY, secret = which === 'intake' ? 'BANE_INTAKE_INBOX_KEY' : 'BANE_SUPPORT_INBOX_KEY';
  async function call<T>(method: string, path: string, body?: unknown, idempotencyKey?: string, signal?: AbortSignal): Promise<T> {
    if (!key) throw new MissingSecret(secret);
    const headers: Record<string, string> = { authorization: `Bearer ${key}`, accept: 'application/json', 'user-agent': 'nightmail-support' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (idempotencyKey) headers['idempotency-key'] = idempotencyKey;
    const response = await env.BANE_API.fetch(`${env.NIGHTMAIL_ORIGIN}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: timeoutSignal(NIGHTMAIL_TIMEOUT_MS, signal) });
    const length = Number(response.headers.get('content-length') ?? 0);
    const bytes = length > MAX_API_RESPONSE_BYTES ? (await response.body?.cancel(), null) : await readCapped(response.body, MAX_API_RESPONSE_BYTES);
    if (bytes === null) {
      throw new NightmailError(response.ok ? 502 : response.status, 'RESPONSE_TOO_LARGE', `${productName} response exceeded ${MAX_API_RESPONSE_BYTES} bytes`, response.headers.get('x-request-id'), response.headers.get('retry-after'));
    }
    const text = new TextDecoder().decode(bytes);
    let parsed: unknown = null; try { parsed = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
    if (!response.ok) {
      const error = (parsed as { error?: { code?: string; message?: string; requestId?: string } } | null)?.error;
      throw new NightmailError(response.status, error?.code ?? 'NIGHTMAIL_ERROR', error?.message ?? `${productName} answered ${response.status}`, error?.requestId ?? response.headers.get('x-request-id'), response.headers.get('retry-after'));
    }
    return parsed as T;
  }
  return {
    /**
     * A received message with the sender's authentication results (SPF, DKIM, DMARC) and Nightmail's automated-mail flag, for
     * sender checks. Address-limited API keys can't read the delivery projection (envelopes, headers), and don't need it.
     */
    message: (messageId: string) => call<InboundMessage>('GET', `/v1/inbound/messages/${encodeURIComponent(messageId)}?includeAuthentication=true`),
    /** One attachment's bytes (≤ limit, else null), through the short-lived signed link Nightmail returns for it. */
    async part(messageId: string, partId: string, limit: number, signal?: AbortSignal): Promise<Uint8Array | null> {
      const { url } = await call<{ url: string }>('GET', `/v1/inbound/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(partId)}`, undefined, undefined, signal);
      // Mail stored in R2 is served by Nightmail itself: stay on the binding for Nightmail's origin, and fetch other storage directly.
      // Workers have no redirect: 'error'; a redirect is not followed, and fails the ok check below.
      const init: RequestInit = { redirect: 'manual', signal: timeoutSignal(NIGHTMAIL_TIMEOUT_MS, signal) };
      const response = new URL(url).origin === new URL(env.NIGHTMAIL_ORIGIN).origin ? await env.BANE_API.fetch(url, init) : await fetch(url, init);
      if (!response.ok) throw new NightmailError(response.status, 'ATTACHMENT_UNAVAILABLE', `Storage answered ${response.status} for an attachment`, null, response.headers.get('retry-after'));
      if (Number(response.headers.get('content-length') ?? 0) > limit) { await response.body?.cancel(); return null; }
      return readCapped(response.body, limit);
    },
    /** One page of the receiving addresses this key can read (replay.ts: the key self-check). */
    addresses: (cursor: string | null) =>
      call<{ data: { id: string; address: string }[]; nextCursor: string | null }>('GET', `/v1/inbound/addresses?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`),
    /**
     * `message.received` events after a cursor, for one address this key can read (replay.ts). Without `after`, none and
     * the cursor at the current end of the log.
     */
    events: (query: { addressId?: string; after?: string; limit: number }) =>
      call<{ data: InboundEvent[]; cursor: string }>('GET', `/v1/inbound/events?${new URLSearchParams({ types: 'message.received', limit: String(query.limit), ...(query.addressId ? { addressId: query.addressId } : {}), ...(query.after ? { after: query.after } : {}) })}`),
    /** A new conversation from the support address, or from `addressId` when the caller pinned one (ticket emails, the chat follow-up thread). */
    startThread: (input: { to: string[]; subject: string; text: string; html?: string; replyTo?: string[]; addressId?: string }, idempotencyKey: string) =>
      call<{ id: string; threadId: string }>('POST', '/v1/inbound/threads', { addressId: env.SUPPORT_ADDRESS_ID, ...input }, idempotencyKey),
    /**
     * A reply in an email conversation, only to the reviewed recipients (Nightmail refuses a reply whose recipients changed),
     * from the address and under the key chosen once when the reply was queued (conversation.ts `route`). addressId null:
     * the address the message came in on. A retry sends the same request, so Nightmail replays it instead of sending twice.
     */
    reply: (threadId: string, input: { replyToMessageId: string; text: string; html?: string; to: string; subject?: string; addressId: string | null }, idempotencyKey: string) =>
      call<{ id: string; threadId: string }>('POST', `/v1/inbound/threads/${encodeURIComponent(threadId)}/reply`, {
        ...(input.addressId === null ? {} : { addressId: input.addressId }), replyToMessageId: input.replyToMessageId, text: input.text, ...input.html ? { html: input.html } : {}, to: [input.to], cc: [], expectedRecipients: { to: [input.to], cc: [], bcc: [] },
        ...(input.subject ? { subject: input.subject } : {}),
      }, idempotencyKey),
  };
}
export type InboundEvent = { cursor: string; type: string; addressId: string | null; threadId: string | null; messageId: string | null };

export type InboundMessage = {
  id: string; threadId: string | null; direction: 'inbound' | 'outbound'; subject: string | null;
  from: { name: string | null; address: string } | string | null; fromAddress?: string;
  to?: unknown; cc?: unknown; replyTo?: unknown; text?: string | null;
  replyText?: string | null; hiddenContent?: boolean; messageId?: string | null; inReplyTo?: string | null; references?: unknown; receivedAt?: string;
  attachments?: { id: string; filename: string | null; contentType: string; size: number; disposition?: string }[];
  /** With includeAuthentication=true. dmarc is PASS when the From domain aligns with a passing SPF or DKIM result. */
  authentication?: { spf: string | null; dkim: string | null; dmarc: string | null };
  /** Nightmail's flag for auto-replies, bounces, delivery reports, and bulk or list mail. */
  automated?: boolean;
};

/** The sender address of a received message, whichever shape the API returns. */
export function senderOf(message: Pick<InboundMessage, 'from' | 'fromAddress'>): string | null {
  const from = message.from;
  const value = typeof from === 'string' ? from : from?.address ?? message.fromAddress ?? null;
  return value ? value.trim().toLowerCase() : null;
}
