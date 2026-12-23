import { supportActionsApi, supportApi, type CurrentSupportConversation } from '../../data/support'
import { ApiError } from '../../data/types'
import { CHAT_IDLE_MS, FileError, parseServerMessage, sniff, type ClientMessage, type Connection, type FiledTicket, type MessageKind, type SupportTransport, type TicketFiled, type TransportEvent } from './protocol'
import { hostedHosts, productName, supportHost } from '../../../../api/src/brand'
import { readStorage, writeStorage } from '../../lib/storage'

// The live transport (support/PROTOCOL.md §1–2, §5): one continuous conversation per person and workspace.
// The server is the source of truth: on open without a cached socket URL, GET /v1/support-conversations/current checks
// for an open chat in this workspace and resumes it via /chat/resume; when none exists, the panel sits in 'ready' until
// the person sends a message or attaches a screenshot, at which point POST /chat/start { handoff, resume: true } creates
// or joins it. A lost connection retries with backoff and again as soon as the browser is back online.
type Started = { conversationId: string; chatToken: string; socketUrl: string; expiresAt: string }
class StartError extends Error { constructor(readonly status: number, readonly code: string, readonly retryAfter?: number) { super(code) } }

// What rejoins a conversation on reload without an extra round trip (PROTOCOL.md §1): its ID and the socket URL until
// its token expires. Keyed by user and workspace in sessionStorage; cleared on sign-out or account change.
type Saved = { conversationId: string; socketUrl?: string; expiresAt?: string; lastActivityAt?: number }
export type CachedPart = { kind: 'text'; text: string } | { kind: 'ticket'; ticket: TicketFiled; screenshots: number }
export type CachedMessage = { id: string; role: 'assistant' | 'user'; kind: MessageKind; parts: CachedPart[]; author?: string | null; images?: { url: null; name: string }[] }
export type CachedHistory = { conversationId: string | null; lastActivityAt: number; messages: CachedMessage[] }
const MAX_CACHED_MESSAGES = 40
const MAX_CACHED_BYTES = 64 * 1024
const storageKey = (userId: string, workspaceId: string) => `bane.support.conversation.${userId}.${workspaceId}`
const historyKey = (userId: string, workspaceId: string) => `bane.support.history.${userId}.${workspaceId}`
// `parked`: words not yet with the chat or filed (store.ts), sent on their own while the box still holds exactly them.
const draftKey = (mode: 'demo' | 'live', userId: string, workspaceId: string, slot: 'draft' | 'parked' = 'draft') => `bane.support.${slot}.${mode}.${userId}.${workspaceId}`
const isStale = (at: number | string | null | undefined) => {
  const ms = typeof at === 'number' ? at : typeof at === 'string' ? Date.parse(at) : NaN
  return Number.isFinite(ms) && Date.now() - ms >= CHAT_IDLE_MS
}
/** Forgets every account's saved conversations, cached history and drafts (a sign-out). */
export function forgetSaved() {
  try {
    for (const key of Object.keys(sessionStorage)) if (/^bane\.support\.(conversation|history|last|draft|parked)\./.test(key)) sessionStorage.removeItem(key)
  } catch { /* Session-only. */ }
}
export const loadDraft = (mode: 'demo' | 'live', userId: string, workspaceId: string, slot: 'draft' | 'parked' = 'draft'): string =>
  readStorage(draftKey(mode, userId, workspaceId, slot), 'session') ?? ''
export function saveDraft(mode: 'demo' | 'live', userId: string, workspaceId: string, draft: string, slot: 'draft' | 'parked' = 'draft') {
  writeStorage(draftKey(mode, userId, workspaceId, slot), draft || null, 'session')
}
/** Recent (< 24 h) finalized messages kept in sessionStorage so reopening after a reload paints without a flash. */
export function loadHistory(userId: string, workspaceId: string, resume?: string | null): CachedHistory | null {
  const key = historyKey(userId, workspaceId)
  const raw = readStorage(key, 'session')
  if (!raw) return null
  let parsed: CachedHistory | null = null
  try { parsed = JSON.parse(raw) as CachedHistory } catch { /* Not ours: forgotten below. */ }
  if (!parsed || typeof parsed.lastActivityAt !== 'number' || !Array.isArray(parsed.messages)) { writeStorage(key, null, 'session'); return null }
  if (isStale(parsed.lastActivityAt)) { writeStorage(key, null, 'session'); return null }
  if (resume && parsed.conversationId !== resume) return null
  return parsed
}
export function saveHistory(userId: string, workspaceId: string, value: CachedHistory | null) {
  const key = historyKey(userId, workspaceId)
  if (!value || !value.messages.length || isStale(value.lastActivityAt)) { writeStorage(key, null, 'session'); return }
  const payload = JSON.stringify({ ...value, messages: value.messages.slice(-MAX_CACHED_MESSAGES) })
  writeStorage(key, payload.length <= MAX_CACHED_BYTES ? payload : null, 'session')
}
function load(key: string): Saved | null {
  const raw = readStorage(key, 'session')
  if (!raw) return null
  let saved: Saved | null = null
  try { saved = JSON.parse(raw) as Saved } catch { /* Not ours: forgotten below. */ }
  if (typeof saved?.conversationId !== 'string' || isStale(saved.lastActivityAt)) { save(key, null); return null }
  return saved
}
const save = (key: string, value: Saved | null) => { writeStorage(key, value ? JSON.stringify(value) : null, 'session') }
const fresh = (expiresAt?: string) => Boolean(expiresAt && Date.parse(expiresAt) - Date.now() > 60_000)

// A screenshot upload (§5.1) over XHR, which reports upload progress (fetch doesn't).
const UPLOAD_ERRORS: Record<string, string> = {
  TOO_MANY_ATTACHMENTS: 'Up to 5 screenshots per conversation.',
  CONVERSATION_CLOSED: 'This conversation has ended.',
  ATTACHMENT_TOO_LARGE: 'Screenshots can be up to 5 MB.',
  UNSUPPORTED_TYPE: 'Only PNG, JPEG or WebP images.',
  INVALID_IMAGE: 'The image is damaged or over 8,000 pixels on a side.',
}
function postImage(url: string, token: string, type: string, file: File, onProgress: (fraction: number) => void, signal: AbortSignal) {
  return new Promise<{ status: number; body: { attachment?: { id?: string }; error?: { code?: string } } | null }>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    const abort = () => { xhr.abort(); reject(new DOMException('The upload was cancelled.', 'AbortError')) }
    xhr.open('POST', url)
    xhr.setRequestHeader('Authorization', `Bearer ${token}`)
    xhr.setRequestHeader('Content-Type', type)
    if (file.name) xhr.setRequestHeader('X-Filename', encodeURIComponent(file.name))
    // Held under 100% until the server has stored it.
    xhr.upload.onprogress = event => { if (event.lengthComputable) onProgress(Math.min(.95, event.loaded / event.total)) }
    xhr.onload = () => { let body = null; try { body = JSON.parse(xhr.responseText) } catch { /* No JSON body. */ } resolve({ status: xhr.status, body }) }
    xhr.onerror = () => reject(new Error(`Couldn’t reach ${productName} support. Try again.`))
    xhr.onloadend = () => signal.removeEventListener('abort', abort)
    if (signal.aborted) { abort(); return }
    signal.addEventListener('abort', abort, { once: true })
    xhr.send(file)
  })
}

async function post(origin: string, path: string, body: unknown): Promise<Started> {
  let response: Response
  try { response = await fetch(`${origin}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }) }
  catch { throw new StartError(0, 'NETWORK') }
  const data = await response.json().catch(() => null) as (Started & { error?: { code?: string; retryAfter?: number } }) | null
  if (!response.ok || !data?.socketUrl) throw new StartError(response.status, data?.error?.code ?? 'UNAVAILABLE', data?.error?.retryAfter)
  return data
}
/** How many conversations one open() tries before it gives up for now (each a stale one /chat/resume refused). */
const OPEN_TRIES = 4
const currentConversation = async (): Promise<CurrentSupportConversation | null> => {
  try { return (await supportApi.current()).conversation }
  catch (error) { throw error instanceof ApiError && error.code !== 'NETWORK_UNAVAILABLE' ? new StartError(error.status ?? 400, error.code) : new StartError(0, 'NETWORK') }
}
// The handoff from Nightmail. No token means support signing isn't configured here; a refusal (not a lost network) is final too.
const handoff = async (shareContent: boolean) => {
  let token: string | null
  try { ({ token } = await supportApi.contact({ shareContent })) }
  catch (error) { throw error instanceof ApiError && error.code !== 'NETWORK_UNAVAILABLE' ? new StartError(error.status ?? 400, error.code) : new StartError(0, 'NETWORK') }
  if (!token) throw new StartError(503, 'NO_HANDOFF')
  return token
}

/** Files a message the chat can't take as a ticket for the team (POST /v1/contact-support with ticket): Nightmail's own
 *  API, so it works while the support Worker is down. 429 is the person's hourly limit; anything else is kept and retried. */
async function fileTicket(text: string): Promise<FiledTicket> {
  try {
    const { ticket } = await supportApi.contact({ shareContent: false, ticket: text })
    if (!ticket) throw new FileError('unreachable')
    return ticket
  } catch (error) {
    if (error instanceof FileError) throw error
    throw new FileError(error instanceof ApiError && error.status === 429 ? 'capped' : 'unreachable')
  }
}

export function createSocketTransport({ origin, userId, workspaceId, resume }: { origin: string; userId: string; workspaceId: string; resume?: string | null }): SupportTransport {
  const key = storageKey(userId, workspaceId)
  // ?support=<conversationId> (`resume`) opens that chat conversation directly; otherwise keep the workspace's conversation.
  if (resume) save(key, { conversationId: resume })
  const listeners = new Set<(event: TransportEvent) => void>()
  const emit = (event: TransportEvent) => { for (const listener of listeners) listener(event) }
  // After a reload, the saved socket URL reconnects directly while its token is still valid.
  const saved = load(key)
  let socket: WebSocket | null = null, state: Connection = 'idle'
  let started: Started | null = saved?.socketUrl && fresh(saved.expiresAt) ? { conversationId: saved.conversationId, chatToken: '', socketUrl: saved.socketUrl, expiresAt: saved.expiresAt! } : null
  let lastActivityAt: number | undefined = saved?.lastActivityAt
  let checkedEmptyAt = 0
  let wantCreate = false, connecting: Promise<void> | null = null
  // A handoff not spent yet (its token lasts 10 minutes): retrying after the support service failed reuses it rather than
  // signing another, so an outage doesn't use up the person's handoffs for the hour (10, api/src/support/routes.ts) and keep the
  // chat refused after the service is back.
  let unspent: { token: string; at: number } | null = null
  // The support Worker couldn't be reached last time: a new handoff (each counts against that same hourly limit, as every
  // filed ticket does) waits until it answers again, asked with a request that spends nothing (an empty resume: 400).
  let unreachable = false
  const answers = async () => {
    try { return (await fetch(`${origin}/chat/resume`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status < 500 }
    catch { return false }
  }
  const nextHandoff = async () => {
    if (unspent && Date.now() - unspent.at < 8 * 60_000) return unspent.token
    if (unreachable && !await answers()) throw new StartError(0, 'NETWORK')
    const token = await handoff(false)
    unspent = { token, at: Date.now() }
    return token
  }
  let attempt = 0, retry: ReturnType<typeof setTimeout> | undefined, ping: ReturnType<typeof setInterval> | undefined
  let disposed = false, generation = 0
  const setState = (next: Connection, extra: Omit<Extract<TransportEvent, { type: 'connection' }>, 'type' | 'state'> = {}) => { state = next; emit({ type: 'connection', state: next, ...extra }) }

  // Look up the workspace's open conversation from Nightmail (when none is cached locally), resume it if one exists,
  // or start one only when `wantCreate` is true (the person sent a message, attached a screenshot or asked for a person).
  // A conversation /chat/resume refused is never tried again in this open(), even when Nightmail still lists it as the
  // open one: it starts fresh instead (or stays ready), and a few tries in all bound the loop.
  const persistSaved = (next?: Started | null) => {
    const entry = next ?? started
    if (!entry) return
    save(key, { conversationId: entry.conversationId, socketUrl: entry.socketUrl, expiresAt: entry.expiresAt, ...(lastActivityAt !== undefined ? { lastActivityAt } : {}) })
  }
  async function open(): Promise<Started | null> {
    let conversationId = load(key)?.conversationId ?? null
    const refused = new Set<string>()
    for (let tries = 0; ; tries++) {
      try {
        if (!conversationId) {
          // If the initial open check just saw no active chat, go straight to /chat/start (which also checks D1 for resume).
          const skipCheck = wantCreate && checkedEmptyAt > 0 && Date.now() - checkedEmptyAt < 60_000
          const found = skipCheck ? null : await currentConversation()
          if (found && isStale(found.lastMessageAt ?? found.createdAt)) {
            conversationId = null
          } else {
            conversationId = found?.id && !refused.has(found.id) ? found.id : null
            if (found && conversationId) {
              const ms = Date.parse(found.lastMessageAt ?? found.createdAt)
              if (Number.isFinite(ms)) lastActivityAt = ms
            }
          }
          if (!conversationId) {
            if (!skipCheck) checkedEmptyAt = Date.now()
            if (!wantCreate) return null
          } else {
            checkedEmptyAt = 0
          }
        }
        const token = await nextHandoff()
        const result = conversationId
          ? await post(origin, '/chat/resume', { conversationId, handoff: token })
          : await post(origin, '/chat/start', { handoff: token, resume: true })
        unspent = null
        checkedEmptyAt = 0
        if (!conversationId) lastActivityAt = Date.now()
        return result
      } catch (error) {
        checkedEmptyAt = 0
        if (!(error instanceof StartError)) throw error
        // Stale or closed conversation, or an email conversation: forget it, then stay ready or start fresh if sending.
        if (conversationId && (error.status === 404 || error.code === 'EMAIL_CONVERSATION')) {
          refused.add(conversationId)
          save(key, null)
          saveHistory(userId, workspaceId, null)
          lastActivityAt = undefined
          conversationId = null
          if (!wantCreate) return null
          if (tries < OPEN_TRIES) continue
        }
        if (error.code === 'HANDOFF_INVALID' || error.code === 'HANDOFF_USED') unspent = null
        if (tries === 0 && (error.code === 'HANDOFF_INVALID' || error.code === 'HANDOFF_USED')) continue
        throw error
      }
    }
  }
  function schedule() {
    if (disposed) return
    const delay = Math.min(30_000, 1000 * 2 ** attempt++)
    setState('offline', { retryAt: Date.now() + delay })
    clearTimeout(retry)
    retry = setTimeout(() => { void connect() }, delay)
  }
  function teardown() {
    clearInterval(ping); ping = undefined
    if (socket) { socket.onopen = socket.onmessage = socket.onclose = socket.onerror = null; socket.close(1000); socket = null }
  }
  async function connect(options?: { create?: boolean }) {
    if (options?.create) wantCreate = true
    if (disposed || (state === 'open' && socket)) return
    if (state === 'connecting') {
      while (connecting) await connecting
      const after = state as Connection
      if (!options?.create || started || disposed || after === 'open' || after === 'unavailable' || after === 'offline') return
    }
    clearTimeout(retry)
    const current = ++generation
    setState('connecting')
    teardown()
    const run = (async () => {
      let fromCache = false
      try {
        // A chat token that hasn't expired reconnects directly; otherwise check Nightmail and resume/start.
        if (started && fresh(started.expiresAt)) fromCache = true
        else {
          const result = await open()
          if (current !== generation || disposed) return
          if (!result) {
            if (wantCreate) { state = 'idle'; void connect({ create: true }); return }
            setState('ready')
            return
          }
          started = result
        }
      } catch (error) {
        if (current !== generation) return
        if (error instanceof StartError && error.code === 'RATE_LIMITED') { setState('unavailable', { reason: 'RATE_LIMITED', retryAt: Date.now() + (error.retryAfter ?? 60) * 1000 }); return }
        if (error instanceof StartError && (error.code === 'NO_HANDOFF' || error.status >= 400 && error.status < 500 && error.status !== 408)) { setState('unavailable', { reason: error.code }); return }
        unreachable = true
        schedule()
        return
      }
      if (current !== generation || disposed || !started) return
      persistSaved(started)
      let opened = false
      const ws = socket = new WebSocket(started.socketUrl)
      ws.onopen = () => {
        opened = true; attempt = 0; unreachable = false
        setState('open')
        ping = setInterval(() => send({ type: 'ping' }), 30_000)
      }
      ws.onmessage = event => {
        const message = parseServerMessage(event.data)
        if (!message) return
        // GRANT_EXPIRED: account access ended; a fresh handoff renews it and the agent carries on.
        if (message.type === 'error' && message.code === 'GRANT_EXPIRED') { started = null; teardown(); state = 'idle'; void connect(); return }
        if (message.type === 'error' && message.code === 'BAD_MESSAGE') console.warn('[support] the server refused a message from the panel', message.message)
        if (message.type === 'history') {
          const latest = Array.isArray(message.messages) ? message.messages.reduce((max, item) => { const ms = Date.parse(item.at); return Number.isFinite(ms) && ms > max ? ms : max }, 0) : 0
          if (latest > 0) { lastActivityAt = latest; persistSaved() }
        } else if (message.type === 'message.start' || message.type === 'message.end' || message.type === 'ticket.filed' || message.type === 'consent.request' || message.type === 'action.request') {
          lastActivityAt = Date.now(); persistSaved()
        }
        if (message.type === 'closed' || message.type === 'hello' && message.status === 'closed') { save(key, null); saveHistory(userId, workspaceId, null); lastActivityAt = undefined; wantCreate = false }
        emit({ type: 'server', message })
      }
      ws.onclose = event => {
        if (socket !== ws) return
        teardown()
        // 1000: the conversation ended (a closed message came first); nothing to reconnect to.
        if (opened && event.code === 1000) { setState('idle'); return }
        // Refused before opening (expired/revoked cached token or closed conversation), or closed for an expired token:
        // drop the cached socket and renew via open(). A refused cached socket retries immediately without flashing offline.
        if (!opened || event.code === 4401 || event.code === 1008) started = null
        state = 'idle'
        if ((opened && event.code === 4401) || (!opened && fromCache)) void connect()
        else schedule()
      }
    })()
    connecting = run
    try { await run } finally { if (connecting === run) connecting = null }
  }
  function send(message: ClientMessage) {
    if (!socket || socket.readyState !== WebSocket.OPEN) return false
    socket.send(JSON.stringify(message))
    if (message.type === 'user.message') { lastActivityAt = Date.now(); persistSaved() }
    return true
  }
  const online = () => { if (state === 'offline') { attempt = 0; void connect() } }
  window.addEventListener('online', online)
  return {
    kind: 'live',
    connect: options => { attempt = 0; void connect(options) },
    send,
    // Allow on a consent card (PROTOCOL.md §4.3): the person tells Nightmail with their own session, then the frame says
    // so. The support Worker allows content only if Nightmail's scope agrees, so a failed call still sends the frame.
    async allowContent(requestId) {
      const conversationId = started?.conversationId ?? load(key)?.conversationId
      if (conversationId) { try { await supportApi.allowContent(conversationId) } catch { /* The Worker asks Nightmail itself. */ } }
      send({ type: 'consent.respond', requestId, decision: 'allow' })
    },
    readAction: (actionId, signal) => supportActionsApi.get(actionId, signal),
    // Nightmail runs the change for the person's session; the hint only wakes the agent, which reads what came of it
    // from Nightmail itself. A hint lost to a closed socket costs nothing: the agent reads it at its next turn.
    async decideAction(actionId, decision) {
      const action = await supportActionsApi[decision](actionId)
      send({ type: 'action.resolved', actionId })
      return action
    },
    uploads: true,
    // POST /c/<conversationId>/attachments with the chat token (the one in the socket URL after a reload). If no
    // conversation exists yet ('ready'), starts one first; a rejected token renews through /chat/resume once.
    async upload(file, onProgress, signal) {
      const type = await sniff(file)
      if (!type) throw new Error(UPLOAD_ERRORS.UNSUPPORTED_TYPE)
      for (let tries = 0; ; tries++) {
        if (!started) await connect({ create: true })
        if (!started) throw new Error(`Not connected to ${productName} support yet. Try again in a moment.`)
        const token = started.chatToken || new URL(started.socketUrl).searchParams.get('token') || ''
        const { status, body } = await postImage(`${origin}/c/${encodeURIComponent(started.conversationId)}/attachments`, token, type, file, onProgress, signal)
        if (status === 201 && body?.attachment?.id) return { id: body.attachment.id }
        if (status === 401 && tries === 0) { started = null; generation++; teardown(); state = 'idle'; await connect({ create: true }); continue }
        throw new Error(UPLOAD_ERRORS[body?.error?.code ?? ''] ?? 'The upload failed. Try again.')
      }
    },
    restart() { save(key, null); saveHistory(userId, workspaceId, null); started = null; lastActivityAt = undefined; checkedEmptyAt = 0; wantCreate = false; generation++; teardown(); attempt = 0; setState('ready') },
    // The ticket's conversation is this person's chat now (Nightmail put the message in their open chat, or opened one):
    // reconnecting resumes it, never starts another.
    async file(text) {
      const ticket = await fileTicket(text)
      wantCreate = false
      checkedEmptyAt = 0
      lastActivityAt = Date.now()
      if (started?.conversationId !== ticket.conversationId) { started = null; save(key, { conversationId: ticket.conversationId, lastActivityAt }) }
      else persistSaved()
      return ticket
    },
    dispose() { disposed = true; generation++; clearTimeout(retry); teardown(); window.removeEventListener('online', online); listeners.clear() },
    subscribe(listener) { listeners.add(listener); return () => { listeners.delete(listener) } },
  }
}

/** No support Worker for this dashboard (supportOrigin() is null): refused from the start (a listener hears it as it
 *  subscribes, so the panel never shows a loading state first), so every message is filed as a ticket for the team. */
export function createUnavailableTransport(): SupportTransport {
  const listeners = new Set<(event: TransportEvent) => void>()
  const refused: TransportEvent = { type: 'connection', state: 'unavailable', reason: 'NOT_CONFIGURED' }
  const refuse = () => { for (const listener of listeners) listener(refused) }
  const unavailable = () => Promise.reject(new Error(`${productName} support isn’t available here.`))
  return {
    kind: 'live', connect: refuse, send: () => false, allowContent: async () => {}, readAction: unavailable, decideAction: unavailable, restart: refuse, file: fileTicket,
    uploads: false, upload: unavailable, dispose: () => listeners.clear(),
    subscribe(listener) { listeners.add(listener); listener(refused); return () => { listeners.delete(listener) } },
  }
}

/** The support Worker for this dashboard: VITE_SUPPORT_ORIGIN, else support.<host> on the hosted service's hosts. */
export function supportOrigin(): string | null {
  const configured = import.meta.env.VITE_SUPPORT_ORIGIN as string | undefined
  if (configured) return configured.replace(/\/$/, '')
  const host = window.location.hostname
  return hostedHosts.includes(host) ? `https://${supportHost(host)}` : null
}
