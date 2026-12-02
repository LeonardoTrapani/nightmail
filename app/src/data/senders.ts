import { useSession } from './context'
import { request } from './live'
import type { QueryDef } from './queries'
import { ApiError } from './types'

// Senders: a workspace's child senders (api/src/senders), each with its own domains, daily limit and keys. The page
// lists them, makes and changes one, pauses or resumes it and makes a key for it. Present only where GET /v1/me says
// senders: true.
export type SenderStatus = 'active' | 'paused'
/** listSenders and getSender. The root (parentId null) is the workspace itself: it has no limit or domains of its own
 *  and sends from every domain not assigned to a child. */
export interface Sender { id: string; parentId: string | null; name: string; clientReference: string | null; status: SenderStatus; dailyLimit: number | null; domains: string[]; createdAt: string; updatedAt: string }
/** createSender. dailyLimit: recipients it may send to in any rolling 24 hours. */
export interface SenderInput { name: string; dailyLimit: number; clientReference?: string; domains: string[] }
/** updateSender: only the fields that change. domains replaces what it had; clientReference null removes it. */
export interface SenderChange { name?: string; dailyLimit?: number; clientReference?: string | null; status?: SenderStatus; domains?: string[] }

// A dot segment is never sent: a browser resolves it, so the write would reach another address (data/flows.ts).
const one = (id: string) => {
  if (id === '.' || id === '..') throw new ApiError('Sender was not found.', 'NOT_FOUND', {}, undefined, 404)
  return '/v1/senders/' + encodeURIComponent(id)
}
export const sendersApi = {
  list: (cursor: string | undefined, signal?: AbortSignal) => request<{ data: Sender[]; nextCursor: string | null }>(`/v1/senders?limit=50${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, { signal }),
  create: (input: SenderInput) => request<Sender>('/v1/senders', { method: 'POST', body: input }),
  update: (id: string, change: SenderChange) => request<Sender>(one(id), { method: 'PATCH', body: change }),
}
const def = <T,>(key: readonly unknown[], read: (signal: AbortSignal) => Promise<T>): QueryDef<T> => ({ key, read: (_api, signal) => read(signal) })
export const senderQueries = {
  list: (cursor?: string) => def(['senders', cursor ?? null], signal => sendersApi.list(cursor, signal)),
}
/** What making or changing a sender changes. A key made for one is an API key: data/invalidation.ts apiKeys. */
export const sendersChanged = ['senders', 'activity'] as const
export const useSendersOn = () => useSession()?.identity?.senders === true