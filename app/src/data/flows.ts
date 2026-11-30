import { useSession } from './context'
import { request } from './live'
import type { QueryDef } from './queries'
import { ApiError } from './types'

// Flows: automated emails an app's events start (api/src/flows). The dashboard only reads them, pauses one and confirms
// an activation; they are made and changed over the API or by an agent. Present only where GET /v1/me says flows: true.
export type FlowState = 'draft' | 'active' | 'paused'
export interface FlowSummary {
  id: string; name: string; state: FlowState; revision: number
  live: { version: number; digest: string; publishedAt: string } | null
  pendingReview: { id: string; kind: 'activate' | 'resume'; expiresAt: string; reviewUrl: string } | null
  createdAt: string; updatedAt: string
}
/** A step as a definition writes it. A draft may be incomplete, so every field is read defensively. */
export type FlowStepDefinition =
  | { type: 'send'; template?: { id?: string; revision?: number }; skipIf?: { tag?: string }; topicId?: string; next?: string }
  | { type: 'wait'; duration?: string; next?: string }
  | { type: 'exit' }
export interface FlowDefinition { name?: string; from?: string; trigger?: { type?: string; name?: string }; start?: string; steps?: Record<string, FlowStepDefinition> }
export interface Flow extends FlowSummary { definition: FlowDefinition }
/** Where a template variable's value comes from, and the literal or the fallback a person without it gets. */
export interface FlowVariable { name: string; source: string; value: string | number | boolean }
/** One email as a person approving it sees it: its own sender name, reply-to and topic (each template sets them). */
export interface FlowEmailFacts { templateId: string; templateRevision: number; subject: string; sampleSubject: string; previewText: string | null; fromName: string | null; replyTo: string[]; variables: FlowVariable[]; topic: { id: string; name: string; subscribedByDefault: boolean } | null }
export interface FlowVersionEmail extends FlowEmailFacts { node: string }
/** The definition's caps, as approved: per person and for the whole flow, in 24 hours. */
export interface FlowCaps { perContact24h: number; perFlow24h: number }
export interface FlowVersion { flowId: string; version: number; definition: FlowDefinition; digest: string; publishedAt: string; approvedBy: string; emails: FlowVersionEmail[]; from: string; postalAddress: string; caps: FlowCaps }
export type FlowReviewStep =
  | ({ node: string; type: 'send'; skipIf: { tag: string } | null } & FlowEmailFacts)
  | { node: string; type: 'wait'; duration: string }
  | { node: string; type: 'exit' }
export type FlowReviewState = 'open' | 'expired' | 'consumed' | 'stale'
export interface FlowLimits { enrollments: { cap: number; used: number } }
/** getFlowActivationReview: the content fields come only while the review is open. */
export interface FlowReview {
  id: string; flowId: string; flowName: string; kind: 'activate' | 'resume'; state: FlowReviewState
  requestedBy: { credential: string; label?: string }; requestedAt: string; expiresAt: string; digest: string
  from?: string; postalAddress?: string; caps?: FlowCaps
  trigger?: { type: string; name: string }; steps: FlowReviewStep[]; limits?: FlowLimits; enrolledNow?: number
}
/** One email rendered as a recipient gets it: data for the sandboxed preview, never markup for this page. */
export interface FlowEmail { node: string; subject: string; html: string | null; text: string; unsubscribeHost: string | null }

/** validateFlow: each problem with a definition, at the field it names (a JSON pointer) and, for a step's, the step. */
export interface FlowIssue { pointer: string; node?: string; code: string; message: string; hint?: string }
/** getFlowStats: the whole flow's enrollments and the pilot, and per step of the shown (live) version its counts. */
export interface FlowStepCounts { node: string; type: 'send' | 'wait' | 'exit'; entered: number; waiting: number; skipped: Record<string, number> }
export interface FlowStats { flowId: string; asOf: string; version: number | null; pilot: { used: number; cap: number }; enrollments: Record<FlowEnrollmentState, number>; steps: FlowStepCounts[] }
export type FlowEnrollmentState = 'active' | 'completed' | 'exited' | 'failed'
export interface FlowEnrollmentSummary { id: string; contactId: string; version: number; state: FlowEnrollmentState; reason: string | null; startedAt: string; endedAt: string | null; nextAt: string | null }
/** One step a person reached: when it was due and settled, and why it went as it did. */
export interface FlowTraceStep { node: string; type: 'send' | 'wait' | 'exit'; state: 'pending' | 'skipped' | 'done' | 'cancelled'; dueAt: string; at: string | null; decision: { reason?: string } }
export interface FlowEnrollment extends FlowEnrollmentSummary { flowId: string; trace: FlowTraceStep[] }

// A dot segment is never sent: a browser resolves it, so the read would answer as another address (a flow in place of one
// person's run). It is not an id the API makes, so it is not found, in the API's own words and without a request.
function segment(value: string | number, entity: () => string) {
  if (value === '.' || value === '..') throw new ApiError(`${entity()} was not found.`, 'NOT_FOUND', {}, undefined, 404)
  return '/' + encodeURIComponent(String(value))
}
const entities = new Map<string | number | undefined, string>([['versions', 'Flow version'], ['emails', 'Email'], ['approvals', 'Review'], ['enrollments', 'Enrollment']])
const path = (...parts: (string | number)[]) => '/v1/flows' + parts.map((part, i) => segment(part, () => entities.get(parts[i - 1]) ?? 'Flow')).join('')
export const flowsApi = {
  list: (cursor: string | undefined, signal?: AbortSignal) => request<{ data: FlowSummary[]; nextCursor: string | null }>(`/v1/flows?limit=50${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, { signal }),
  get: (id: string, signal?: AbortSignal) => request<Flow>(path(id), { signal }),
  version: (id: string, version: number, signal?: AbortSignal) => request<FlowVersion>(path(id, 'versions', version), { signal }),
  versionEmail: (id: string, version: number, node: string, signal?: AbortSignal) => request<FlowEmail>(path(id, 'versions', version, 'emails', node), { signal }),
  review: (id: string, reviewId: string, signal?: AbortSignal) => request<FlowReview>(path(id, 'approvals', reviewId), { signal }),
  reviewEmail: (id: string, reviewId: string, node: string, signal?: AbortSignal) => request<FlowEmail>(path(id, 'approvals', reviewId, 'emails', node), { signal }),
  confirm: (id: string, reviewId: string, digest: string) => request<{ activeVersion: number; digest: string; activatedAt: string }>(path(id, 'approvals', reviewId, 'confirm'), { method: 'POST', body: { digest } }),
  pause: (id: string) => request<{ state: 'paused'; held: number }>(path(id, 'pause'), { method: 'POST' }),
  validate: (definition: unknown, signal?: AbortSignal) => request<{ valid: boolean; issues: FlowIssue[] }>('/v1/flows/validate', { method: 'POST', body: { definition }, signal }),
  stats: (id: string, signal?: AbortSignal) => request<FlowStats>(path(id, 'stats'), { signal }),
  enrollments: (id: string, cursor: string | undefined, signal?: AbortSignal) => request<{ data: FlowEnrollmentSummary[]; nextCursor: string | null }>(`${path(id, 'enrollments')}?limit=50${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, { signal }),
  enrollment: (id: string, enrollmentId: string, signal?: AbortSignal) => request<FlowEnrollment>(path(id, 'enrollments', enrollmentId), { signal }),
  /** A draft's email subject, as its template is published now (a draft has no pinned copy yet). */
  template: (id: string, signal?: AbortSignal) => request<{ id: string; published: { subject: string } | null }>(`/v1/templates${segment(id, () => 'Template')}`, { signal }),
}
const def = <T,>(key: readonly unknown[], read: (signal: AbortSignal) => Promise<T>): QueryDef<T> => ({ key, read: (_api, signal) => read(signal) })
export const flowQueries = {
  list: (cursor?: string) => def(['flows', cursor ?? null], signal => flowsApi.list(cursor, signal)),
  flow: (id: string) => def(['flow', id], signal => flowsApi.get(id, signal)),
  version: (id: string, version: number) => def(['flow', id, 'version', version], signal => flowsApi.version(id, version, signal)),
  template: (id: string) => def(['flow-template', id], signal => flowsApi.template(id, signal)),
  review: (id: string, reviewId: string) => def(['flow-review', id, reviewId], signal => flowsApi.review(id, reviewId, signal)),
  stats: (id: string) => def(['flow', id, 'stats'], signal => flowsApi.stats(id, signal)),
  enrollments: (id: string, cursor?: string) => def(['flow', id, 'enrollments', cursor ?? null], signal => flowsApi.enrollments(id, cursor, signal)),
  enrollment: (id: string, enrollmentId: string) => def(['flow', id, 'enrollment', enrollmentId], signal => flowsApi.enrollment(id, enrollmentId, signal)),
}
/** What a confirmation or a pause changes. */
export const flowsChanged = ['flows', 'flow', 'flow-review', 'activity'] as const
export const useFlowsOn = () => useSession()?.identity?.flows === true
