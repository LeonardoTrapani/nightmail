import type { ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { CircleCheck, CircleHelp, Hourglass, Mail } from 'lucide-react'
import { useApiDef, useApiQuery } from '../../data/context'
import { flowQueries, type Flow, type FlowEnrollmentState, type FlowEnrollmentSummary, type FlowStats, type FlowStepCounts, type FlowTraceStep } from '../../data/flows'
import { ApiError } from '../../data/types'
import { DataTable, Dialog, EmptyState, ErrorState, Icon, Pagination, SectionHeader, SkeletonText, StatusBadge } from '../../components/ui'
import { PrivateAddress } from '../../components/PrivateAddress'
import { date, label as words, shortDateTimeZoned } from '../../lib/format'
import { useCursorPagination } from '../../lib/pagination'
import { WrittenSubject } from './FlowGraph'
import { peopleColumns } from './skeletons'
import { own, waitText } from './words'

// What a flow did, read-only (getFlowStats, listFlowEnrollments, getFlowEnrollment): counts on each step, the people in
// it, and one person's steps. A send step sends nothing yet: whoever reaches one waits at it (api/src/flows/runner.ts).

/** Why a person left or a step was skipped: a tag (tag:<tag>), consent, a suppression or the time limit. */
const stopWords: Record<string, string> = {
  unsubscribed: 'unsubscribed', consent_missing: 'no marketing consent', contact_deleted: 'contact deleted', enrollment_ended: 'left the flow', expired: 'past its time limit',
  hard_bounce: 'address bounced', soft_bounce: 'address bounced', transient: 'address bounced', complaint: 'marked an email as spam', email_validation: 'address undeliverable', suppressed: 'address suppressed',
}
function reasonWords(reason: string | null | undefined) {
  if (!reason) return 'left the flow'
  return reason.startsWith('tag:') ? `tagged ${reason.slice(4)}` : own(stopWords, reason) ?? words(reason).toLowerCase()
}

/** One email step's counts in a few words ("2 waiting here", "1 skipped"); names the reason only when it differs from the step's skip condition. */
export function sendCounts(counts: FlowStepCounts | undefined, skipTag?: string) {
  if (!counts) return undefined
  const parts = [...counts.waiting > 0 ? [`${counts.waiting} waiting here`] : [], ...Object.entries(counts.skipped).map(([reason, n]) => skipTag && reason === `tag:${skipTag}` ? `${n} skipped` : `${n} skipped: ${reasonWords(reason)}`)]
  return parts.length ? parts : undefined
}
/** A wait's count: how many are waiting there now, only when anyone is. */
export const waitCounts = (counts: FlowStepCounts | undefined) => counts?.waiting ? `${counts.waiting} waiting` : undefined

/** How many people are in it now and how much of the pilot is used. */
export const peopleText = (inFlow: number, used: number, cap: number) => `${inFlow} in this flow · ${used} of ${cap} pilot places used`

const stateWords: Record<FlowEnrollmentState, string> = { active: 'Active', completed: 'Completed', exited: 'Stopped', failed: 'Stopped' }
const stateText = (state: FlowEnrollmentState) => own(stateWords, state) ?? words(state)
const stateTone = (state: FlowEnrollmentState) => state === 'active' || state === 'completed' ? 'success' : 'neutral'
const day = (at: string) => date(at, { month: 'short', day: 'numeric' })
/** When a person entered (their next decision's time says nothing a reader can act on), or when or why they left. */
function whereText(row: FlowEnrollmentSummary) {
  if (row.state === 'active') return `Entered ${day(row.startedAt)}`
  if (row.state === 'completed') return `Done ${day(row.endedAt ?? row.startedAt)}`
  return reasonWords(row.reason).replace(/^./, c => c.toUpperCase())
}
/** A contact by its address (masked in privacy mode), read as the contact pages read it. Only a 404 says it was deleted. */
function Person({ id }: { id: string }) {
  const contact = useApiQuery(['contacts', id], (api, signal) => api.contacts.get(id, signal))
  return contact.data ? <PrivateAddress value={contact.data.email} /> : contact.isError ? <span className="muted">{contact.error instanceof ApiError && contact.error.status === 404 ? 'Deleted contact' : '—'}</span> : <SkeletonText width={140} lineHeight={18} />
}

/** The people a flow enrolled, oldest first; a row opens their steps (?person=<enrollment>). */
export function FlowPeople({ flow, stats }: { flow: Flow; stats: FlowStats }) {
  const [params, setParams] = useSearchParams(), person = params.get('person')
  const pagination = useCursorPagination(), query = useApiDef(flowQueries.enrollments(flow.id, pagination.cursor), { keepPrevious: true })
  const total = Object.values(stats.enrollments).reduce((sum, n) => sum + n, 0), rows = query.data?.data ?? [], next = query.data?.nextCursor ?? null
  const show = (id: string | null) => setParams(current => { const next = new URLSearchParams(current); if (id === null) next.delete('person'); else next.set('person', id); return next })
  return <section className="section">
    <SectionHeader title="People" />
    {query.isError ? <ErrorState error={query.error} onRetry={() => void query.refetch()} /> : <>
      <DataTable loading={query.isPending} skeletonRows={Math.min(Math.max(total, 1), 50)} rows={rows} rowKey={row => row.id} onRowClick={row => show(row.id)} rowLabel={() => 'Open this person’s steps'}
        empty={<EmptyState title="Nobody yet" />} columns={[
          { ...peopleColumns[0]!, render: row => <Person id={row.contactId} /> },
          { ...peopleColumns[1]!, render: row => <StatusBadge status={stateText(row.state)} tone={stateTone(row.state)} /> },
          { ...peopleColumns[2]!, render: row => whereText(row) },
        ]} />
      {(pagination.page > 1 || next) && <Pagination page={pagination.page} pageSize={50} nextCursor={next} onPageChange={page => pagination.onPageChange(page, next)} />}
    </>}
    {person && <PersonDialog flow={flow} enrollmentId={person} onClose={() => show(null)} />}
  </section>
}

/** One step a person reached, in words: what happened and when. */
function outcome(step: FlowTraceStep) {
  const when = step.at ?? step.dueAt
  switch (step.state) {
    case 'pending': return step.type === 'send' ? 'Waiting at this email' : step.type === 'wait' ? `Waiting until ${day(step.dueAt)}` : 'Waiting'
    case 'skipped': return `Skipped: ${reasonWords(step.decision.reason)}`
    case 'done': return step.type === 'exit' ? `Completed · ${shortDateTimeZoned(when)}` : `Waited until ${day(when)}`
    case 'cancelled': return `Stopped: ${reasonWords(step.decision.reason)}`
  }
}
const stepIcon = { send: Mail, wait: Hourglass, exit: CircleCheck } as const
/** A person's run through the flow: each step they reached with its outcome. */
function PersonDialog({ flow, enrollmentId, onClose }: { flow: Flow; enrollmentId: string; onClose: () => void }) {
  const run = useApiDef(flowQueries.enrollment(flow.id, enrollmentId)), data = run.data
  // The version they are on names each step: an email by its subject as written, a wait by its length.
  const version = useApiQuery(flowQueries.version(flow.id, data?.version ?? 0).key, flowQueries.version(flow.id, data?.version ?? 0).read, { enabled: Boolean(data) })
  const nameOf = (step: FlowTraceStep) => {
    if (step.type === 'exit') return 'End'
    if (step.type === 'wait') { const defined = own(version.data?.definition.steps ?? {}, step.node); return `Wait ${waitText(defined?.type === 'wait' ? defined.duration : undefined).replace(/^Wait$/, '')}`.trim() }
    return <WrittenSubject text={version.data?.emails.find(email => email.node === step.node)?.subject ?? 'Email'} />
  }
  const title: ReactNode = data ? <Person id={data.contactId} /> : <SkeletonText width={160} lineHeight={20} />
  return <Dialog open onOpenChange={open => { if (!open) onClose() }} title={title} size="lg">
    {run.isError ? <ErrorState error={run.error} onRetry={() => void run.refetch()} /> : !data || version.isPending ? <SkeletonText width="60%" /> : <div className="flow-person">
      <p className="flow-page__line">{stateText(data.state)} · version {data.version} · started {day(data.startedAt)}</p>
      <ol className="flow-steps">{data.trace.map(step => <TraceRow key={step.node} step={step} name={nameOf(step)} />)}</ol>
    </div>}
  </Dialog>
}
function TraceRow({ step, name }: { step: FlowTraceStep; name: ReactNode }) {
  return <li className="flow-step">
    <span className="flow-step__icon"><Icon icon={own(stepIcon, step.type) ?? CircleHelp} size="sm" tone="muted" /></span>
    <span className="flow-step__main"><span className="flow-step__subject">{name}</span><span className="flow-step__note">{outcome(step)}</span></span>
  </li>
}
