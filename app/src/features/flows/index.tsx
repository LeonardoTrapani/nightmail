import { useRef, useState, type ReactNode } from 'react'
import { useQueries } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router'
import { TriangleAlert } from 'lucide-react'
import { useApiDef, useApiMutation, useApiQuery, useWorkspaceAccess } from '../../data/context'
import { flowQueries, flowsApi, flowsChanged, useFlowsOn, type Flow, type FlowCaps, type FlowEmail, type FlowEmailFacts, type FlowIssue, type FlowStepCounts, type FlowVersionEmail, type FlowReview, type FlowReviewStep, type FlowState, type FlowVariable } from '../../data/flows'
import { Alert, Button, ButtonLink, ConfirmDialog, DataTable, Dialog, DropdownMenu, EmptyState, ErrorState, FactsRow, Icon, KeyValues, PageHeader, Pagination, Skeleton, SkeletonText, StatusBadge, useToast, type Fact } from '../../components/ui'
import { EmailPreview } from '../../components/EmailPreview'
import { PrivateAddress } from '../../components/PrivateAddress'
import { date, relativeTime } from '../../lib/format'
import { useCursorPagination } from '../../lib/pagination'
import { usePhone } from '../../lib/media'
import { AdminOnlyPage } from '../settings/admin-only'
import { FlowsRouteSkeleton, StepsSkeleton, SummarySkeleton, flowColumns, flowFactLabels } from './skeletons'
import { FlowPeople, peopleText, sendCounts, waitCounts } from './people'
import { FlowGraph, WrittenSubject, type GraphNodeView } from './FlowGraph'
import { draftTemplates, readGraph, type FlowGraph as Graph, type GraphStep } from './graph'
import { placeIssues } from './issues'
import { own, waitText } from './words'
import './flows.css'

// Flows are made and changed over the API or by an agent; here they are read, paused and confirmed. Every page is an
// unknown address where flows are off (GET /v1/me flows), as /smtp-imap is without a mail gateway.
const notFound = <EmptyState headingAs="h1" title="Page not found" action={<Link to="/overview">Return to overview</Link>} />
const flowPath = (id: string) => `/flows/${encodeURIComponent(id)}`
const status = (state: FlowState) => state === 'draft' ? 'Draft' : state === 'active' ? 'Active' : 'Paused'

/** What asked for a review, by the names Settings gives credentials: an API key by its name, a person by their address. */
function AskedBy({ credential, label }: FlowReview['requestedBy']) {
  if (credential === 'apiKey') return <>{label ? `API key “${label}”` : 'an API key'}</>
  const who = label && (label.includes('@') ? <PrivateAddress value={label} /> : label)
  const kind = credential === 'agentToken' ? 'an agent token' : credential === 'mcp' ? 'a connected agent' : undefined
  return <>{kind ? <>{kind}{who && <> for {who}</>}</> : who || 'the dashboard'}</>
}
/** Who an email under a topic reaches: everyone subscribed unless they opted out of it, or only those who opted in. */
const reachParts = (topic: NonNullable<FlowEmailFacts['topic']>) => [topic.name, topic.subscribedByDefault ? 'everyone unless opted out' : 'only those who opted in']
/** An event name that may wrap after each dot, never inside a word. */
export function EventName({ name }: { name: string | undefined }) {
  if (!name) return <>—</>
  return <>{name.split('.').map((part, index) => <span key={index}>{index > 0 && <>.<wbr /></>}{part}</span>)}</>
}
/** The sender name every email shows, when they all show the same one: it is said once, beside the address. */
const sharedName = (emails: Pick<FlowEmailFacts, 'fromName'>[]) => emails.length && emails.every(email => email.fromName === emails[0]!.fromName) ? emails[0]!.fromName : undefined
/** The caps in words: per person and for the whole flow, each in 24 hours. */
const capsText = (caps: FlowCaps) => `Per day: ${caps.perContact24h} email${caps.perContact24h === 1 ? '' : 's'} per person · ${caps.perFlow24h} in all`

// ---------------------------------------------------------------- the list
export function FlowsPage() {
  if (!useFlowsOn()) return notFound
  return <FlowsList />
}
function FlowsList() {
  const pagination = useCursorPagination()
  // Polled while shown, so a flow an agent creates appears without a reload.
  const query = useApiDef(flowQueries.list(pagination.cursor), { keepPrevious: true, interval: 5_000 })
  const next = query.data?.nextCursor ?? null
  return <div className="stack">
    <PageHeader title="Flows" />
    {query.isError ? <ErrorState error={query.error} onRetry={() => void query.refetch()} /> : <>
      <DataTable loading={query.isPending} skeletonRows={4} rows={query.data?.data ?? []} rowKey={row => row.id} rowHref={row => flowPath(row.id)}
        empty={<EmptyState title="No flows yet" description="Flows are made over the API or by an agent." />} columns={[
          { ...flowColumns[0]!, render: row => row.name },
          { ...flowColumns[1]!, render: row => <StatusBadge status={status(row.state)} /> },
          { ...flowColumns[2]!, render: row => date(row.updatedAt) },
        ]} />
      {(pagination.page > 1 || next) && <Pagination page={pagination.page} pageSize={50} nextCursor={next} onPageChange={page => pagination.onPageChange(page, next)} />}
    </>}
  </div>
}

// ---------------------------------------------------------------- one flow
/** An email node's quiet lines: its own sender name (when the emails' differ), and the topic someone set on it. */
const emailLines = (email: FlowEmailFacts, shared: string | null | undefined) =>
  [...shared === undefined && email.fromName ? [[email.fromName]] : [], ...email.topic ? [reachParts(email.topic)] : []]
type GraphInputs = { emails?: Map<string, FlowEmailFacts>; shared?: string | null; counts?: Map<string, FlowStepCounts>; issues?: Map<string, string[]>; triggerIssues?: string[]; drafts?: Map<string, string | null>; open?: (node: string) => void }
/** A graph's nodes as the flowchart draws them: the trigger, then each step with what a person approving it needs. An
 *  email says its subject once, as written; with an approved or reviewed copy it opens (as recipients get it), a draft's
 *  (its template's subject now) doesn't: it has no copy yet. */
function graphNodes(graph: Graph, inputs: GraphInputs) {
  const view = (step: GraphStep): GraphNodeView => {
    const issues = inputs.issues?.get(step.node), name = step.node
    if (step.kind === 'send') {
      const email = inputs.emails?.get(step.node)
      if (email) return { name, kind: 'send', title: <WrittenSubject text={email.subject} />, label: email.subject, lines: emailLines(email, inputs.shared), counts: sendCounts(inputs.counts?.get(step.node)), skip: step.skipTag, issues, onOpen: inputs.open && (() => inputs.open!(step.node)) }
      const written = !step.templateId ? undefined : inputs.drafts?.get(step.templateId) ?? undefined
      return { name, kind: 'send', title: written === undefined ? <span className="muted">Email</span> : <WrittenSubject text={written} />, label: written ?? 'no subject yet', skip: step.skipTag, issues }
    }
    // A wait is one short line: its length, and who waits there now.
    if (step.kind === 'wait') { const line = [waitText(step.duration), waitCounts(inputs.counts?.get(step.node))].filter(Boolean).join(' · '); return { name, kind: 'wait', title: line, label: line, issues, signature: JSON.stringify(['wait', step.duration ?? '', issues ?? []]) } }
    if (step.kind === 'exit') return { name, kind: 'exit', title: 'End', label: 'End', issues }
    return { name, kind: 'unknown', title: 'Unknown step', label: `Unknown step ${step.node}`, issues }
  }
  // The start says what starts it: "When" and the event, in mono.
  const trigger: GraphNodeView = { name: '', kind: 'trigger', title: graph.trigger ? <>When <span className="flow-gnode__code"><EventName name={graph.trigger} /></span></> : <span className="muted">No event yet</span>, label: graph.trigger ? `When ${graph.trigger}` : 'No event yet', issues: inputs.triggerIssues }
  return { nodes: [trigger, ...graph.path.map(view)], detached: graph.detached.map(view) }
}
/** A draft's template subjects as written, by template (null: not published), once each has loaded or failed. */
function useDraftSubjects(templateIds: string[]) {
  const results = useQueries({ queries: templateIds.map(id => ({ queryKey: ['nightmail', ...flowQueries.template(id).key], queryFn: ({ signal }: { signal: AbortSignal }) => flowsApi.template(id, signal), staleTime: 30_000 })) })
  return { ready: results.every(result => !result.isPending), subjects: new Map(templateIds.map((id, i) => [id, results[i]?.data?.published?.subject ?? null])) }
}
/** What a flow is, above its graph. A phone stacks it: each fact a row, each line its own. Wider, it is two quiet lines
 *  centred on the graph's axis, drawn once all of it is known (a centred line that grows would move what it holds). */
function FlowSummary({ facts, lines = [], ready = true }: { facts: Fact[]; lines?: ReactNode[]; ready?: boolean }) {
  const phone = usePhone(), said = lines.filter(Boolean)
  if (phone) return <><FactsRow className="flow-facts" items={facts} />{said.map((line, i) => <p key={i} className="flow-page__line">{line}</p>)}</>
  if (!ready) return <SummarySkeleton />
  return <div className="flow-summary">
    <FactsRow className="flow-facts" items={facts} />
    {said.length > 0 && <p className="flow-page__line">{said.map((line, i) => <span key={i}>{i > 0 && ' · '}{line}</span>)}</p>}
  </div>
}
function GraphProblems({ problems }: { problems: string[] }) {
  return problems.length ? <ul className="flow-graph__problems">{problems.map((problem, i) => <li key={i}><Icon icon={TriangleAlert} size="xs" />{problem}</li>)}</ul> : null
}
/** A waiting review's control, named for what it decides. */
const reviewLabel = (kind: 'activate' | 'resume', live: boolean) => kind === 'resume' ? 'Review resume' : live ? 'Review new version' : 'Review activation'
/** What a review page is, above its title. */
const reviewKind = (kind: 'activate' | 'resume', live: boolean) => kind === 'resume' ? 'Resume request' : live ? 'New version' : 'Activation request'

export function FlowPage() {
  if (!useFlowsOn()) return notFound
  const id = useParams().id ?? ''
  // Keyed by flow: how lately one changed says nothing about another.
  return <FlowDetail key={id} id={id} />
}
// Live: the page reads the flow again while it is shown (the app's polite poll: it stops while the tab is hidden and
// backs off on errors), every 1.5 s for two minutes after its draft last changed, then every 4 s; a live or paused flow
// every 15 s. A new revision redraws the graph node by node (FlowGraph keeps each node by its step's name).
function FlowDetail({ id }: { id: string }) {
  const changed = useRef({ revision: 0, at: 0 })
  const flow = useApiDef(flowQueries.flow(id), { interval: data => {
    if (!data) return false
    if (data.revision !== changed.current.revision) changed.current = { revision: data.revision, at: Date.now() }
    return data.state !== 'draft' ? 15_000 : Date.now() - changed.current.at < 120_000 ? 1_500 : 4_000
  } })
  if (flow.isError) return <div className="stack"><PageHeader title="Flow" backTo="/flows" /><ErrorState error={flow.error} onRetry={() => void flow.refetch()} /></div>
  if (!flow.data) return <FlowsRouteSkeleton kind="flow" />
  // Keyed by flow: nothing drawn or opened for one flow carries over to another.
  return <FlowBody key={flow.data.id} flow={flow.data} />
}
function FlowBody({ flow }: { flow: Flow }) {
  const { canAdminister } = useWorkspaceAccess(), live = flow.live
  const version = useApiQuery(flowQueries.version(flow.id, live?.version ?? 0).key, flowQueries.version(flow.id, live?.version ?? 0).read, { enabled: Boolean(live), keepPrevious: true })
  // The opened email as it was when it was opened: a version approved meanwhile says so in the sheet and doesn't close it.
  const [viewing, setViewing] = useState<{ email: FlowVersionEmail; from: string; version: number } | null>(null), [pausing, setPausing] = useState(false)
  // What it did: the people line, each step's counts and the people (a live or paused flow; a draft has run nobody).
  const stats = useApiQuery(flowQueries.stats(flow.id).key, flowQueries.stats(flow.id).read, { enabled: Boolean(live), interval: 15_000 }), counted = new Map((stats.data?.steps ?? []).map(step => [step.node, step]))
  const toast = useToast(), pause = useApiMutation(() => flowsApi.pause(flow.id), undefined, false, flowsChanged)
  // The confirm can't know who is held before the pause (the counts move), so the toast says what the pause did.
  async function pauseNow() {
    const { held } = await pause.mutateAsync(undefined)
    toast(`Paused · ${held} ${held === 1 ? 'person' : 'people'} held`, 'success')
  }
  // A live flow reads as the version people are in; a draft as it is written now, judged by validateFlow (each issue on
  // its node). A draft is drawn a revision at a time, with that revision's issues and template subjects, so a node never
  // fills in after it appears.
  const draftGraph = live ? null : readGraph(flow.definition)
  // A failed read is tried again at the page's own pace (the polite poll, as the flow's above).
  const validation = useApiQuery(['flow', flow.id, 'validate', flow.revision], (_api, signal) => flowsApi.validate(flow.definition, signal), { enabled: !live, interval: (data, failed) => failed && !data ? 4_000 : false })
  const drafts = useDraftSubjects(draftGraph ? draftTemplates(draftGraph) : [])
  const drawn = useRef<{ revision: number; definition: unknown; graph: Graph; issues: FlowIssue[]; checked: boolean; subjects: Map<string, string | null> } | null>(null)
  // Only forward: the validation read is keyed by revision, so an answer for an older revision lands under that revision's
  // key and is never this one's; and a drawing is replaced only by a newer revision's, or by its own once it is checked
  // (drawn without its issues after the read failed, and said so).
  const replaces = !drawn.current || flow.revision > drawn.current.revision || (flow.revision === drawn.current.revision && !drawn.current.checked && Boolean(validation.data))
  if (draftGraph && (validation.data || validation.isError) && drafts.ready && replaces) drawn.current = { revision: flow.revision, definition: flow.definition, graph: draftGraph, issues: validation.data?.issues ?? [], checked: Boolean(validation.data), subjects: drafts.subjects }
  const def = live ? version.data?.definition : flow.definition, emails = new Map((version.data?.emails ?? []).map(email => [email.node, email])), shared = sharedName([...emails.values()])
  // A draft without steps already says "No steps yet" under its trigger: its missing start isn't said twice.
  const drawing = live ? null : drawn.current
  const placed = drawing ? placeIssues(drawing.issues.filter(issue => !(drawing.graph.end.kind === 'empty' && issue.pointer === '/start')), drawing.graph, drawing.definition) : { byNode: undefined, trigger: [], general: [] }
  function openEmail(node: string) {
    const email = emails.get(node)
    if (email && version.data) setViewing({ email, from: version.data.from, version: version.data.version })
  }
  const graph = live ? (version.data ? readGraph(version.data.definition) : null) : drawn.current?.graph ?? null
  const views = graph && graphNodes(graph, live ? { emails, shared, counts: counted, open: openEmail } : { issues: placed.byNode, triggerIssues: placed.trigger, drafts: drawn.current?.subjects })
  // The sender (the event is the graph's start), then what is quiet: a live flow's version and when it was approved, or
  // when a draft last changed; what resuming a paused flow takes; who is in it.
  // A draft's sender may be anything that was sent.
  const from: unknown = def?.from
  const facts: Fact[] = [{ label: flowFactLabels[0], value: typeof from === 'string' && from ? <PrivateAddress value={from} /> : '—' }]
  const phone = usePhone()
  // When it was approved (a live flow) or last edited (a draft). A phone says it beside the status under the title, in
  // the short date; wider, it is in the summary.
  const short = (at: string) => date(at, { month: 'short', day: 'numeric', ...(new Date(at).getUTCFullYear() === new Date().getUTCFullYear() ? {} : { year: 'numeric' }), timeZone: 'UTC' })
  const when = live ? `Version ${live.version} · ${phone ? short(live.publishedAt) : date(live.publishedAt)}` : `Edited ${phone ? short(flow.updatedAt) : date(flow.updatedAt)}`
  const resuming = flow.state === 'paused' && !flow.pendingReview && 'Resuming needs a new review'
  const inIt = live && (stats.data ? peopleText(stats.data.enrollments.active, stats.data.pilot.used, stats.data.pilot.cap) : <SkeletonText width={220} lineHeight={16} />)
  const review = flow.pendingReview && canAdminister ? <ButtonLink variant="primary" to={`${flowPath(flow.id)}/review/${encodeURIComponent(flow.pendingReview.id)}`}>{reviewLabel(flow.pendingReview.kind, Boolean(live))}</ButtonLink> : null
  const badge = <StatusBadge status={status(flow.state)} />, pausable = flow.state === 'active' && canAdminister
  // On a phone the status goes under the title and at most one button shows: the waiting review's, with Pause in the
  // page's menu beside it, or else Pause itself.
  const pauseButton = pausable && <Button variant="secondary" onClick={() => setPausing(true)}>Pause</Button>
  const menu = pausable && review && <DropdownMenu title={flow.name} items={[{ label: 'Pause', destructive: true, onSelect: () => setPausing(true) }]} />
  const header = phone ? <PageHeader className="flow-header" title={flow.name} backTo="/flows" subtitle={<span className="flow-header__status">{badge}<span>· {when.replace(/^Version/, 'version').replace(/^Edited/, 'edited')}</span></span>} actions={(review || pausable) && <>{review ?? pauseButton}{menu}</>} />
    : <PageHeader className="flow-header" title={flow.name} backTo="/flows" actions={<>{badge}{pauseButton}{review}</>} />
  const changed = Boolean(viewing && version.data && version.data.version !== viewing.version && JSON.stringify(emails.get(viewing.email.node)) !== JSON.stringify(viewing.email))
  return <div className="stack flow-page">
    {header}
    <FlowSummary facts={facts} lines={[!phone && when, resuming, inIt]} ready={!live || Boolean((version.data || version.isError) && (stats.data || stats.isError))} />
    {live && (version.isError || stats.isError) ? <ErrorState error={version.error ?? stats.error} onRetry={() => { void version.refetch(); void stats.refetch() }} />
      : !views || (live && !stats.data) ? <StepsSkeleton />
      : <><GraphProblems problems={drawing && !drawing.checked ? ['This draft couldn’t be checked.'] : placed.general} /><FlowGraph label="Steps" nodes={views.nodes} detached={views.detached} end={graph!.end} /></>}
    {live && version.data && stats.data && Object.values(stats.data.enrollments).some(Boolean) && <FlowPeople flow={flow} stats={stats.data} />}
    {viewing && <EmailDialog email={viewing.email} from={viewing.from} changed={changed} onClose={() => setViewing(null)}
      queryKey={['flow-version-email', flow.id, viewing.version, viewing.email.node]} read={signal => flowsApi.versionEmail(flow.id, viewing.version, viewing.email.node, signal)} />}
    <ConfirmDialog className="flow-confirm" open={pausing} onOpenChange={setPausing} title={`Pause ${flow.name}?`} description="Nobody new starts it and no step runs until a new review is confirmed." confirmLabel="Pause" danger onConfirm={pauseNow} />
  </div>
}

// ---------------------------------------------------------------- an email, as its recipients get it
/** Where a variable's value comes from, and what it is without one: "Contact · firstName, else “there”", or a literal. */
function variableText(variable: FlowVariable) {
  const value = `“${String(variable.value)}”`
  if (variable.source === 'literal') return value
  const where = variable.source.replace(/^contact\.properties\./, 'Contact · ').replace(/^event\.properties\./, 'Event · ').replace(/^contact\.(email|name)$/, 'Contact · $1')
  return `${where}, else ${value}`
}
/** One email opened: what decides it (sender, reply-to, preview text, topic, the Unsubscribe link's host, each variable),
 *  then the email itself in the sandboxed preview. A null host means the installation's own (api: sampleEmail). */
function EmailDialog({ email, from, changed = false, queryKey, read, onClose }: { email: FlowEmailFacts; from: string | undefined; changed?: boolean; queryKey: readonly unknown[]; read: (signal: AbortSignal) => Promise<FlowEmail>; onClose: () => void }) {
  const rendered = useApiQuery(queryKey, (_api, signal) => read(signal))
  // The name and the address on their own lines, so a long address wraps whole on a phone.
  const sender = from ? <>{email.fromName && <>{email.fromName}<br /></>}<PrivateAddress value={from} /></> : '—'
  const host = rendered.data ? rendered.data.unsubscribeHost ?? 'Default host' : <SkeletonText width={120} lineHeight={16} />
  const items: [ReactNode, ReactNode][] = [
    ['From', sender],
    ...email.replyTo.length ? [['Reply to', <PrivateAddress key="r" value={email.replyTo.join(', ')} />] as [ReactNode, ReactNode]] : [],
    ...email.previewText ? [['Preview text', email.previewText] as [ReactNode, ReactNode]] : [],
    ...email.topic ? [['Topic', reachParts(email.topic).join(' · ')] as [ReactNode, ReactNode]] : [],
    ['Unsubscribe', host],
    ...email.variables.map(variable => [<code key={variable.name}>{`{{${variable.name}}}`}</code>, variableText(variable)] as [ReactNode, ReactNode]),
  ]
  return <Dialog open onOpenChange={open => { if (!open) onClose() }} title={email.sampleSubject} size="lg">
    <div className="flow-email">
      {changed && <Alert tone="neutral">A newer version changed this email.</Alert>}
      <KeyValues className="flow-email__facts" items={items} />
      {rendered.isError ? <ErrorState error={rendered.error} onRetry={() => void rendered.refetch()} />
        // Waiting: the email's own space (the preview's 400 px), in the skeleton treatment, so the sheet keeps its shape.
        : !rendered.data ? <Skeleton className="flow-email__waiting" height={400} />
        : rendered.data.html ? <EmailPreview html={rendered.data.html} title={email.sampleSubject} respectStyles />
        : <pre className="flow-email__text">{rendered.data.text}</pre>}
    </div>
  </Dialog>
}

// ---------------------------------------------------------------- the activation review
export function FlowReviewPage() {
  const on = useFlowsOn(), { canAdminister } = useWorkspaceAccess(), params = useParams()
  if (!on) return notFound
  if (!canAdminister) return <AdminOnlyPage title="Review" backTo={flowPath(params.id ?? '')} />
  return <Review id={params.id ?? ''} reviewId={params.reviewId ?? ''} />
}
const closedText = { expired: 'This review expired.', consumed: 'This review is no longer open.', stale: 'This flow changed after the review was requested.' } as const
function Review({ id, reviewId }: { id: string; reviewId: string }) {
  // The flow too: whether it is live already decides one line, so the page waits for both and draws once.
  const review = useApiDef(flowQueries.review(id, reviewId)), flow = useApiDef(flowQueries.flow(id))
  const failed = review.error ?? flow.error
  if (failed) return <div className="stack"><PageHeader title="Review" backTo={flowPath(id)} /><ErrorState error={failed} onRetry={() => { void review.refetch(); void flow.refetch() }} /></div>
  if (!review.data || !flow.data) return <FlowsRouteSkeleton kind="review" />
  // Keyed by review: a confirm or an email opened on one never stays open over another.
  return <ReviewBody key={review.data.id} review={review.data} live={Boolean(flow.data.live)} />
}
function ReviewBody({ review, live }: { review: FlowReview; live: boolean }) {
  const navigate = useNavigate(), toast = useToast(), back = flowPath(review.flowId)
  const [confirming, setConfirming] = useState(false), [viewing, setViewing] = useState<string | null>(null), opener = useRef<HTMLButtonElement>(null)
  const confirm = useApiMutation(() => flowsApi.confirm(review.flowId, review.id, review.digest), undefined, false, flowsChanged)
  const verb = review.kind === 'resume' ? 'Resume' : 'Activate', open = review.state === 'open'
  const sends = review.steps.filter((step): step is Extract<FlowReviewStep, { type: 'send' }> => step.type === 'send'), shown = sends.find(step => step.node === viewing)
  // A new version of a live flow: whoever is in it keeps the version they started (said only when someone is).
  const limits = review.limits, keeps = review.kind === 'activate' && live && (review.enrolledNow ?? 0) > 0, shared = sharedName(sends)
  const eyebrow = reviewKind(review.kind, live)
  // The reviewed steps as the same flowchart, each email opening as recipients get it.
  const reviewGraph: Graph = { ...review.trigger ? { trigger: review.trigger.name } : {}, detached: [], end: review.steps.at(-1)?.type === 'exit' ? { kind: 'done' } : { kind: 'open' },
    path: review.steps.map((step): GraphStep => step.type === 'send' ? { node: step.node, kind: 'send', templateId: step.templateId, ...step.skipIf ? { skipTag: step.skipIf.tag } : {} } : step.type === 'wait' ? { node: step.node, kind: 'wait', duration: step.duration } : { node: step.node, kind: 'exit' }) }
  const reviewed = graphNodes(reviewGraph, { emails: new Map(sends.map(step => [step.node, step])), shared, open: setViewing })
  async function activate() {
    await confirm.mutateAsync(undefined)
    toast(review.kind === 'resume' ? 'Flow resumed' : 'Flow activated', 'success')
    navigate(back)
  }
  // The decision comes after what it decides: at the end of the content (on a phone the shared sticky action bar above
  // the tab bar, in the page's flow, so it covers nothing).
  const actions = <div className="cluster form-actions"><Button variant="secondary" onClick={() => navigate(back)}>Not now</Button><Button ref={opener} variant="primary" onClick={() => setConfirming(true)}>{verb}</Button></div>
  // Nothing left to decide: no buttons, only why.
  if (!open) return <div className="stack flow-page"><PageHeader className="flow-header" eyebrow={eyebrow} title={review.flowName} backTo={back} /><Alert tone="neutral">{own(closedText, review.state) ?? closedText.consumed}</Alert></div>
  const facts: Fact[] = [
    { label: 'From', value: review.from ? <PrivateAddress value={shared ? `${shared} <${review.from}>` : review.from} /> : '—' },
    { label: 'Postal address', value: review.postalAddress?.split('\n').join(', ') ?? '—' },
  ]
  return <div className="stack flow-page">
    <PageHeader className="flow-header" eyebrow={eyebrow} title={review.flowName} backTo={back} />
    <FlowSummary facts={facts} />
    <FlowGraph label="Steps" nodes={reviewed.nodes} end={reviewGraph.end} />
    <div className="flow-page__lines">
      {review.caps && <p className="flow-page__line">{capsText(review.caps)}</p>}
      {limits && <p className="flow-page__line">{peopleText(review.enrolledNow ?? 0, limits.enrollments.used, limits.enrollments.cap)}</p>}
      {keeps && <p className="flow-page__line">People in it keep their version</p>}
      <p className="flow-page__line">Asked by <AskedBy {...review.requestedBy} /> · expires {relativeTime(review.expiresAt)}</p>
    </div>
    {actions}
    {shown && <EmailDialog email={shown} from={review.from} onClose={() => setViewing(null)} queryKey={['flow-review-email', review.flowId, review.id, shown.node]} read={signal => flowsApi.reviewEmail(review.flowId, review.id, shown.node, signal)} />}
    <ConfirmDialog className="flow-confirm" open={confirming} onOpenChange={setConfirming} returnFocus={opener} title={`${verb} ${review.flowName}?`} confirmLabel={verb} onConfirm={activate}
      description={review.kind === 'resume' ? 'People in it move again. Nothing is sent.' : 'People who trigger it enter the flow. Nothing is sent.'} />
  </div>
}
