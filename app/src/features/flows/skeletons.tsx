import { FactsRow, LoadingRegion, PageHeader, Skeleton, SkeletonText, TableSkeleton, type SkeletonColumn } from '../../components/ui'
import { useWorkspaceAccess } from '../../data/context'
import { useFlowsOn } from '../../data/flows'
import { usePhone } from '../../lib/media'
import './flows.css'

// A flow's card: its name, its status beside it, and when it last changed.
export const flowColumns: SkeletonColumn[] = [
  { key: 'name', label: 'Flow', skeleton: <SkeletonText width="40%" />, card: 'title' },
  { key: 'status', label: 'Status', width: 140, skeleton: <SkeletonText width={56} />, card: 'aside' },
  { key: 'updated', label: 'Updated', width: 160, skeleton: <SkeletonText width={72} />, card: 'line' },
]
/** A flow's people: who, their status, and when they entered or why they left. */
export const peopleColumns: SkeletonColumn[] = [
  { key: 'person', label: 'Person', skeleton: <SkeletonText width="48%" />, card: 'title' },
  { key: 'status', label: 'Status', width: 140, skeleton: <SkeletonText width={64} />, card: 'aside' },
  { key: 'where', label: 'Entered or left', width: 240, skeleton: <SkeletonText width={96} />, card: 'line' },
]
/** The fact under a flow's title, loaded or not; its version and date are the quiet line under it. */
export const flowFactLabels = ['From'] as const
/** The summary above the graph while it loads, where it is two centred lines (index.tsx, FlowSummary). */
export function SummarySkeleton() {
  return <div className="flow-summary" aria-hidden="true"><SkeletonText width={220} lineHeight={16} /><SkeletonText width={280} lineHeight={16} /></div>
}
/** The flowchart while it loads: the welcome flow's shape (a start, three emails, two waits, an end). */
export function StepsSkeleton() {
  const shapes = [[168, 28], ['node', 64], [88, 28], ['node', 64], [88, 28], ['node', 64], [64, 20]] as const
  return <div className="flow-graph-skeleton" aria-hidden="true">{shapes.map(([width, height], i) => <Skeleton key={i} width={width === 'node' ? 'min(100%, 320px)' : width} height={height} />)}</div>
}
// kind: the list, a flow's page, or an activation's review. Nothing while flows are off (the pages say Page not found),
// and no review for a member (the page says who may confirm).
export function FlowsRouteSkeleton({ kind }: { kind: 'list' | 'flow' | 'review' }) {
  const on = useFlowsOn(), { canAdminister } = useWorkspaceAccess(), phone = usePhone()
  if (!on || (kind === 'review' && !canAdminister)) return null
  if (kind === 'list') return <div className="stack"><PageHeader title="Flows" /><TableSkeleton columns={flowColumns} rows={4} /></div>
  const title = <SkeletonText width={180} lineHeight={24} />
  if (kind === 'review') return <LoadingRegion label="Loading review" className="stack flow-page">
    {/* The eyebrow says which kind of request (index.tsx); its line is kept here. The buttons come after the content. */}
    <PageHeader title={title} eyebrow={<SkeletonText width={112} lineHeight={16} />} backTo="/flows" />
  </LoadingRegion>
  return <LoadingRegion label="Loading flow" className="stack flow-page">
    {/* A phone shows the flow's status under its title (index.tsx), so its line is kept here. */}
    <PageHeader title={title} backTo="/flows" subtitle={phone ? <SkeletonText width={180} lineHeight={20} /> : undefined} />
    {phone ? <><FactsRow className="flow-facts" items={flowFactLabels.map(label => ({ label, value: <SkeletonText width={96} lineHeight={20} /> }))} /><p className="flow-page__line"><SkeletonText width={120} lineHeight={16} /></p></> : <SummarySkeleton />}
    <StepsSkeleton />
  </LoadingRegion>
}
