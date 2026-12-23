import type { ReactNode } from 'react'
import { Activity, HeartPulse, History, ListChecks, MailCheck, MessageSquare, ShieldAlert, StickyNote, UserPlus, type LucideIcon } from 'lucide-react'
import { Icon, PageHeader, SubNav } from '../../components/ui'
import { useSession } from '../../data/context'
import { useCompactShell } from '../../lib/media'

export type OperatorView = 'queue' | 'health' | 'signups' | 'waitlist' | 'abuse' | 'lists' | 'actions'
export type OperatorTab = 'queue' | 'health' | 'signups' | 'abuse' | 'actions' | 'feedback' | 'notes'

type OperatorSection = { value: OperatorTab; label: string; icon: LucideIcon }
// Feedback is agent feedback (/operator/feedback, ../support-inbox): reports customers' agents filed, out of Support.
const baseSections: readonly OperatorSection[] = [
  { value: 'queue', label: 'Review queue', icon: ListChecks },
  { value: 'health', label: 'Health', icon: HeartPulse },
  { value: 'signups', label: 'Sign-ups', icon: UserPlus },
  { value: 'abuse', label: 'Abuse', icon: ShieldAlert },
  { value: 'actions', label: 'Actions', icon: History },
  { value: 'feedback', label: 'Feedback', icon: MessageSquare },
]
const notesSections: readonly OperatorSection[] = [...baseSections, { value: 'notes', label: 'UI notes', icon: StickyNote }]

/** Where an Operator view goes: a view of /operator, or a page of its own (Feedback, UI notes). */
export const operatorTabPath = (value: string) => value === 'notes' ? '/operator/notes' : value === 'feedback' ? '/operator/feedback' : value === 'queue' ? '/operator' : `/operator?view=${encodeURIComponent(value)}`
/** The view a /operator address opens (old ?view=waitlist and ?view=lists URLs stay valid and open inside Sign-ups and Abuse). */
export const operatorView = (search: string): OperatorView => { const view = new URLSearchParams(search).get('view'); return view === 'actions' || view === 'waitlist' || view === 'abuse' || view === 'lists' || view === 'signups' || view === 'health' ? view : 'queue' }
/** The side-selector view active for a given /operator view. */
export const operatorTab = (view: OperatorView): Exclude<OperatorTab, 'feedback' | 'notes'> => view === 'waitlist' ? 'signups' : view === 'lists' ? 'abuse' : view
/** UI notes is shown only for the people the API allows (GET /v1/me uiNotes). */
export const useOperatorTabs = () => useSession()?.identity?.uiNotes === true ? notesSections : baseSections

// Operator's views (/operator, /operator/feedback, /operator/notes) share one header and side selector, so switching
// between them or loading a view never moves the frame.
export function OperatorFrame({ current, actions, busy, children }: { current: OperatorTab; actions?: ReactNode; busy?: string; children: ReactNode }) {
  const compact = useCompactShell()
  const sections = useOperatorTabs()
  const title = compact ? 'Operator' : notesSections.find(section => section.value === current)?.label ?? 'Operator'
  return <SubNav inSidebar className="op-frame" label="Operator views" busy={busy} header={<PageHeader title={title} actions={actions} />}
    groups={[{ items: sections.map(section => ({ to: operatorTabPath(section.value), label: section.label, lead: <Icon icon={section.icon} />, current: current === section.value })) }]}>{children}</SubNav>
}

/** /glass shows the live board; /glass?view=deliverability the Deliverability board. */
export type GlassView = 'live' | 'deliverability'
export const glassView = (search: string): GlassView => new URLSearchParams(search).get('view') === 'deliverability' ? 'deliverability' : 'live'
const glassSections: readonly { value: GlassView; to: string; label: string; icon: LucideIcon }[] = [
  { value: 'live', to: '/glass', label: 'Live', icon: Activity },
  { value: 'deliverability', to: '/glass?view=deliverability', label: 'Deliverability', icon: MailCheck },
]
export function GlassHeaderActions({ asOf }: { asOf: ReactNode }) {
  return <div className="cluster">{asOf}</div>
}
// Glass's two boards (Live, Deliverability) share one header (with the live clock) and side selector.
export function GlassFrame({ view, asOf, busy, children }: { view: GlassView; asOf: ReactNode; busy?: string; children: ReactNode }) {
  const compact = useCompactShell()
  const title = compact ? 'Glass' : glassSections.find(section => section.value === view)?.label ?? 'Glass'
  return <SubNav inSidebar className="glass-frame" label="Glass views" busy={busy} header={<PageHeader title={title} actions={<GlassHeaderActions asOf={asOf} />} />}
    groups={[{ items: glassSections.map(section => ({ to: section.to, label: section.label, lead: <Icon icon={section.icon} />, current: view === section.value })) }]}>{children}</SubNav>
}
