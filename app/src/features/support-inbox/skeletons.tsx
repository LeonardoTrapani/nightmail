import type { ReactNode } from 'react'
import { Bot, ChevronRight, Mail, MessageSquare, MoreHorizontal } from 'lucide-react'
import { useLocation, useNavigate } from 'react-router'
import { BackLink, Button, IconButton, LoadingRegion, PageHeader, SearchField, Select, Skeleton, SkeletonText, TableSkeleton, Tabs, type SkeletonColumn, type Tone } from '../../components/ui'
import { PrivateAddress } from '../../components/PrivateAddress'
import { useSession } from '../../data/context'
import { channelLabels, scopes, type Channel, type InboxCounts, type InboxScope, type InboxView, type SupportConversation } from '../../data/support-inbox'
import { GlassLink, operatorTabPath, useOperatorTabs } from '../operator/skeletons'
import './support-inbox.css'
import './conversation.css'

// The support inbox's column definitions (card slots included), shared by the route skeleton and the loaded list. A
// phone's card: the customer and last activity, the conversation (its subject, then the last message itself), then its
// status.
export const inboxColumnDefs: SkeletonColumn[] = [
  { key: 'customer', label: 'Customer', width: 'var(--sinbox-customer, 22%)', card: 'title' },
  { key: 'subject', label: 'Conversation', card: 'line' },
  { key: 'preview', label: 'Last message', card: 'line', table: false },
  { key: 'status', label: 'Status', width: 'var(--sinbox-status, 168px)', card: 'line' },
  { key: 'activity', label: 'Last', width: 64, align: 'right', card: 'aside' },
  { key: 'actions', label: '', width: 40, align: 'right', card: 'end' },
]
// Agent feedback's list (/operator/feedback): the workspace and who filed it, the report, where it stands and when. A
// phone's card: the workspace and when, then the report, then its status. Nobody replies to a report, so no last message.
export const feedbackColumnDefs: SkeletonColumn[] = [
  { key: 'customer', label: 'Workspace', width: 'var(--sinbox-customer, 22%)', card: 'title' },
  { key: 'subject', label: 'Report', card: 'line' },
  { key: 'status', label: 'Status', width: 'var(--sinbox-status, 168px)', card: 'line' },
  { key: 'activity', label: 'Last', width: 64, align: 'right', card: 'aside' },
  { key: 'actions', label: '', width: 40, align: 'right', card: 'end' },
]
export const columnDefsOf = (scope: InboxScope) => scope === 'feedback' ? feedbackColumnDefs : inboxColumnDefs
export const inboxViews: { value: InboxView; label: string; count?: keyof InboxCounts }[] = [{ value: 'needs_you', label: 'Needs you', count: 'needsYou' }, { value: 'all', label: 'All' }]
export const viewOf = (search: string): InboxView => { const view = new URLSearchParams(search).get('view'); return view && view !== 'needs_you' ? 'all' : 'needs_you' }
/** The channel a list is filtered to: one of its scope's, when it has more than one to choose from. */
export const channelOf = (search: string, scope: InboxScope): Channel | '' => { const channel = new URLSearchParams(search).get('channel'), { channels } = scopes[scope]; return channels.length > 1 && channels.includes(channel as Channel) ? channel as Channel : '' }

// Where a conversation stands, in six states: three distinct failure states (Not sent, No reply sent, Blocked), what
// staff owe (Needs reply when urgent, Urgent for agent feedback, which has nobody to reply to, Open otherwise), Waiting
// (open, awaiting the customer or agent), and Done.
export type Triage = { key: 'failed' | 'no_reply' | 'blocked' | 'needs_you' | 'waiting' | 'done'; text: string; tone: Tone }
export function triageOf(c: SupportConversation): Triage {
  const reasons = c.needsYou?.reasons
  if (!reasons) {
    if (c.done || c.status === 'closed' || (c.channel === 'agent_feedback' && Boolean(c.ticket?.resolvedAt))) return { key: 'done', text: 'Done', tone: 'neutral' }
    return { key: 'waiting', text: 'Waiting', tone: 'neutral' }
  }
  if (reasons.includes('failed')) return { key: 'failed', text: 'Not sent', tone: 'danger' }
  if (reasons.includes('no_reply')) return { key: 'no_reply', text: 'No reply sent', tone: 'danger' }
  if (reasons.includes('blocked')) return { key: 'blocked', text: 'Blocked', tone: 'warning' }
  return { key: 'needs_you', text: !c.needsYou!.urgent ? 'Open' : c.channel === 'agent_feedback' ? 'Urgent' : 'Needs reply', tone: c.needsYou!.urgent ? 'warning' : 'info' }
}
export function InboxTabs({ view, counts, onChange, disabled = false }: { view: InboxView; counts: InboxCounts | null; onChange?: (view: InboxView) => void; disabled?: boolean }) {
  return <div className="sinbox-tabs"><Tabs value={view} label="Support views" disabled={disabled} onValueChange={value => onChange?.(value as InboxView)}
    items={inboxViews.map(({ value, label, count }) => ({ value, label, count: !count ? undefined : counts ? counts[count] ?? 0 : null }))} /></div>
}
/** Search, and the channel filter when the scope has more than one channel. */
export function InboxToolbar({ scope, search = '', onSearch, channel = '', onChannel, disabled = false }: { scope: InboxScope; search?: string; onSearch?: (value: string) => void; channel?: Channel | ''; onChannel?: (channel: Channel | '') => void; disabled?: boolean }) {
  const { channels } = scopes[scope], words = scope === 'feedback' ? 'Search reports' : 'Search conversations'
  return <div className="data-toolbar sinbox-toolbar"><div className="cluster sinbox-toolbar__filters">
    <SearchField className="search-box--list" aria-label={words} placeholder={words} value={search} disabled={disabled} onChange={event => onSearch?.(event.target.value)} onKeyDown={event => { if (event.key === 'Escape') event.currentTarget.blur() }} />
    {channels.length > 1 && <Select className="sinbox-channel-select" aria-label="Channel" value={channel || 'all'} options={[{ value: 'all', label: 'All channels' }, ...channels.map(value => ({ value, label: channelLabels[value] }))]}
      disabled={disabled || !onChannel} onValueChange={value => onChannel?.(value === 'all' ? '' : value as Channel)} />}
  </div></div>
}
/** Where agent feedback sits: the Operator header and tabs, Feedback chosen. */
export function FeedbackFrame({ children, disabled = false }: { children: ReactNode; disabled?: boolean }) {
  const navigate = useNavigate()
  return <>
    <PageHeader title="Operator" actions={<GlassLink />} />
    <div className="op-page">
      <Tabs value="feedback" label="Operator views" items={useOperatorTabs()} disabled={disabled} onValueChange={value => { if (value !== 'feedback') navigate(operatorTabPath(value)) }} />
      {children}
    </div>
  </>
}
/** The menu's place in the header (Your agents, ../operator/agents), held while the inbox loads. */
export const SupportMenuSkeleton = () => <IconButton label="Support menu" disabled><MoreHorizontal size={16} /></IconButton>
export function SupportInboxSkeleton({ scope, view, channel }: { scope: InboxScope; view: InboxView; channel: Channel | '' }) {
  const body = <LoadingRegion label={scope === 'feedback' ? 'Loading agent feedback' : 'Loading support conversations'}><div className="sinbox-page">
    <InboxTabs view={view} counts={null} disabled />
    <InboxToolbar scope={scope} channel={channel} disabled />
    <TableSkeleton className="sinbox-table" columns={columnDefsOf(scope)} rows={12} />
  </div></LoadingRegion>
  return scope === 'feedback' ? <FeedbackFrame disabled>{body}</FeedbackFrame> : <><PageHeader title="Support" actions={<SupportMenuSkeleton />} />{body}</>
}

/** Who a conversation is with, for its header: the person, else their address, else the workspace that filed it. */
export function whoOf(c: SupportConversation): ReactNode {
  const address = c.customer?.email ?? c.sender
  return c.customer?.name ?? (address ? <PrivateAddress value={address} /> : c.workspace?.name ?? 'Unknown sender')
}
const channelIcons = { chat: MessageSquare, email: Mail, agent_feedback: Bot }
/** A conversation's header, loaded or not (one height either way): back, who (after the channel's icon, its slot held
 *  while loading) and where it stands (a button that opens Details, with a chevron on a phone), then Details on a wide
 *  screen, Done and the menu. */
export function ConversationHeader({ scope, channel, who, status, onDetails, done, menu }: { scope: InboxScope; channel?: Channel; who?: ReactNode; status?: ReactNode; onDetails?: () => void; done?: { onClick: () => void; title: string }; menu?: ReactNode }) {
  const Icon = channel && channelIcons[channel]
  return <header className="sinbox-chat__header sinbox-chat__column">
    <BackLink to={scopes[scope].base} />
    <button type="button" className="sinbox-chat__who" disabled={!onDetails} onClick={onDetails} aria-haspopup="dialog" title={onDetails ? 'Details' : undefined}>
      <span className="sinbox-chat__name"><span className="sinbox-chat__channel">{Icon && <Icon size={14} aria-label={channelLabels[channel!]} />}</span><span className="sinbox-chat__name-text">{who ?? <Skeleton width={140} height={14} />}</span>{who && <ChevronRight size={16} aria-hidden="true" className="sinbox-chat__chevron" />}</span>
      <span className="sinbox-chat__state">{status}</span>
    </button>
    <div className="cluster sinbox-chat__actions">
      <Button variant="ghost" className="sinbox-chat__details" disabled={!onDetails} onClick={onDetails}>Details</Button>
      <Button disabled={!done} title={done?.title} onClick={done?.onClick}>Done</Button>
      {menu ?? <IconButton label="Conversation actions" disabled><MoreHorizontal size={16} /></IconButton>}
    </div>
  </header>
}
/** The thread before it loads: a few bubbles and lines where the messages go. */
export function ThreadSkeleton() {
  return <div className="sinbox-chat__scroll"><LoadingRegion label="Loading the conversation"><div className="sinbox-chat__column sinbox-chat__thread" aria-hidden="true">
    {[62, 78, 48].map((width, index) => <div key={index} className="sinbox-msg" data-role={index % 2 ? 'agent' : 'customer'} data-first="">
      <p className="sinbox-msg__meta"><Skeleton width={96} height={10} /></p>
      <div className={index % 2 ? 'sinbox-msg__prose' : 'sinbox-msg__bubble'} style={{ width: `${width}%` }}><SkeletonText width="100%" lineHeight={20} /><SkeletonText width="60%" lineHeight={20} /></div>
    </div>)}
  </div></LoadingRegion></div>
}
export function SupportConversationSkeleton({ scope }: { scope: InboxScope }) {
  return <div className="sinbox-chat"><ConversationHeader scope={scope} /><ThreadSkeleton /></div>
}
// The route-level placeholder while the support inbox's code loads (Support's pages and agent feedback's).
export function SupportRouteSkeleton() {
  const { pathname, search } = useLocation(), scope: InboxScope = pathname.startsWith(scopes.feedback.base) ? 'feedback' : 'support'
  if (!useSession()?.identity?.operator) return null
  return pathname.startsWith(`${scopes[scope].base}/`) ? <SupportConversationSkeleton scope={scope} /> : <SupportInboxSkeleton scope={scope} view={viewOf(search)} channel={channelOf(search, scope)} />
}
