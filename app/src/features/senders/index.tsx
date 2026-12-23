import { Fragment, useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Button, ConfirmDialog, DataTable, Dialog, DropdownMenu, EmptyState, ErrorState, Identifier, KeyValues, PageHeader, Pagination, StatusBadge } from '../../components/ui'
import { useApiDef, useApiMutation, useWorkspaceAccess } from '../../data/context'
import { senderQueries, sendersApi, sendersChanged, useSendersOn, type Sender } from '../../data/senders'
import { date, number } from '../../lib/format'
import { useCursorPagination } from '../../lib/pagination'
import { AdminOnlyPage } from '../settings/admin-only'
import { SenderDialog } from './sender-form'
import { SenderKeyDialog } from './sender-key'
import { senderColumns, sendersTableClass } from './skeletons'

// A workspace's senders: sub-tenants that send as themselves, from their own domains, within their own daily limit. A key
// made for one only sends as that sender. Where senders are off (GET /v1/me senders) the page is an unknown address, as
// /smtp-imap is without a mail gateway.
const notFound = <EmptyState headingAs="h1" title="Page not found" action={<Link to="/overview">Return to overview</Link>} />
/** The day's recipients as phone cards and the details dialog say them; a limit the API leaves out counts as none. */
const dailyLimit = (sender: Sender) => `${number(sender.dailyLimit ?? 0)} recipients a day`
/** Desktop table cells sit under the "Daily limit" heading, so they omit the repeated "a day" suffix. */
const dailyLimitCell = (sender: Sender) => `${number(sender.dailyLimit ?? 0)} recipients`
/** A row's domains in one line: the first, then how many others there are. */
const domainsText = (domains: string[]) => domains.length > 1 ? `${domains[0]} +${domains.length - 1}` : domains[0]
/** A sender in full, as its details dialog lists it: what identifies it, what it may reach, and when it changed. */
function senderFacts(sender: Sender): [string, ReactNode][] {
  return [
    ['ID', <Identifier value={sender.id} copyLabel="Copy sender ID" />],
    ['Reference', sender.clientReference ? <bdi>{sender.clientReference}</bdi> : <span className="muted">None</span>],
    ['Daily limit', dailyLimit(sender)],
    ['Domains', sender.domains.length ? sender.domains.map((domain, index) => <Fragment key={`${index}:${domain}`}>{index > 0 && <br />}{domain}</Fragment>) : <span className="muted">No domains</span>],
    ['Created', date(sender.createdAt)],
    ['Updated', date(sender.updatedAt)],
  ]
}

export function SendersPage() {
  const on = useSendersOn(), { canAdminister } = useWorkspaceAccess()
  if (!on) return notFound
  if (!canAdminister) return <AdminOnlyPage title="Senders" button="Create sender" />
  return <SendersList />
}

function SendersList() {
  const pagination = useCursorPagination()
  const query = useApiDef(senderQueries.list(pagination.cursor), { keepPrevious: true })
  // The first row of the first page is the workspace itself (parentId null): it is never shown as a row.
  const rows = (query.data?.data ?? []).filter(sender => sender.parentId !== null)
  const next = query.data?.nextCursor ?? null
  const pause = useApiMutation((_api, id: string) => sendersApi.update(id, { status: 'paused' }), 'Sender paused', false, sendersChanged)
  const resume = useApiMutation((_api, id: string) => sendersApi.update(id, { status: 'active' }), 'Sender resumed', false, sendersChanged)
  // The details dialog follows its row by id, so a change made meanwhile shows, and a row that left the list closes it.
  const [viewing, setViewing] = useState<string | null>(null)
  const [editing, setEditing] = useState<Sender | null>(null), [forming, setForming] = useState(false)
  const [keyFor, setKeyFor] = useState<Sender | null>(null)
  const [statusFor, setStatusFor] = useState<Sender | null>(null)
  // The row a sender's details opened from, so its actions' dialogs return focus there when they close (key-table's opener).
  const opener = useRef<HTMLElement | null>(null)
  const viewed = viewing === null ? null : (rows.find(sender => sender.id === viewing) ?? null)
  const [nameColumn, statusColumn, limitColumn, domainsColumn, actionsColumn] = senderColumns

  const create = () => { opener.current = null; setEditing(null); setForming(true) }
  // A sender's dialog replaces the details dialog it was opened from; focus returns to the row that opened the details.
  const edit = (sender: Sender) => { setViewing(null); setEditing(sender); setForming(true) }
  const makeKey = (sender: Sender) => { setViewing(null); setKeyFor(sender) }
  const changeStatus = (sender: Sender) => { setViewing(null); setStatusFor(sender) }
  // A row's menu closes before its dialog opens, so it is gone by the time that dialog returns focus: it sets none.
  const actions = (sender: Sender) => [
    { label: 'Edit', onSelect: () => { opener.current = null; edit(sender) } },
    { label: 'Create key', onSelect: () => { opener.current = null; makeKey(sender) } },
    { label: sender.status === 'active' ? 'Pause' : 'Resume', onSelect: () => { opener.current = null; changeStatus(sender) } },
  ]
  const view = (sender: Sender) => {
    const focused = document.activeElement
    opener.current = focused instanceof HTMLElement && focused !== document.body ? focused : null
    setViewing(sender.id)
  }
  const pausing = statusFor?.status === 'active'

  return <div className="stack">
    <PageHeader title="Senders" actions={<Button variant="primary" onClick={create}>Create sender</Button>} />
    {query.isError ? <ErrorState error={query.error} onRetry={() => void query.refetch()} /> : <>
      <DataTable className={sendersTableClass} loading={query.isPending} skeletonRows={4} rows={rows} rowKey={sender => sender.id} onRowClick={view}
        empty={<EmptyState title="No senders" description="A sender has its own domains, daily limit and keys." />}
        columns={[
          { ...nameColumn, render: sender => <span className="ui-clip" title={sender.name}>{sender.name}</span> },
          { ...statusColumn, render: sender => <StatusBadge status={sender.status} /> },
          { ...limitColumn, render: dailyLimitCell, cardRender: dailyLimit },
          { ...domainsColumn, render: sender => sender.domains.length ? <span className="ui-clip">{domainsText(sender.domains)}</span> : <span className="muted">No domains</span> },
          { ...actionsColumn, render: sender => <DropdownMenu label={`Actions for ${sender.name}`} title={sender.name} items={actions(sender)} /> },
        ]} />
      {(pagination.page > 1 || next) && <Pagination page={pagination.page} pageSize={50} nextCursor={next} onPageChange={page => pagination.onPageChange(page, next)} />}
    </>}
    <Dialog size="lg" open={viewed !== null} onOpenChange={open => { if (!open) setViewing(null) }} title={viewed?.name ?? ''} status={viewed && <StatusBadge status={viewed.status} />}
      footer={viewed && <>
        <Button className="ui-dialog__footer-start" onClick={() => changeStatus(viewed)}>{viewed.status === 'active' ? 'Pause' : 'Resume'}</Button>
        <Button onClick={() => makeKey(viewed)}>Create key</Button>
        <Button variant="primary" onClick={() => edit(viewed)}>Edit</Button>
      </>}>
      {viewed && <KeyValues items={senderFacts(viewed)} />}
    </Dialog>
    <ConfirmDialog open={statusFor !== null} onOpenChange={open => { if (!open) setStatusFor(null) }} returnFocus={opener} pending={pause.isPending || resume.isPending}
      title={statusFor ? `${pausing ? 'Pause' : 'Resume'} ${statusFor.name}?` : ''}
      description={pausing ? 'Its sends are refused, and mail it already queued waits until you resume it. Other senders are unaffected.' : 'It can send again, and mail held while it was paused goes out.'}
      confirmLabel={pausing ? 'Pause sender' : 'Resume sender'}
      onConfirm={async () => { if (!statusFor) return; if (statusFor.status === 'active') await pause.mutateAsync(statusFor.id); else await resume.mutateAsync(statusFor.id) }} />
    <SenderDialog open={forming} onOpenChange={setForming} sender={editing} returnFocus={opener} />
    <SenderKeyDialog sender={keyFor} onClose={() => setKeyFor(null)} returnFocus={opener} />
  </div>
}
