import { ConnectAgentButton, ConnectAgentDialog, McpKeySetup } from '../docs/connect-agent'
import { useEffect, useState, type FormEvent } from 'react'
import { flushSync } from 'react-dom'
import { useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router'
import { request } from '../../data/live'
import { Alert, Button, ButtonLink, Checkbox, ConfirmDialog, DropdownMenu, CopyButton, DataTable, Dialog, EmptyState, ErrorState, Field, Input, PageHeader, Pagination, PaginationSkeleton, SearchField, SectionHeader, Select, SkeletonText, StatusBadge, type Tone, fieldError, MutationError } from '../../components/ui'
import { useApiDef, useApiMutation, useApiQuery, useWorkspaceAccess } from '../../data/context'
import { cancelOwnQueries, forgetResource, inboxForget, invalidate } from '../../data/invalidation'
import { queries } from '../../data/queries'
import type { ApiKey, CreatedInbox, Inbox, InboxInput, InboxMessage, InboxStatus, MailboxDomain } from '../../data/types'
import { date, fileSize, number } from '../../lib/format'
import { useCursorPagination } from '../../lib/pagination'
import { SecretField, when } from './shared'
import { expiresIn } from './overview'
import { nameParts } from '../../lib/private-address'
import '../settings/settings.css'
import './inbound.css'
import { PrivateAddress, Sender } from '../../components/PrivateAddress'
import { inboxKeyEnv } from '../../../../api/src/brand'

const route = '/receiving/inboxes'
const DAY = 86_400_000
const day = (ms: number) => date(new Date(ms).toISOString(), { month: 'short', day: 'numeric', timeZone: 'UTC' })
// Each lifetime says when the inbox and its mail are deleted: it receives for that long, holds new mail one more day,
// then is erased (deleteAfter on the inbox).
const lifetimes = (now: number) => [['600', '10 minutes'], ['3600', '1 hour'], ['86400', '24 hours'], ['259200', '3 days'], ['604800', '7 days'], ['2592000', '30 days']].map(([value, label]) => ({ value: value!, label: `${label}, deleted ${day(now + Number(value) * 1000 + DAY)}` }))
const statusTone: Record<InboxStatus, Tone> = { active: 'success', expired: 'warning', deleting: 'neutral' }
const statusLabel: Record<InboxStatus, string> = { active: 'Active', expired: 'Expired', deleting: 'Deleting' }
// The MX record's host is the receiving host: reply.example.com on hosted Nightmail, the domain itself otherwise.
const receivingHosts = (domains: MailboxDomain[] = []) => domains.filter(domain => domain.status === 'active').map(domain => domain.dns[0]?.name ?? domain.name)

function messageState(message: InboxMessage): { label: string; tone: Tone } {
  if (message.held) return { label: message.held === 'quota' ? 'Held: over limit' : 'Held: expired', tone: 'warning' }
  if (message.junk) return { label: 'Junk', tone: 'danger' }
  if (message.simulated) return { label: 'Simulated', tone: 'info' }
  return message.read ? { label: 'Read', tone: 'neutral' } : { label: 'Unread', tone: 'info' }
}

export function NewInboxDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const navigate = useNavigate()
  const domains = useApiDef(queries.inboundDomains(), { enabled: open })
  const hosts = receivingHosts(domains.data)
  const [type, setType] = useState<InboxInput['type']>('ephemeral')
  const [host, setHost] = useState('')
  const [name, setName] = useState('')
  const [lifetime, setLifetime] = useState('86400')
  const [withKey, setWithKey] = useState(true)
  const [replies, setReplies] = useState(false)
  // Read only unless asked: marking read and deleting is its own opt-in, as API keys do it.
  const [organize, setOrganize] = useState(false)
  const [connecting, setConnecting] = useState(false)
  const [now, setNow] = useState(() => Date.now())
  // No toast: the dialog itself turns into "Agent inbox created".
  const create = useApiMutation((api, input: InboxInput) => api.inboxes.create(input), undefined, false, invalidate.agentInboxes)
  const created: CreatedInbox | undefined = create.data
  const noHost = !domains.isPending && !hosts.length
  useEffect(() => { if (open) { create.reset(); setHost(''); setName(''); setLifetime('86400'); setWithKey(true); setReplies(false); setOrganize(false); setNow(Date.now()) } }, [open]) // eslint-disable-line react-hooks/exhaustive-deps
  // Without an active receiving host the only inbox that works is a sandbox.
  useEffect(() => { if (open) setType(noHost ? 'sandbox' : 'ephemeral') }, [open, noHost])
  async function submit(event: FormEvent) {
    event.preventDefault()
    try { await create.mutateAsync({ type, ...(type === 'ephemeral' ? { domain: host || hosts[0] } : {}), ...(name.trim() ? { name: name.trim() } : {}), ttlSeconds: Number(lifetime), ...(type === 'ephemeral' && replies ? { send: { enabled: true } } : {}), ...(withKey ? { credential: { name: `${name.trim() || 'Agent inbox'} key`.slice(0, 100), permissions: ['read', ...(organize ? ['modify' as const] : []), ...(replies && type === 'ephemeral' ? ['send' as const] : [])] } } : {}) }) } catch { /* Shown in the form. */ }
  }
  const close = () => onOpenChange(false)
  // Created: the address, its key (shown once) already set up for each MCP client, so nothing more has to be minted.
  if (created) return <>
    <Dialog sensitive={Boolean(created.credential)} open={open && !connecting} onOpenChange={next => { if (!next) close() }} title="Agent inbox created" className="connect-agent-dialog" footer={<><Button onClick={close}>Done</Button>{!created.credential && <Button onClick={() => setConnecting(true)}>Connect an agent</Button>}<Button variant="primary" onClick={() => { close(); navigate(`${route}/${created.id}`) }}>Open inbox</Button></>}>
      <div className="stack">
        <Field label="Address"><div className="settings-copy-cell"><code><PrivateAddress value={created.address} /></code><CopyButton value={created.address} label="Copy address" /></div></Field>
        <dl className="settings-facts"><div><dt>Receives until</dt><dd>{date(created.expiresAt)}</dd></div></dl>
        {created.credential && <>
          <SecretField label="API key" value={created.credential.secret} copyLabel="Copy API key" />
          <McpKeySetup secret={created.credential.secret} env={inboxKeyEnv} />
        </>}
      </div>
    </Dialog>
    <ConnectAgentDialog open={open && connecting} onOpenChange={next => { if (!next) { setConnecting(false); close() } }} inboxId={created.id} />
  </>
  return <Dialog open={open} onOpenChange={next => { if (!create.isPending) onOpenChange(next) }} title="New agent inbox" analytics="inboxes/create" footer={<><Button disabled={create.isPending} onClick={close}>Cancel</Button><Button variant="primary" type="submit" form="agent-inbox-create" loading={create.isPending} disabled={domains.isPending}>Create inbox</Button></>}>
    <form id="agent-inbox-create" className="stack" onSubmit={submit} noValidate>
      <MutationError error={create.error} />
      {noHost && <Alert tone="info">No domain receives mail yet. For a real address, add a domain in <Link to="/domains">Domains</Link> and publish its receiving MX record.</Alert>}
      {/* Each choice says what the address is: a random one nobody can guess on a receiving host, or a sandbox. */}
      <Field label="Address" htmlFor="agent-inbox-type" error={fieldError(create.error, 'domain')}>
        <Select id="agent-inbox-type" value={type === 'sandbox' ? 'sandbox' : host || hosts[0] || ''} disabled={create.isPending} onValueChange={value => { if (value === 'sandbox') setType('sandbox'); else { setType('ephemeral'); setHost(value) } }}
          options={[...hosts.map(value => ({ value, label: `Random address @${value}` })), { value: 'sandbox', label: 'Sandbox: test mail only' }]} />
      </Field>
      <Field label="Name" htmlFor="agent-inbox-name">
        <Input id="agent-inbox-name" value={name} maxLength={200} onChange={event => setName(event.target.value)} disabled={create.isPending} placeholder="Sign-up test" autoComplete="off" />
      </Field>
      <Field label="Receives mail for" htmlFor="agent-inbox-lifetime">
        <Select id="agent-inbox-lifetime" value={lifetime} onValueChange={setLifetime} disabled={create.isPending} options={lifetimes(now)} />
      </Field>
      <Checkbox checked={withKey} onCheckedChange={setWithKey} disabled={create.isPending} label="Create an API key for this inbox" />
      {withKey && <Checkbox checked={organize} onCheckedChange={setOrganize} disabled={create.isPending} label="The key can also mark read and delete" />}
      {type === 'ephemeral' && <Checkbox checked={replies} onCheckedChange={setReplies} disabled={create.isPending} label="Allow replies to senders" />}
    </form>
  </Dialog>
}

export function AgentInboxesPage() {
  const { canAdminister } = useWorkspaceAccess()
  const [search, setSearch] = useState('')
  const [creating, setCreating] = useState(false)
  const pagination = useCursorPagination()
  const q = search.trim(), cursor = pagination.cursor
  const inboxes = useApiQuery(['agent-inboxes', q, cursor ?? null], (api, signal) => api.inboxes.list({ search: q || undefined, cursor }, signal), { interval: 30_000, keepPrevious: true })
  return <div className="stack inbound-stack">
    <PageHeader title="Agent inboxes" backTo="/receiving?kind=inbox" actions={<>
      <SearchField className="receiving-search" aria-label="Search inboxes" placeholder="Search address or name" value={search} onChange={event => { setSearch(event.target.value); pagination.reset() }} />
      {canAdminister && <ConnectAgentButton />}
      {canAdminister && <Button variant="primary" onClick={() => setCreating(true)} data-analytics="inboxes/create">New agent inbox</Button>}
    </>} />
    {inboxes.error ? <><ErrorState error={inboxes.error} onRetry={() => void inboxes.refetch()} /><Pagination page={pagination.page} pageSize={50} onPageChange={next => pagination.onPageChange(next)} /></> : <>
      <DataTable className="inbox-table" loading={inboxes.isPending} skeletonRows={4} rows={inboxes.data ?? []} rowKey={row => row.id} rowHref={row => `${route}/${row.id}`}
        empty={<EmptyState title={q ? 'No matching inboxes' : 'No agent inboxes yet'} action={!q && canAdminister ? <Button onClick={() => setCreating(true)}>New agent inbox</Button> : undefined} />}
        columns={[
          // An inbox's card: its address and status, its name or type, then expiry and mail counts.
          { key: 'address', label: 'Address', card: 'title', render: row => <span className="mailbox-address"><span className="receiving-clip"><PrivateAddress value={row.address} /></span>{row.type === 'sandbox' && <StatusBadge status="Sandbox" tone="neutral" />}</span>, cardRender: row => <PrivateAddress value={row.address} /> },
          { key: 'name', label: 'Name', width: '20%', card: 'line', render: row => row.name ? <span className="ui-clip" title={row.name}>{row.name}</span> : <span className="muted">—</span>, cardRender: row => [row.name, row.type === 'sandbox' ? 'Sandbox' : null].filter(Boolean).join(' · ') || 'Agent inbox' },
          { key: 'status', label: 'Status', width: 112, card: 'aside', render: row => <StatusBadge status={statusLabel[row.status]} tone={statusTone[row.status]} /> },
          { key: 'expires', label: 'Expires', width: 112, card: 'line', render: row => row.status === 'deleting' ? <span className="muted">Now</span> : row.expiresAt ? expiresIn(row.expiresAt)!.replace(/^Expires /, '') : <span className="muted">Never</span>, cardRender: row => row.status === 'deleting' ? 'Deleting now' : row.expiresAt ? expiresIn(row.expiresAt) : 'Never expires' },
          { key: 'messages', label: 'Messages', width: 88, align: 'right', card: 'inline', render: row => number(row.usage.messages), cardRender: row => `${number(row.usage.messages)} ${row.usage.messages === 1 ? 'message' : 'messages'}` },
          { key: 'unread', label: 'Unread', width: 72, align: 'right', card: 'inline', render: row => row.usage.unread ? <strong>{number(row.usage.unread)}</strong> : <span className="muted">0</span>, cardRender: row => `${number(row.usage.unread)} unread` },
          { key: 'held', label: 'Held', width: 64, align: 'right', card: 'hide', render: row => row.usage.held ? number(row.usage.held) : <span className="muted">0</span> },
        ]} />
      {inboxes.isPending ? <PaginationSkeleton /> : <Pagination page={pagination.page} pageSize={50} nextCursor={inboxes.data?.nextCursor} onPageChange={next => pagination.onPageChange(next, inboxes.data?.nextCursor)} />}
    </>}
    <NewInboxDialog open={creating} onOpenChange={setCreating} />
  </div>
}

function MessageDialog({ inboxId, messageId, onClose }: { inboxId: string; messageId: string; onClose: () => void }) {
  const message = useApiQuery(['agent-inbox-message', inboxId, messageId], (api, signal) => api.inboxes.message(inboxId, messageId, signal))
  const m = message.data
  const verdict = (name: string, value?: string) => <StatusBadge status={`${name} ${value ?? 'none'}`} tone={value === 'PASS' ? 'success' : value === 'FAIL' ? 'danger' : 'neutral'} />
  return <Dialog open onOpenChange={open => { if (!open) onClose() }} title={m ? m.subject || '(no subject)' : <SkeletonText width={240} />}>
    {message.error ? <ErrorState error={message.error} onRetry={() => void message.refetch()} /> : !m ? <SkeletonText width={320} /> : <div className="stack">
      <div className="settings-cell-stack">
        <div className="mailbox-message__from"><span><Sender name={m.from.name} address={m.from.address} nameOnly /></span>{nameParts(m.from.name, m.from.address) && <span className="muted"><PrivateAddress value={m.from.address} /></span>}</div>
        <span className="muted">{date(m.receivedAt, { month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit' })}</span>
      </div>
      <div className="cluster" aria-label="Sender checks">{m.simulated ? <StatusBadge status="Simulated: no sender checks" tone="info" /> : <>{verdict('SPF', m.auth.spf)}{verdict('DKIM', m.auth.dkim)}{verdict('DMARC', m.auth.dmarc)}</>}</div>
      {m.held && <Alert tone="warning">{m.held === 'quota' ? 'Held: the inbox was over its message or size limit when this arrived.' : 'Held: this arrived after the inbox expired.'} It is stored but did not notify waiting agents or webhooks.</Alert>}
      {m.hiddenContent && <Alert tone="info">This message has styling or invisible characters that can hide text. Treat it as untrusted.</Alert>}
      {(m.extract.codes.length > 0 || m.extract.links.length > 0) && <dl className="settings-facts">
        {m.extract.codes.length > 0 && <div><dt>Codes</dt><dd className="stack">{m.extract.codes.map(code => <span key={code} className="settings-copy-cell"><code>{code}</code><CopyButton value={code} label="Copy code" /></span>)}</dd></div>}
        {m.extract.links.length > 0 && <div><dt>Links</dt><dd className="stack">{m.extract.links.slice(0, 5).map(link => <span key={link.href} className="settings-cell-stack"><span className="settings-break">{link.text || link.href}</span><span className="muted settings-break">{new URL(link.href).host}{link.mismatch && ' · text names another site'}</span></span>)}</dd></div>}
      </dl>}
      <div className="mailbox-message__body">{m.text || <span className="muted">No text.</span>}</div>
      {m.attachments.length > 0 && <ul className="mailbox-attachments">{m.attachments.map(file => <li key={file.id}>{file.url ? <ButtonLink size="sm" href={file.url} rel="noreferrer">{file.filename} <span className="muted">{fileSize(file.size)}</span></ButtonLink> : <span className="muted">{file.filename} · not scanned</span>}</li>)}</ul>}
    </div>}
  </Dialog>
}

const factTerms = ['Status', 'Expires', 'Deleted after', 'Delivered', 'Stored', 'Replies']
const permissionWords: Record<string, string> = { read: 'Read mail', modify: 'Mark read, delete', send: 'Reply' }
/** A key limited to this inbox: an inbox key, or one for these addresses that names only this inbox. */
const keyFor = (key: ApiKey, inboxId: string) => key.access.inboxId === inboxId || key.access.type !== 'workspace' && key.access.addressIds?.length === 1 && key.access.addressIds[0] === inboxId
export function AgentInboxPage() {
  const { id = '' } = useParams()
  return <InboxDetail key={id} id={id} />
}

/** Rename an agent inbox or keep it longer: up to 30 days after it was created (updateInbox). */
function EditInboxDialog({ inbox, open, onOpenChange }: { inbox: Inbox; open: boolean; onOpenChange: (open: boolean) => void }) {
  const [name, setName] = useState(inbox.name ?? '')
  const [extend, setExtend] = useState('')
  const limit = Date.parse(inbox.createdAt) + 30 * DAY, expires = Date.parse(inbox.expiresAt)
  const untilOf = (value: string) => value === 'max' ? limit : Math.min(limit, Math.max(Date.now(), expires) + Number(value) * 1000)
  const until = extend === '' ? null : new Date(untilOf(extend))
  const save = useApiMutation((_api, body: { name?: string; expiresAt?: string }) => request(`/v1/inboxes/${encodeURIComponent(inbox.id)}`, { method: 'PATCH', body }), 'Inbox updated', false, invalidate.agentInboxes, inbox.id)
  useEffect(() => { if (open) { save.reset(); setName(inbox.name ?? ''); setExtend('') } }, [open]) // eslint-disable-line react-hooks/exhaustive-deps
  // An expired inbox can still be kept longer during its hold day: updateInbox takes any expiry up to the limit.
  const canExtend = inbox.status !== 'deleting' && limit - 60_000 > Math.max(Date.now(), expires)
  // Each choice is the day it receives until and the day it and its mail are deleted, one later; the last is as long as
  // an inbox can last (30 days from creation), and an inbox already there can't be kept longer.
  const choice = (value: string, at: number, verb = 'Until') => ({ value, label: `${verb} ${day(at)}${at >= limit - 60_000 ? ' (longest)' : ''}, deleted ${day(value === '' && inbox.deleteAfter ? Date.parse(inbox.deleteAfter) : at + DAY)}` })
  const options = !inbox.expiresAt ? [{ value: '', label: 'Never expires' }]
    : [choice('', expires, inbox.status === 'expired' ? 'Expired' : 'Until'), ...(canExtend ? ['86400', '604800', 'max'].map(value => choice(value, untilOf(value))) : [])].filter((option, i, all) => all.findIndex(other => other.label.split(',')[0] === option.label.split(',')[0]) === i)
  async function submit(event: FormEvent) {
    event.preventDefault()
    try { await save.mutateAsync({ ...(name.trim() !== (inbox.name ?? '') ? { name: name.trim() } : {}), ...(until ? { expiresAt: until.toISOString() } : {}) }); onOpenChange(false) } catch { /* Shown in the form. */ }
  }
  return <Dialog open={open} onOpenChange={next => { if (!save.isPending) onOpenChange(next) }} title="Edit agent inbox" footer={<><Button disabled={save.isPending} onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" type="submit" form="agent-inbox-edit" loading={save.isPending}>Save</Button></>}>
    <form id="agent-inbox-edit" className="stack" onSubmit={submit} noValidate>
      <MutationError error={save.error} />
      <Field label="Name" htmlFor="agent-inbox-edit-name" error={fieldError(save.error, 'name')}><Input id="agent-inbox-edit-name" value={name} maxLength={200} onChange={event => setName(event.target.value)} disabled={save.isPending} autoComplete="off" /></Field>
      <Field label="Receives mail" htmlFor="agent-inbox-edit-extend" error={fieldError(save.error, 'expiresAt')}>
        <Select id="agent-inbox-edit-extend" value={extend} onValueChange={setExtend} disabled={save.isPending || !canExtend} options={options} />
      </Field>
    </form>
  </Dialog>
}

function InboxDetail({ id }: { id: string }) {
  const navigate = useNavigate()
  const { canAdminister } = useWorkspaceAccess()
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [editing, setEditing] = useState(false)
  const [revoking, setRevoking] = useState<ApiKey | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const pagination = useCursorPagination()
  const client = useQueryClient()
  // Set when Delete is confirmed, before the DELETE goes out: the inbox's reads below stop (no poll), so nothing asks for
  // it once it is gone. Cleared again if the delete fails. (data/invalidation.ts forgetResource)
  const [deleted, setDeleted] = useState(false)
  const inbox = useApiQuery(['agent-inbox', id], (api, signal) => api.inboxes.get(id, signal), { interval: 15_000, enabled: !deleted })
  const [folder,setFolder]=useState('')
  const folders=useApiQuery(['agent-inbox-folders',id],(api,signal)=>api.inboxes.folders(id,signal),{interval:15_000,enabled:!deleted})
  const messages = useApiQuery(['agent-inbox-messages', id, folder, pagination.cursor ?? null], (api, signal) => api.inboxes.messages(id, { after: pagination.cursor,folder:folder||undefined }, signal), { interval: 15_000, enabled: !deleted })
  // The inbox's keys from the API key list (no server inboxId filter yet): check up to 3 pages (300 active keys),
  // and link to API keys when more exist.
  const keys = useApiQuery(['keys', 'inbox', id], async (api, signal) => {
    const data: ApiKey[] = []
    let cursor: string | undefined, pages = 0
    do { const page = await api.keys.list(signal, cursor, false); data.push(...page.filter(key => keyFor(key, id))); cursor = page.nextCursor ?? undefined } while (cursor && ++pages < 3)
    return { data, complete: !cursor }
  }, { enabled: canAdminister })
  const remove = useApiMutation((api, _: void) => api.inboxes.remove(id), 'Inbox deleted', false, false, id)
  async function deleteInbox() {
    flushSync(() => { setDeleted(true); setSelected(null) })
    void cancelOwnQueries(client, id, inboxForget).catch(() => {})
    try { await remove.mutateAsync() } catch (error) { setDeleted(false); throw error }
    navigate(route)
    void forgetResource(client, id, inboxForget).catch(() => {})
  }
  const revoke = useApiMutation((api, keyId: string) => api.keys.revoke(keyId), 'API key revoked', false, invalidate.apiKeys)
  // A sandbox only gets mail this way (simulateInboxMessage): a sign-up code to read, as an agent or test would.
  const simulate = useApiMutation((_api, _: void) => request(`/v1/inboxes/${encodeURIComponent(id)}/simulate`, { method: 'POST', body: { from: 'hello@example.com', subject: 'Your sign-up code', text: 'Your code is 482913. It expires in 10 minutes.' } }), 'Test mail sent', false, invalidate.agentInboxSimulate, id)
  const b: Inbox | undefined = inbox.data
  if (inbox.error) return <><PageHeader title="Agent inbox" backTo={route} /><ErrorState error={inbox.error} onRetry={() => void inbox.refetch()} /></>
  const next = messages.data?.hasMore ? messages.data.cursor : null
  // The empty state depends on the inbox, and a single page drops the pagination: the messages stay in their loading
  // shape until both are known, and the keys section only joins below them once they have, so nothing moves.
  const settled = Boolean(b) && !messages.isPending
  // The code column shows only when a loaded message carries one.
  const codes = (messages.data?.data ?? []).some(m => m.extract.codes.length > 0)
  return <div className="stack inbound-stack">
    <PageHeader title={b ? <PrivateAddress value={b.address} /> : <SkeletonText width={260} lineHeight={28} />} backTo={route} actions={b && <>
      {b.type === 'ephemeral' && <ButtonLink to={`/receiving/inbox?address=${encodeURIComponent(b.id)}`}>Open in inbox</ButtonLink>}
      {canAdminister && b.status !== 'deleting' && <Button onClick={() => setEditing(true)}>Edit</Button>}
      {canAdminister && b.status==='active' && <ConnectAgentButton inboxId={id} />}
      {canAdminister && b.status !== 'deleting' && <Button variant="danger" onClick={() => setConfirmDelete(true)}>Delete</Button>}
    </>} />
    {/* The facts hold their place while the inbox loads, so the sections below never move. */}
    {!b && <dl className="settings-facts" aria-hidden="true">{factTerms.map(term => <div key={term}><dt>{term}</dt><dd><SkeletonText width={120} /></dd></div>)}</dl>}
    {b && <>
      <dl className="settings-facts">
        {/* A sandbox says so beside its status rather than in a fact of its own, so every inbox has the loading grid's six. */}
        <div><dt>Status</dt><dd><StatusBadge status={statusLabel[b.status]} tone={statusTone[b.status]} />{b.type === 'sandbox' && <span className="muted"> · Sandbox, test mail only</span>}</dd></div>
        <div><dt>{b.status === 'active' || !b.expiresAt ? 'Expires' : 'Expired'}</dt><dd>{b.expiresAt ? date(b.expiresAt) : 'Never'}</dd></div>
        <div><dt>Deleted after</dt><dd>{b.deleteAfter ? date(b.deleteAfter) : 'Never'}</dd></div>
        <div><dt>Delivered</dt><dd>{number(b.usage.messages - b.usage.held)} of {number(b.limits.messages)}{b.usage.unread > 0 && <span className="muted"> · {number(b.usage.unread)} unread</span>}</dd></div>
        <div><dt>Stored</dt><dd>{fileSize(b.usage.bytes)} of {fileSize(b.limits.bytes)}</dd></div>
        <div><dt>Replies</dt><dd>{b.type === 'sandbox' ? 'Never (sandbox)' : b.send.enabled ? 'To senders only' : 'Off'}</dd></div>
      </dl>
      {b.status === 'deleting' && <Alert tone="info">This inbox was deleted. Its address no longer receives mail, and its messages are erased within the hour.</Alert>}
      {b.status === 'expired' && <Alert tone="info">This inbox expired. New mail is still stored but held until it is erased on {date(b.deleteAfter)}.</Alert>}
      {b.usage.held > 0 && b.status !== 'deleting' && <Alert tone="warning">{number(b.usage.held)} {b.usage.held === 1 ? 'message is' : 'messages are'} held: stored and listed below, but not delivered to waiting agents or webhooks.</Alert>}
    </>}
    <section className="section stack" aria-labelledby="agent-inbox-messages">
      <SectionHeader title={<span id="agent-inbox-messages">Messages</span>} actions={!folders.error && <Select className="inbox-folder" aria-label="Folder" value={folder||'deliveries'} onValueChange={value=>{setFolder(value==='deliveries'?'':value);pagination.reset()}} options={[{value:'deliveries',label:'All deliveries'},...(folders.data?.data??[]).map(f=>({value:f.id,label:`${f.path} · ${number(f.total)}${f.subscribed?' · subscribed':''}`}))]}/>} />
      {folders.error && <ErrorState error={folders.error} onRetry={()=>void folders.refetch()}/>}
      {messages.error ? <><ErrorState error={messages.error} onRetry={() => void messages.refetch()} /><Pagination page={pagination.page} pageSize={50} onPageChange={page => pagination.onPageChange(page)} /></> : <>
        <DataTable className="inbox-table" loading={!settled} skeletonRows={3} minRows={3} rows={messages.data?.data ?? []} rowKey={row => row.id} onRowClick={row => setSelected(row.id)}
          empty={<EmptyState title="No mail yet" action={b?.type === 'sandbox' && b.status === 'active' && canAdminister ? <Button loading={simulate.isPending} onClick={() => void simulate.mutateAsync().catch(() => undefined)}>Send test mail</Button> : undefined} />}
          columns={[
            // A message's card: its subject and status, then the sender and any code it carries.
            { key: 'from', label: 'From', width: '22%', card: 'line', render: row => <span className="ui-clip"><Sender name={row.from.name} address={row.from.address} nameOnly /></span> },
            { key: 'subject', label: 'Subject', card: 'title', render: row => <span className="ui-clip" title={row.snippet ? `${row.subject || '(no subject)'}: ${row.snippet}` : undefined}>{row.subject || '(no subject)'}{row.snippet && <span className="muted"> · {row.snippet}</span>}</span>, cardRender: row => row.subject || '(no subject)' },
            ...(codes ? [{ key: 'code', width: 128, label: 'Code found', card: 'inline' as const, render: (row: InboxMessage) => row.extract.codes[0] ? <code>{row.extract.codes[0]}</code> : <span className="muted">—</span>, cardRender: (row: InboxMessage) => row.extract.codes[0] ? <>Code <code>{row.extract.codes[0]}</code></> : 'No code' }] : []),
            { key: 'state', label: 'Status', width: 120, card: 'aside', render: row => { const state = messageState(row); return <StatusBadge status={state.label} tone={state.tone} /> } },
            { key: 'received', label: 'Received', width: 112, align: 'right', card: 'field', render: row => when(row.receivedAt) },
          ]} />
        {!settled ? <PaginationSkeleton /> : <Pagination page={pagination.page} pageSize={50} nextCursor={next} onPageChange={page => pagination.onPageChange(page, next)} />}
      </>}
    </section>
    {canAdminister && settled && <section className="section stack" aria-labelledby="agent-inbox-keys">
      {/* The list checks the first 1,000 active keys; past that, API keys has the rest. */}
      <SectionHeader title={<span id="agent-inbox-keys">API keys for this inbox</span>} actions={keys.data && !keys.data.complete && <ButtonLink variant="ghost" size="sm" to="/api-keys">More in API keys</ButtonLink>} />
      {keys.error ? <ErrorState error={keys.error} onRetry={() => void keys.refetch()} /> : <DataTable loading={keys.isPending} skeletonRows={1} rows={keys.data?.data ?? []} rowKey={key => key.id}
        empty={<EmptyState title="No keys" />}
        columns={[
          // A key's card: its name and when it was last used, what it can do, and Revoke in the row menu.
          { key: 'name', label: 'Name', width: '30%', card: 'title', render: key => key.name },
          { key: 'prefix', label: 'Key', width: 160, card: 'line', render: key => <code>{key.prefix}…</code> },
          { key: 'permissions', label: 'Can', card: 'field', render: key => { const can = key.access.mail.map(p => permissionWords[p] ?? p).join(' · '); return <span className="ui-clip" title={can}>{can}</span> }, cardRender: key => key.access.mail.map(p => permissionWords[p] ?? p).join(' · ') },
          { key: 'used', label: 'Last used', width: 128, align: 'right', card: 'aside', render: key => key.lastUsedAt ? date(key.lastUsedAt) : <span className="muted">Never</span> },
          { key: 'revoke', label: '', align: 'right', width: 100, card: 'end', render: key => <Button variant="danger" size="sm" aria-label={`Revoke ${key.name}`} onClick={() => setRevoking(key)}>Revoke</Button>,
            cardRender: key => <DropdownMenu label={`Actions for ${key.name}`} title={key.name} items={[{ label: 'Revoke key', destructive: true, onSelect: () => setRevoking(key) }]} /> },
        ]} />}
    </section>}
    {selected && <MessageDialog inboxId={id} messageId={selected} onClose={() => setSelected(null)} />}
    {b && <EditInboxDialog inbox={b} open={editing} onOpenChange={setEditing} />}
    <ConfirmDialog open={revoking !== null} onOpenChange={value => { if (!value) setRevoking(null) }} title={`Revoke ${revoking?.name ?? 'this key'}?`} description="Agents using it lose access to this inbox right away. The inbox and its mail stay." confirmLabel="Revoke key" danger pending={revoke.isPending} onConfirm={async () => { if (revoking) await revoke.mutateAsync(revoking.id) }} />
    <ConfirmDialog open={confirmDelete} onOpenChange={setConfirmDelete} title="Delete this inbox?" description={<>{b ? <PrivateAddress value={b.address} /> : 'This inbox'} stops receiving now. Its real address returns to normal domain routing. Keys created with the inbox stop working, and its messages are erased within the hour.</>} confirmLabel="Delete inbox" danger pending={remove.isPending} onConfirm={deleteInbox} />
  </div>
}
