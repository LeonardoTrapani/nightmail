import { useState, type FormEvent, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowUpRight, ChevronRight, Lock } from 'lucide-react'
import { Button, ConfirmDialog, Dialog, ErrorState, Field, Identifier, Input, Select, Skeleton, SkeletonText, StatusBadge, MutationError, fieldError } from '../../components/ui'
import { FocusPicker } from '../../components/FocusPicker'
import { focusLabels, useSaveFocus, type WorkspaceFocus } from '../../data/focus'
import { useApiDef, useApiMutation, useSession, useWorkspaceAccess } from '../../data/context'
import { invalidate } from '../../data/invalidation'
import { connectionApi, connectionKindLabel, useConnectionCache } from '../../data/connections'
import { queries } from '../../data/queries'
import type { Agent, DisconnectSummary, ProviderConnection, WorkspaceMembership } from '../../data/types'
import { AwsDisconnectDialog } from './aws-disconnect'
import { roleLabel, useMembershipCache, workspaceApi } from '../../data/workspaces'
import { ago, date, label, number } from '../../lib/format'
import { useSenderScore } from '../score'
import { inEvaluation, limitSummary, useSendingLimit } from '../overview/setup'
import { openScoreAbout } from '../../lib/score-about'
import { useCompactShell } from '../../lib/media'
import { AdminOnly } from './admin-only'
import { TeamSkeleton } from './skeletons'
import { BillingSection } from './billing'
import { WebhooksSection } from './webhooks'
import { ActivitySection } from './activity'
import { Invitations, InviteDialog, Members } from './workspace-members'
import { ownersOnly, Row, SettingsCard, SettingsFrame, useSettingsSection } from './sections'
import { PrivateAddress } from '../../components/PrivateAddress'
import { connectionTitle } from './key-labels'
import { hostedHosts, productName } from '../../../../api/src/brand'
import { PostalAddressDialog, postalAddressLine } from '../../components/PostalAddress'

export function HostedSettings() {
  const { section, label, locked, nav } = useSettingsSection()
  return <SettingsFrame nav={nav} section={section}>
    {locked ? <AdminOnly title={label} />
      : <>
        {section === 'general' && <WorkspaceRows />}
        {section === 'members' && <Team />}
        {section === 'sending' && <SendingRows />}
        {section === 'webhooks' && <WebhooksSection />}
        {section === 'activity' && <ActivitySection />}
        {section === 'billing' && <BillingSection row={Row} />}
        {section === 'account' && <AccountRows />}
      </>}
  </SettingsFrame>
}

function WorkspaceRows() {
  const session = useSession()
  const { canAdminister } = useWorkspaceAccess()
  // The name comes with the session's memberships (GET /v1/me): no request of its own, so it is there on the first frame.
  const id = session?.identity?.workspaceId
  const current = session?.identity?.workspaces?.find(workspace => workspace.id === id)
  return <>
    <SettingsCard title="Workspace">
      <Row title="Name">{current ? <NameForm key={current.id} initial={current.name} canEdit={canAdminister} /> : <span className="muted">—</span>}</Row>
      <PostalAddressRow canEdit={canAdminister} />
      <FocusRow canEdit={canAdminister} />
    </SettingsCard>
    <SettingsCard title="Developer">
      <Row title="Workspace ID">{id ? <Identifier value={id} head={id.length} copyLabel="Copy workspace ID" /> : <span className="muted">—</span>}</Row>
    </SettingsCard>
    {current?.role === 'owner' && <DeletionRow name={current.name} />}
  </>
}
// An owner's request to have the workspace and its data deleted: an operator carries it out by hand within 30 days, and
// the owner can take the request back. Nothing else stops meanwhile. One card and one row whatever the answer, so the
// section never moves when it lands.
const deletionRequestKey = ['nightmail', 'workspace-deletion-request'] as const
function DeletionRow({ name }: { name: string }) {
  const client = useQueryClient()
  const request = useQuery({ queryKey: deletionRequestKey, queryFn: ({ signal }) => workspaceApi.deletionRequest(signal) })
  const cancel = useApiMutation(() => workspaceApi.cancelDeletion(), undefined, false, false)
  const [requesting, setRequesting] = useState(false), [cancelling, setCancelling] = useState(false)
  const requested = request.data?.requested === true
  const requestedLine = `Requested ${date(request.data?.requestedAt, { month: 'short', day: 'numeric', timeZone: 'UTC' })}. We’ll email you when it’s done.`
  return <SettingsCard danger>
    <Row title="Delete workspace" action={requested ? <Button onClick={() => setCancelling(true)}>Cancel request</Button>
      : <Button variant="danger" disabled={request.isPending} onClick={() => setRequesting(true)}>Delete workspace</Button>}>
      {/* Cut at the edge of its column with the whole sentence in the title, as the postal address row is. */}
      {requested && <span className="settings-address"><span className="settings-address__value muted" title={requestedLine}>{requestedLine}</span></span>}
    </Row>
    {requesting && <DeleteWorkspaceDialog name={name} onOpenChange={setRequesting} />}
    {/* Asked with no body of its own: the row above says what is being cancelled. */}
    <ConfirmDialog open={cancelling} onOpenChange={setCancelling} title="Cancel the deletion request?" description="" confirmLabel="Cancel request" pending={cancel.isPending}
      onConfirm={async () => { client.setQueryData(deletionRequestKey, await cancel.mutateAsync(undefined)) }} />
  </SettingsCard>
}
// Typing the workspace's name is the confirmation; what was typed stays if the API refuses it.
function DeleteWorkspaceDialog({ name, onOpenChange }: { name: string; onOpenChange: (open: boolean) => void }) {
  const client = useQueryClient()
  const [typed, setTyped] = useState('')
  const save = useApiMutation((_api, confirm: string) => workspaceApi.requestDeletion(confirm), undefined, false, false)
  async function submit(event: FormEvent) {
    event.preventDefault()
    try {
      client.setQueryData(deletionRequestKey, await save.mutateAsync(typed))
      onOpenChange(false)
    } catch { /* shown in the dialog */ }
  }
  const error = fieldError(save.error, 'confirm')
  return <Dialog open onOpenChange={next => { if (!save.isPending) onOpenChange(next) }} title="Delete this workspace?"
    description="We’ll delete this workspace and its data within 30 days and email you when it’s done. Sending keeps working until then."
    footer={<><Button disabled={save.isPending} onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="danger" type="submit" form="delete-workspace" loading={save.isPending} disabled={typed !== name}>Request deletion</Button></>}>
    <form id="delete-workspace" className="stack" onSubmit={submit}>
      {!error && <MutationError error={save.error} />}
      <Field label={`Type “${name}” to confirm`} htmlFor="delete-workspace-confirm" error={error}>
        <Input id="delete-workspace-confirm" value={typed} maxLength={120} disabled={save.isPending} onChange={event => { setTyped(event.target.value); if (save.error) save.reset() }} />
      </Field>
    </form>
  </Dialog>
}
// The address every campaign footer shows, on one line; owners and admins change it in a dialog (a campaign's Send asks
// for it too when it is missing). Edit keeps its place and label whatever loads, so nothing moves.
function PostalAddressRow({ canEdit }: { canEdit: boolean }) {
  const settings = useApiDef(queries.workspaceSettings())
  const [open, setOpen] = useState(false)
  const address = settings.data?.postalAddress ?? null
  const value = settings.isPending ? <SkeletonText width={200} /> : settings.isError ? <span className="muted">Couldn’t load</span>
    : address ? <span className="settings-address__value" title={address}>{postalAddressLine(address)}</span> : <span className="muted">Not set</span>
  return <Row title="Postal address" action={canEdit ? <Button disabled={settings.isPending} onClick={() => setOpen(true)} data-analytics="settings/postal-address/edit">Edit</Button> : ownersOnly}>
    <span className="settings-address">{value}</span>
    {open && <PostalAddressDialog open onOpenChange={setOpen} initial={address} title="Postal address" submitLabel="Save" />}
  </Row>
}
// What the workspace is here for (onboarding's question), from the session, so it is there on the first frame; owners and
// admins change it in a dialog with the same cards. The first pick leads Overview's first card and its Get started steps.
function FocusRow({ canEdit }: { canEdit: boolean }) {
  const focus = useSession()?.identity?.focus ?? null
  const [open, setOpen] = useState(false)
  return <Row title="Focus" action={canEdit ? <Button onClick={() => setOpen(true)} data-analytics="settings/focus/edit">Edit</Button> : ownersOnly}>
    <span className="settings-address">{focus?.length ? <span className="settings-address__value">{focus.map(item => focusLabels[item]).join(', ')}</span> : <span className="muted">{focus ? 'Skipped' : 'Not chosen'}</span>}</span>
    {open && <FocusDialog initial={focus ?? []} onClose={() => setOpen(false)} />}
  </Row>
}
function FocusDialog({ initial, onClose }: { initial: WorkspaceFocus[]; onClose: () => void }) {
  const [value, setValue] = useState(initial)
  const save = useSaveFocus()
  return <Dialog open onOpenChange={open => { if (!open) onClose() }} title="Focus" size="lg"
    description="Pick any. The first leads Overview."
    footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" data-analytics="settings/focus/save" onClick={() => { save(value); onClose() }}>Save</Button></>}>
    <FocusPicker value={value} onChange={setValue} />
  </Dialog>
}
function NameForm({ initial, canEdit }: { initial: string; canEdit: boolean }) {
  // Members read the name as text with the rail's lock: an input that ignores typing looks broken.
  if (!canEdit) return <span className="cluster settings-inline settings-readonly" title="Only owners and admins can rename the workspace"><span>{initial}</span>{ownersOnly}</span>
  return <EditableName initial={initial} />
}
function EditableName({ initial }: { initial: string }) {
  const [name, setName] = useState(initial)
  const memberships = useMembershipCache()
  const save = useApiMutation(async (_api, value: string) => { const renamed = await workspaceApi.rename(value); memberships.renamed(renamed); return renamed }, 'Saved', false, invalidate.workspace)
  async function submit(event: FormEvent) { event.preventDefault(); try { await save.mutateAsync(name.trim()) } catch { /* inline */ } }
  const changed = name.trim() !== initial && name.trim() !== ''
  // Save keeps its place whether or not it is shown, so typing never moves the field.
  return <form className="settings-name" onSubmit={submit}>
    <Input aria-label="Workspace name" title={name} className="settings-name-input" maxLength={120} value={name} onChange={event => setName(event.target.value)} disabled={save.isPending} />
    <Button type="submit" variant="primary" loading={save.isPending} data-hidden={!changed || undefined} tabIndex={changed ? undefined : -1} aria-hidden={!changed || undefined}>Save</Button>
    {save.error ? <div className="settings-name-error"><MutationError error={save.error} /></div> : null}
  </form>
}

function SendingRows() {
  const connection = useApiDef(queries.connection())
  const identity = useSession()?.identity
  const summary = identity?.connection, offerByo = identity?.byo === true
  const limit = useSendingLimit()
  const evaluating = inEvaluation(useSenderScore().data)
  const current = connection.data, kind = current?.kind ?? summary?.kind, region = current?.region ?? summary?.region
  return <>
    <SettingsCard>
      <Row title="Connection">{kind ? <span className="cluster settings-inline"><span>{connectionKindLabel[kind]}</span><StatusBadge status={label(current?.state ?? summary?.state ?? 'pending')} /></span> : <Skeleton width={160} height={20} />}</Row>
      {region && <Row title={kind === 'byo' ? 'AWS region' : 'Region'}><code>{region}</code></Row>}
      {kind === 'byo' && <Row title="AWS account">{current ? <code>{current.awsAccountId ?? '—'}</code> : <Skeleton width={93} height={20} />}</Row>}
      {kind === 'byo' && current?.templateVersion !== 'v4' && <ConnectedAccountRows connection={current ?? null} />}
      <ScoreRow />
      {limit && limit.cap !== null && <Row title="Daily limit"><Link to="/settings#billing" replace className="settings-score" title={limitSummary(limit, evaluating)}><span>{number(limit.used)} / {number(limit.cap)}</span><span className="muted">Billing</span><ArrowUpRight size={14} aria-hidden="true" /></Link></Row>}
    </SettingsCard>
    {/* Hosted mail is the only connection to switch to without an operator's go-ahead, and onboarding would start it again. */}
    {(kind === 'byo' || offerByo) && <DisconnectRow kind={kind} connection={current} />}
  </>
}
// A connected AWS account: its stack's template and the update to the newest one, each sending region's production
// access, and the last health check's first finding.
// Three rows whatever loads, so the rows below never move.
function ConnectedAccountRows({ connection }: { connection: ProviderConnection | null }) {
  const update = useApiMutation(() => connectionApi.updateStack(), undefined, true, invalidate.connection)
  const stack = connection?.stack
  const templateRow = <Row title="Role template" error={update.error ? <MutationError error={update.error} /> : undefined}><span className="cluster settings-inline settings-version"><code>{connection ? stack?.version ?? '—' : <Skeleton width={32} height={20} />}</code>
      {update.data ? <a href={update.data.consoleUrl} target="_blank" rel="noopener noreferrer">Review update in AWS<ArrowUpRight size={14} aria-hidden="true" /></a>
        : <Button size="sm" disabled={!stack?.updateAvailable} aria-hidden={!stack?.updateAvailable || undefined} loading={update.isPending} onClick={() => update.mutate(undefined)}>Prepare update</Button>}</span></Row>
  if (!connection) return <>{templateRow}{['Production access', 'Health'].map(title => <Row key={title} title={title}><Skeleton width={140} height={20} /></Row>)}</>
  const { health } = connection
  const ready = connection.scan?.regions.filter(region => region.sendingState === 'ready') ?? []
  const sandboxed = ready.filter(region => !region.facts.production)
  return <>
    {templateRow}
    <Row title="Production access">{!ready.length ? '—' : sandboxed.length ? `SES sandbox in ${sandboxed.map(region => region.regionLabel).join(', ')}` : ready.map(region => region.regionLabel).join(', ')}</Row>
    {/* The banner above shows the first finding; this row adds any others. */}
    <Row title="Health">{!health ? 'Not checked yet' : health.issues.length ? <span className="settings-attention">{health.issues.length === 1 ? 'Needs attention' : health.issues.slice(1).map(issue => issue.message).join(' ')}</span> : `Checked ${ago(health.checkedAt)}`}</Row>
  </>
}
// The sidebar shows the score beside every page, so on a desktop this row opens its breakdown instead of repeating
// the figure. A compact shell has no sidebar: there the row shows the score itself.
function ScoreRow() {
  const { data: report } = useSenderScore()
  const compact = useCompactShell()
  return <Row title="Sender score">
    {!report ? <span className="settings-score settings-score--late"><Skeleton width={96} height={20} /></span> : <button type="button" onClick={() => openScoreAbout()} className="settings-score settings-score--late">{report.state !== 'graded' ? <><span>Not graded yet</span><span className="muted">{number(report.emails.firstEmails)}/{number(report.needed)} real emails</span></> : compact ? <><b>{Math.round(report.score!)}</b><span className="settings-score__grade">{report.grade}</span></> : <span>Breakdown</span>}<ChevronRight size={14} aria-hidden="true" /></button>}
  </Row>
}
// A connected AWS account's disconnect runs a cleanup in the account: its summary opens once confirmed.
function DisconnectRow({ kind, connection }: { kind: 'shared' | 'byo' | undefined; connection: ProviderConnection | null | undefined }) {
  const regional = connection?.templateVersion === 'v5'
  const disconnect = useApiMutation(() => connectionApi.remove(), regional ? undefined : 'Disconnected', true, invalidate.connection)
  const [confirming, setConfirming] = useState(false)
  const [summary, setSummary] = useState<DisconnectSummary | null>(null)
  const sync = useConnectionCache()
  const client = useQueryClient()
  if (!kind) return null
  const keeps = 'Domains, DNS records, API keys and received mail stay.'
  const description = regional ? `Sending stops, and ${productName} removes the configuration sets and topics it created in your AWS account. Your SES identities stay. ${keeps}`
    : kind === 'byo' ? `Sending stops until you connect again. ${keeps} AWS resources stay in your account; delete the ${productName} stack in AWS to revoke access.` : `Sending stops until you connect again. ${keeps}`
  function close() { setSummary(null); sync(client.getQueryData<ProviderConnection | null>(['nightmail', 'connection']) ?? null) }
  return <SettingsCard danger>
    <Row title="Disconnect sending" action={<Button variant="danger" onClick={() => setConfirming(true)}>Disconnect</Button>} />
    <ConfirmDialog open={confirming} onOpenChange={setConfirming} title="Disconnect sending?" description={description} confirmLabel="Disconnect" danger pending={disconnect.isPending}
      onConfirm={async () => { const result = await disconnect.mutateAsync(undefined); if ('summary' in result) setSummary(result.summary); else sync(null) }} />
    {summary && <AwsDisconnectDialog open summary={summary} onClose={close} />}
  </SettingsCard>
}
// The account service's connected apps page, on the installations that sign in with Anomaly account.
const accountApps = !hostedHosts.includes(window.location.hostname) ? null : window.location.hostname.startsWith('dev.') ? 'https://account.dev.anoma.ly/apps' : 'https://account.anoma.ly/apps'
function AccountRows() {
  const session = useSession()
  const access = useWorkspaceAccess()
  // Your own connected agents (another member's that made tokens here are on API keys, not here).
  const agents = useApiDef(queries.agents(true))
  const apps = agents.data?.filter(agent => agent.own)
  const revoke = useApiMutation((api, id: string) => api.credentials.revokeAgent(id), 'Agent revoked', false, invalidate.agents)
  if (!session?.identity) return null
  return <>
    <SettingsCard title="Profile">
      <Row title="Name">{session.identity.name || '—'}</Row>
      <Row title="Email">{session.identity.email ? <PrivateAddress value={session.identity.email} /> : '—'}</Row>
      <Row title="Role">{access.role ? roleLabel[access.role] : '—'}</Row>
      <Row title="Session" action={<Button onClick={() => session.logout()}>Sign out</Button>} />
    </SettingsCard>
    {/* An agent signs in to the account service, which lists and disconnects it everywhere. Nightmail lists each connected
        agent here: its default workspace, and Revoke, which ends its access here and everything it set up. */}
    {Boolean(accountApps || apps?.length || agents.error || revoke.error) && <SettingsCard title="Connected apps" actions={accountApps && <a className="settings-card__link" href={accountApps}>Manage at Anomaly account<ArrowUpRight size={14} aria-hidden="true" /></a>}>
      {apps?.map(app=>app.status==='expired'||app.status==='revoked'?<Row key={app.id} title={connectionTitle(app)}>{app.status==='expired'?'Expired · reconnect the client':'Revoked · reconnect the client'}</Row>
        :<McpApproval key={`${app.id}:${app.workspaceId}`} app={app} workspaces={session.identity?.workspaces??[]} onRevoke={()=>revoke.mutate(app.id)} />)}
      {accountApps && agents.isPending && <Row title="Agents"><SkeletonText width={160} /></Row>}
      {accountApps && !apps?.length && !agents.isPending && <Row title="Agents"><span className="muted">None connected</span></Row>}
      {agents.error && <ErrorState error={agents.error} onRetry={() => void agents.refetch()} />}
      <MutationError error={revoke.error}/>
    </SettingsCard>}
  </>
}
// One connected agent per client and account. Its tools act in the workspace each call names, checked against your role
// there on every call; this picks the default for calls that name none (automatic: your only workspace, else the one you
// used last). Receiving tools need an owner or admin there and full access. Save keeps its place whether or not it is
// shown, so choosing never moves the row. Its access and client are on its page, which the name links to.
export function McpApproval({ app, workspaces, onRevoke, linked = true }: { app: Agent; workspaces: WorkspaceMembership[]; onRevoke: () => void; linked?: boolean }) {
  const [workspaceId, setWorkspaceId] = useState(app.workspaceId ?? '')
  const bind = useApiMutation((api, workspace: string) => api.credentials.bindMcpConnection(app.id, { workspaceId: workspace }), 'Saved', false, invalidate.agents)
  const [revoking, setRevoking] = useState(false)
  const changed = workspaceId !== '' && workspaceId !== app.workspaceId
  const name = connectionTitle(app)
  // The client ID itself stays on hover: the name shows the client's product or host when it identifies itself by URL.
  const label = <span title={app.clientId}>{name}</span>
  return <Row title={linked ? <Link to={`/settings/mcp/${encodeURIComponent(app.id)}`}>{label}</Link> : label}>
    <span className="settings-mcp">
      <Select aria-label={`Default workspace for ${name}`} className="settings-mcp__workspace" value={workspaceId} placeholder="Last used" disabled={bind.isPending}
        options={workspaces.map(workspace => ({ value: workspace.id, label: workspace.name }))} onValueChange={setWorkspaceId} />
      <Button variant="primary" loading={bind.isPending} data-hidden={!changed || undefined} tabIndex={changed ? undefined : -1} aria-hidden={!changed || undefined} onClick={() => { bind.mutate(workspaceId) }}>Save</Button>
      <Button variant="danger" aria-label={`Revoke ${name}`} onClick={() => setRevoking(true)}>Revoke</Button>
      {bind.error ? <div className="settings-name-error"><MutationError error={bind.error} /></div> : null}
    </span>
    <ConfirmDialog open={revoking} onOpenChange={setRevoking} title={`Revoke ${name}?`} description="Its access ends at once. Reconnect the client to use it again." confirmLabel="Revoke" danger onConfirm={onRevoke} />
  </Row>
}
// Members and invitations appear together once both are known, so the second table never pushes down. Gated on the
// first answer (isFetched), not isPending: the tables below retry a failed read when they mount, and a retry with no
// data is pending again, so gating on isPending unmounted them and remounted them in a loop of requests.
function Team() {
  const access = useWorkspaceAccess()
  const [inviting, setInviting] = useState(false)
  const members = useApiDef(queries.workspaceMembers())
  const invitations = useApiDef(queries.workspaceInvitations())
  const owner = access.role === 'owner'
  if (!members.isFetched || !invitations.isFetched) return <TeamSkeleton />
  return <><Members owner={owner} onInvite={() => setInviting(true)} /><Invitations owner={owner} /><InviteDialog open={inviting} owner={owner} onOpenChange={setInviting} /></>
}