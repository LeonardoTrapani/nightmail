import { useCallback, useEffect, useRef, useState } from 'react'
import { MoreHorizontal } from 'lucide-react'
import { useInfiniteQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { useApi, useApiDef, useApiMutation, useApiQuery, useRegion, useWorkspaceAccess } from '../../data/context'
import { invalidate } from '../../data/invalidation'
import { errorText, type CampaignTemplate, type CampaignTemplateDraft, type CampaignTemplateSummary } from '../../data/types'
import { SearchField, Button, ConfirmDialog, DataTable, Dialog, DropdownMenu, EmptyState, ErrorState, Field, IconButton, Input, PageHeader, Pagination, PaginationSkeleton, Select, SkeletonText, StatusBadge, useToast } from '../../components/ui'
import { EmailPreview } from '../../components/EmailPreview'
import { Notices } from '../../components/Notices'
import { date, shortDateTime, time } from '../../lib/format'
import { CampaignAttachments, type CampaignAttachmentsRef } from './CampaignAttachments'
import type { EmailComposerRef } from './EmailComposer'
import { draftAttachments, onIdle, warmTemplateEditor } from './composer-content'
import { composer as composerChunk, EmailComposer } from './composer-chunk'
import { queries } from '../../data/queries'
import { ChunkFallback } from '../../lib/preloadable'
import { CampaignRouteSkeleton, ComposerSkeleton, templateColumns } from './skeletons'
import { StaticEmailBody } from './composer-preview'
import { ComposerSyncStatus, ReplyToRow } from './steps'
import { CampaignsHeader } from './header'
import { publishFirst } from './copy'
import './campaigns.css'
import { replyToAddresses, replyToError } from './reply-to'
import { useLeaveGuard } from '../../lib/leave-guard'
import { useSingleFlight } from '../../lib/single-flight'
import { usePhone } from '../../lib/media'

// Only the draft schema's fields: the API rejects unknown keys.
const templateDraft = (draft: CampaignTemplateDraft): CampaignTemplateDraft => ({ name: draft.name.trim(), description: draft.description ?? '', subject: draft.subject.trim(), previewText: draft.previewText ?? '', fromName: draft.fromName ?? '', replyTo: draft.replyTo ?? [], html: draft.html ?? '', attachments: draft.attachments ?? [], ...(draft.unsubscribePageUrl ? { unsubscribePageUrl: draft.unsubscribePageUrl } : {}) })

/** Creates a campaign draft from a published template and opens it in the editor. */
export function useStartFromTemplate() {
  const navigate = useNavigate()
  const toast = useToast()
  const { regionId } = useRegion()
  // Hosted campaigns follow their From domain's region, so they need no selected region.
  const { multiTenant } = useWorkspaceAccess()
  const mutation = useApiMutation((client, template: {id: string; name: string}) => client.campaigns.save({ templateId: template.id, idempotencyKey: crypto.randomUUID(), regionId, name: template.name, subject: '', previewText: '', fromName: '', fromEmail: '', listId: '', segmentId: null, html: '' }), undefined, false, invalidate.campaignCreate, regionId)
  async function start(template: {id: string; name: string}) {
    try { const campaign = await mutation.mutateAsync(template); navigate(`/campaigns/${encodeURIComponent(campaign.id)}/edit`) }
    catch (error) { toast(errorText(error), 'error') }
  }
  return { start, pending: mutation.isPending ? mutation.variables?.id ?? '' : null, unavailable: !regionId && !multiTenant }
}

/** Published templates to start a campaign from; with none, a link to Templates. */
export function TemplatePickerDialog({ onOpenChange }: { onOpenChange: (open: boolean) => void }) {
  const api = useApi()
  const query = useInfiniteQuery({
    queryKey: ['nightmail', 'templates', { publishedOnly: true }],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam, signal }) => api.templates.list({ publishedOnly: true, cursor: pageParam, pageSize: 50 }, signal),
    getNextPageParam: last => last.nextCursor ?? undefined,
    retry: false,
  })
  const { start, pending, unavailable } = useStartFromTemplate()
  const rows: CampaignTemplateSummary[] = query.data?.pages.flatMap(page => page.items) ?? []
  return <Dialog open onOpenChange={value => { if (pending === null) onOpenChange(value) }} title="Start from a template" className="template-picker-dialog">
    {query.isError && !rows.length ? <ErrorState error={query.error} onRetry={() => query.refetch()} /> : <div className="template-picker" aria-busy={query.isPending || undefined}>
      {query.isPending ? [0, 1, 2].map(index => <div key={index} className="template-picker__row" aria-hidden="true"><SkeletonText width="45%" lineHeight={18} /><SkeletonText width="70%" lineHeight={18} /></div>)
        : rows.length ? <>
          {rows.map(row => <button key={row.id} type="button" className="template-picker__row" disabled={pending !== null || unavailable} onClick={() => void start(row)}><span className="template-picker__name">{row.name}</span><span className="muted template-picker__desc">{row.description || row.subject || 'No subject yet'}</span>{pending === row.id && <span className="muted template-picker__status" role="status">Creating draft…</span>}</button>)}
          {query.hasNextPage && <Button variant="ghost" loading={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Load more templates</Button>}
        </>
        : <EmptyState title="No published templates" action={<Link className="ui-button ui-button--secondary ui-button--md" to="/campaigns/templates">Go to templates</Link>} />}
    </div>}
  </Dialog>
}

export function TemplatesPage() {
  const navigate = useNavigate()
  const api = useApi()
  const cache = useQueryClient()
  const toast = useToast()
  useEffect(() => onIdle(() => { void composerChunk.preload().catch(() => {}) }), [])
  const { start, pending, unavailable } = useStartFromTemplate()
  const [params, setParams] = useSearchParams()
  const archived = params.get('archived') === 'true'
  const search = params.get('search') ?? ''
  const requestedPage = Number(params.get('page'))
  const currentPage = Number.isSafeInteger(requestedPage) && requestedPage > 0 ? requestedPage : 1
  const query = useApiQuery(['templates', { search, archived, page: currentPage }], (client, signal) => client.templates.list({ search: search || undefined, archived, page: currentPage, pageSize: 10 }, signal))
  const create = useApiMutation((client, name: string) => client.templates.create({ name }), undefined, false, invalidate.templates)
  const [createOpen, setCreateOpen] = useState(false)
  const [name, setName] = useState('')
  async function createTemplate() {
    if (!name.trim()) return
    try { const result = await create.mutateAsync(name.trim()); navigate(`/campaigns/templates/${encodeURIComponent(result.id)}`) }
    catch (error) { toast(errorText(error), 'error') }
  }
  return <div className="campaigns-page">
    <CampaignsHeader actions={<Button variant="primary" onClick={() => setCreateOpen(true)}>Create template</Button>} />
    <div className="data-toolbar"><div className="cluster"><SearchField className="search-box--list" aria-label="Search templates" placeholder="Search templates" value={search} onChange={event => setParams(previous => { const next = new URLSearchParams(previous); event.target.value ? next.set('search', event.target.value) : next.delete('search'); next.delete('page'); return next })} /><Select aria-label="Filter templates" value={archived ? 'archived' : 'active'} onValueChange={value => setParams(previous => { const next = new URLSearchParams(previous); value === 'archived' ? next.set('archived', 'true') : next.delete('archived'); next.delete('page'); return next })} options={[{value: 'active', label: 'Active'}, {value: 'archived', label: 'Archived'}]} /></div></div>
    {query.isError ? <ErrorState error={query.error} onRetry={() => query.refetch()} /> : <>
      <DataTable className="campaigns-table ui-table--two-line" loading={query.isPending} skeletonRows={4} minRows={4} rows={query.data?.items ?? []} rowKey={row => row.id} rowHref={row => `/campaigns/templates/${encodeURIComponent(row.id)}`} onRowIntent={row => { void warmTemplateEditor(cache, api, row.id) }} empty={<EmptyState title={search ? 'No matching templates' : archived ? 'No archived templates' : 'No templates yet'} action={!search && !archived ? <Button variant="primary" onClick={() => setCreateOpen(true)}>Create template</Button> : undefined} />} columns={[
        {...templateColumns[0], render: row => { const about = row.subject || row.description; return <div className="campaign-row-name"><span title={row.name}>{row.name}</span>{about && <span className="muted" title={about}>{about}</span>}</div> }, cardRender: row => row.name},
        {...templateColumns[1], render: row => <StatusBadge status={row.published ? 'Published' : 'Draft'} />},
        {...templateColumns[2], render: row => row.description || row.subject || 'No subject yet'},
        {...templateColumns[3], render: row => <span className="muted campaign-activity" title={`${date(row.updatedAt)} · ${time(row.updatedAt)} UTC`}>{shortDateTime(row.updatedAt)}</span>},
        {...templateColumns[4], render: row => archived ? null : <Button size="sm" variant="secondary" title={row.published ? undefined : publishFirst} disabled={!row.published || pending !== null || unavailable} loading={pending === row.id} onClick={event => { event.stopPropagation(); void start(row) }}>Use template</Button>},
      ]} />
      {query.isPending ? <PaginationSkeleton /> : <Pagination page={query.data.page} pageSize={query.data.pageSize} total={query.data.total} nextCursor={query.data.nextCursor} count={query.data.items.length} onPageChange={page => setParams(previous => { const next = new URLSearchParams(previous); next.set('page', String(page)); return next })} />}
    </>}
    <Dialog open={createOpen} onOpenChange={setCreateOpen} title="Create template" footer={<><Button onClick={() => setCreateOpen(false)}>Cancel</Button><Button variant="primary" loading={create.isPending} disabled={!name.trim()} onClick={() => void createTemplate()}>Create</Button></>}><Field label="Name"><Input autoFocus placeholder="Monthly newsletter" value={name} onChange={event => setName(event.target.value)} onKeyDown={event => { if (event.key === 'Enter') void createTemplate() }} /></Field></Dialog>
  </div>
}

export function TemplateEditorPage() {
  const { id = '' } = useParams()
  const query = useApiDef(queries.template(id))
  if (query.isPending) return <CampaignRouteSkeleton kind="template" />
  if (query.isError) return <ErrorState error={query.error} onRetry={() => query.refetch()} />
  return <TemplateEditor key={query.data.id} initial={query.data} />
}

function TemplateEditor({ initial }: {initial: CampaignTemplate}) {
  const api = useApi()
  const cache = useQueryClient()
  const navigate = useNavigate()
  const toast = useToast()
  const phone = usePhone()
  const composer = useRef<EmailComposerRef>(null)
  const attachments = useRef<CampaignAttachmentsRef>(null)
  const [template, setTemplateState] = useState(initial)
  // The latest saved template, for a save that starts before the render after the last one (Save and leave).
  const templateRef = useRef(initial)
  const setTemplate = (value: CampaignTemplate) => { templateRef.current = value; setTemplateState(value) }
  const [draft, setDraft] = useState(initial.draft)
  const draftRef = useRef(draft)
  const [ready, setReady] = useState(false)
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const [assetBusy, setAssetBusy] = useState(false)
  const [composerBusy, setComposerBusy] = useState(false)
  const [previewOpen, setPreviewOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  // A failed save waits for the next edit (or a click on the status) instead of retrying the same request forever.
  const [error, setError] = useState('')
  const version = useRef(0)
  const savingRef = useRef(false)
  // Reply to stays as typed (commas and spaces included); the draft gets the split addresses, and autosave waits while
  // one of them isn't an address yet.
  const [replyToText, setReplyToText] = useState(() => initial.draft.replyTo.join(', '))
  const replyToValidation = replyToError(replyToText)
  const { start, pending: starting, unavailable } = useStartFromTemplate()
  const archived = Boolean(template.archivedAt)
  const refreshLists = () => cache.invalidateQueries({queryKey: ['nightmail', 'templates'], refetchType: 'none'})
  const remember = (value: CampaignTemplate) => cache.setQueryData(['nightmail', 'template', value.id], value)
  const changed = useCallback(() => { version.current++; setDirty(true); setError('') }, [])
  function change<K extends keyof CampaignTemplateDraft>(key: K, value: CampaignTemplateDraft[K]) { const next = {...draftRef.current, [key]: value}; draftRef.current = next; setDraft(next); changed() }
  useEffect(() => {
    if (!dirty || error || saving || savingRef.current || !ready || assetBusy || composerBusy || archived || !draft.name.trim() || replyToValidation) return
    const timer = window.setTimeout(() => void save(), 800)
    return () => window.clearTimeout(timer)
  }, [dirty, error, saving, ready, assetBusy, composerBusy, archived, draft.name, replyToValidation])
  // Back, the sidebar or a reload with an edit autosave hasn't sent yet asks first; Save and leave waits for a save
  // already on its way, then saves what is left.
  const leaveGuard = useLeaveGuard(dirty || saving, { what: 'this template', save: async () => {
    while (savingRef.current) await new Promise(resolve => window.setTimeout(resolve, 50))
    return (await save()) !== null
  } })
  function fail(message: string) { setError(message); toast(message, 'error') }
  async function save(): Promise<CampaignTemplate | null> {
    if (savingRef.current || !ready || archived) return null
    if (!draftRef.current.name.trim()) { fail('Name: enter a template name.'); return null }
    if (replyToError(draftRef.current.replyTo.join(', '))) { fail(`Reply to: ${replyToError(draftRef.current.replyTo.join(', '))}`); return null }
    savingRef.current = true; setSaving(true); setError('')
    const submittedVersion = version.current
    try {
      const content = await composer.current?.prepare()
      if (!content) throw new Error('The editor is still loading. Try again in a moment.')
      const submitted = templateDraft({...draftRef.current, html: content.html, attachments: draftAttachments(draftRef.current.attachments, content)})
      const updated = await api.templates.update(templateRef.current.id, templateRef.current.revision, submitted)
      remember(updated)
      await refreshLists()
      setTemplate(updated); draftRef.current = version.current === submittedVersion ? updated.draft : draftRef.current; if (version.current === submittedVersion) { setDraft(updated.draft); setDirty(false) }
      return updated
    } catch (cause) { fail(errorText(cause)); return null }
    finally { savingRef.current = false; setSaving(false) }
  }
  // Publish and Archive run one at a time per action: a second press before the first answers would send the same revision again.
  const publish = useSingleFlight('templates.publish', async () => {
    const current = dirty || error ? await save() : templateRef.current
    if (!current) return
    try { const updated = await api.templates.publish(current.id, current.revision); setTemplate(updated); remember(updated); await refreshLists(); toast('Template published', 'success') }
    catch (cause) { toast(errorText(cause), 'error') }
  }, template.id)
  const archive = useSingleFlight('templates.archive', async () => {
    try { const updated = await api.templates.archive(template.id, !archived); setTemplate(updated); remember(updated); await refreshLists(); toast(archived ? 'Template restored' : 'Template archived', 'success') }
    catch (cause) { toast(errorText(cause), 'error') }
  }, template.id)
  const published = template.publishedRevision !== null && !archived
  const upToDate = template.publishedRevision === template.revision && !dirty
  return <div className="campaign-compose-page template-compose-page">
    <PageHeader title="Edit template" backTo="/campaigns/templates" actions={<>
      {!phone && <ComposerSyncStatus state={error ? 'offline' : dirty || saving ? 'changed' : 'live'} label={error ? 'Save failed · Retry' : saving ? 'Saving…' : dirty ? 'Unsaved changes' : archived ? 'Archived' : 'Saved'} title={error || undefined} onAction={error ? () => void save() : undefined} disabled={saving} />}
      {phone ? <>
        <Button variant="primary" disabled={archived || saving || !ready || upToDate} onClick={() => void publish()}>{upToDate ? 'Published' : 'Publish'}</Button>
        <DropdownMenu trigger={<IconButton label={error ? 'More actions. Save failed' : 'More actions'} className="campaign-menu-trigger" data-state={error ? 'offline' : undefined}><MoreHorizontal size={16} /></IconButton>} items={[
          ...(error ? [{ label: 'Save failed · Retry', hint: error, disabled: saving, onSelect: () => void save() }] : []),
          { label: 'Preview', disabled: saving || dirty || !draft.html, onSelect: () => setPreviewOpen(true) },
          // Offered once there is a published version to start from (Publish is the button beside this menu).
          ...(published ? [{ label: 'Use template', disabled: starting !== null || unavailable, onSelect: () => void start({ id: template.id, name: template.published?.name ?? template.draft.name }) }] : []),
          { label: archived ? 'Restore' : 'Archive', disabled: saving, onSelect: () => void archive() },
          ...(archived ? [{ label: 'Delete', destructive: true, onSelect: () => setDeleteOpen(true) }] : []),
        ]} />
      </> : <>
        <Button variant="ghost" disabled={saving || dirty || !draft.html} onClick={() => setPreviewOpen(true)}>Preview</Button>
        {archived && <Button variant="danger" onClick={() => setDeleteOpen(true)}>Delete</Button>}
        <Button variant="ghost" disabled={saving} onClick={() => void archive()}>{archived ? 'Restore' : 'Archive'}</Button>
        <Button variant="secondary" title={published ? 'Uses the published version' : publishFirst} disabled={!published || starting !== null || unavailable} loading={starting !== null} onClick={() => void start({ id: template.id, name: template.published?.name ?? template.draft.name })}>Use template</Button>
        <Button variant="primary" title={upToDate ? undefined : 'New campaigns use the published version'} disabled={archived || saving || !ready || upToDate} onClick={() => void publish()}>{upToDate ? 'Published' : 'Publish'}</Button>
      </>}
    </>} />
    <section className="campaign-compose-workspace" aria-label="Template composer"><div className="campaign-compose-scroll"><div className="studio-notices"><Notices /></div><div className="campaign-compose-sheet">
      <div className="campaign-compose-metadata">
        <div className="campaign-compose-row"><label htmlFor="template-name">Name</label><Input id="template-name" value={draft.name} disabled={archived} aria-invalid={!draft.name.trim() || undefined} onChange={event => change('name', event.target.value)} /></div>
        <div className="campaign-compose-row"><label htmlFor="template-description">Purpose</label><Input id="template-description" placeholder="When to use it" value={draft.description} disabled={archived} onChange={event => change('description', event.target.value)} /></div>
        <div className="campaign-compose-row campaign-compose-subject"><label htmlFor="template-subject">Subject</label><Input id="template-subject" placeholder="Example subject" value={draft.subject} disabled={archived} onChange={event => change('subject', event.target.value)} /></div>
        <div className="campaign-compose-row"><label htmlFor="template-preview">Inbox preview</label><Input id="template-preview" placeholder="Shown after the subject" value={draft.previewText ?? ''} disabled={archived} onChange={event => change('previewText', event.target.value)} /></div>
        <div className="campaign-compose-row"><label htmlFor="template-from">From name</label><Input id="template-from" placeholder="Acme" value={draft.fromName ?? ''} disabled={archived} onChange={event => change('fromName', event.target.value)} /></div>
        <ReplyToRow id="template-reply" label="Reply to" value={replyToText} error={replyToValidation} disabled={archived} onChange={value => { setReplyToText(value); change('replyTo', replyToAddresses(value)) }} />
      </div>
      <ChunkFallback.Provider value={<ComposerSkeleton preview={<StaticEmailBody html={draft.html ?? ''} attachmentIds={draft.attachments} kind="templates" />} />}><EmailComposer ref={composer} personalize attachmentApi={api.templateAssets} attachmentIds={draft.attachments} initialHtml={draft.html ?? ''} disabled={archived} onReady={() => setReady(true)} onDirty={changed} onBusy={setComposerBusy} onAttach={() => attachments.current?.open()} /></ChunkFallback.Provider>
      <CampaignAttachments ref={attachments} attachmentApi={api.templateAssets} ids={draft.attachments} persisted={template.draft.attachments} body={template.draft.html ?? ''} shown={ready} onChange={ids => change('attachments', ids)} onBusy={setAssetBusy} disabled={archived || saving || composerBusy} />
    </div></div></section>
    {leaveGuard}
    {previewOpen && <TemplatePreviewDialog template={template} onOpenChange={setPreviewOpen} />}
    <ConfirmDialog open={deleteOpen} onOpenChange={setDeleteOpen} title="Delete template?" description="Campaigns already created from this template will not change." confirmLabel="Delete template" danger onConfirm={async () => { await api.templates.remove(template.id); cache.removeQueries({queryKey: ['nightmail', 'template', template.id], exact: true}); await refreshLists(); navigate('/campaigns/templates') }} />
  </div>
}

function TemplatePreviewDialog({ template, onOpenChange }: {template: CampaignTemplate; onOpenChange: (open: boolean) => void}) {
  const api = useApi()
  const preview = useApiQuery(['template-preview', template.id, template.revision], (client, signal) => client.templates.preview(template.id, false, signal))
  return <Dialog open onOpenChange={onOpenChange} title="Template preview" className="template-preview-dialog">
    {preview.isError ? <ErrorState error={preview.error} onRetry={() => preview.refetch()} /> : preview.isPending ? <div className="stack"><ComposerSkeleton /></div> : <EmailPreview html={preview.data.html} attachmentIds={template.draft.attachments} attachmentApi={api.templateAssets} respectStyles />}
  </Dialog>
}
