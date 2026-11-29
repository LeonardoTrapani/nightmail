import { Fragment, useEffect, useRef, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { useApiMutation, useApiDef, useApiQuery, useRegion, useWorkspaceAccess } from '../../data/context'
import { invalidate } from '../../data/invalidation'
import { queries } from '../../data/queries'
import type { Contact, ContactInput, ContactTopic, ConsentInput } from '../../data/types'
import { SearchField, Alert, Button, Checkbox, ConfirmDialog, ControlSkeleton, DataTable, Dialog, EmptyState, ErrorState, Field, Input, LoadingRegion, PageHeader, Pagination, PaginationSkeleton, SectionHeader, Select, SkeletonText, StatusBadge, Switch, fieldError, MutationError, useToast } from '../../components/ui'
import { activityColumns, AudienceRouteSkeleton, consentColumns } from './skeletons'
import { ContactStatus, ContactTable, date, ListPicker, nameTitle, noUnknown, riskLabels, riskSkipped, statusOptions, suppressionText, useAllowRisk, useAudienceLists } from './shared'
import { ImportContactsDialog } from './import'
import { BulkSubscribeDialog } from './bulk'
import { AudienceHeader } from './header'
import { useAdaptivePageSize, useCursorPagination, useDebounced, useSearchDraft } from '../../lib/pagination'
import { PrivateAddress } from '../../components/PrivateAddress'
import { AddressText } from '../../components/AddressText'

// Search, consent status, list and page live in the URL (q, status, list, page), so Back from a contact, a reload or a
// shared link shows the same contacts. Each change replaces the entry: Back leaves the page instead of undoing typing.
export function ContactsPage() {
  const { pageSize, tableRef } = useAdaptivePageSize(5, 100, 'contacts')
  const [params, setParams] = useSearchParams()
  const search = params.get('q') ?? '', status = statusOptions.some(option => option.value === params.get('status')) ? params.get('status')! : '', listId = params.get('list') ?? ''
  const page = Math.max(1, Number.parseInt(params.get('page') ?? '1', 10) || 1)
  const update = (changes: Record<string, string | number>) => setParams(current => { const next = new URLSearchParams(current); for (const [key, value] of Object.entries(changes)) { if (value === '' || (key === 'page' && value === 1)) next.delete(key); else next.set(key, String(value)) } return next }, { replace: true })
  const [draft, type] = useSearchDraft(search, value => update({ q: value, page: 1 }))
  const [add, setAdd] = useState(false)
  const [importing, setImporting] = useState(false)
  const [bulk, setBulk] = useState(false)
  // A new fitted page size starts over at page 1; the size the page opened with keeps the page from the URL.
  const fitted = useRef(pageSize)
  useEffect(() => { if (fitted.current !== pageSize) { fitted.current = pageSize; update({ page: 1 }) } }, [pageSize])
  const lists = useAudienceLists()
  // Risky contacts have columns of their own: switching to or from them shows the table's skeleton, not the other rows.
  const query = useApiDef(queries.contacts({ page, pageSize, search, status, listId }), { keepPrevious: previous => ((previous[1] as { status?: string } | undefined)?.status === 'risky') === (status === 'risky') })
  // Pages are cursor-based: a page this session never reached (a reload on page 3) opens on the page the API returned.
  const served = query.isPlaceholderData ? undefined : query.data?.page
  useEffect(() => { if (served !== undefined && served !== page) update({ page: served }) }, [served, page])
  const filtered = Boolean(search || status || listId)
  return <div className="audience-page">
    <AudienceHeader actions={<><Button onClick={() => setImporting(true)}>Import contacts</Button><Button variant="primary" onClick={() => setAdd(true)}>Add contact</Button></>} />
    <div className="data-toolbar"><div className="cluster"><SearchField className="search-box--list" aria-label="Search contacts" placeholder="Search email or name" value={draft} onChange={event => type(event.target.value)} /><Select className="audience-status-filter" aria-label="Filter by status" value={status} onValueChange={value => update({ status: value, page: 1 })} options={[{ value: '', label: 'All contacts' }, ...statusOptions]} /><ListPicker className="audience-list-filter" label="Filter by list" emptyLabel="All lists" value={listId} onChange={value => update({ list: value, page: 1 })} /></div>{status === 'unknown' && <Button onClick={() => setBulk(true)}>Mark as subscribed…</Button>}</div>
    {query.isError ? <><ErrorState error={query.error} onRetry={() => query.refetch()} /><Pagination page={page} pageSize={pageSize} onPageChange={next => update({ page: next })} /></> : <><ContactTable tableRef={tableRef} contacts={query.data?.items || []} status={status} lists={lists.data} listsLoading={lists.isPending} loading={query.isPending} minRows={pageSize} empty={filtered ? <EmptyState title={status === 'unknown' && !search ? noUnknown : status === 'risky' && !search && !listId ? 'No risky contacts' : 'No matching contacts'} action={<Button onClick={() => update({ q: '', status: '', list: '', page: 1 })}>Clear filters</Button>} /> : <EmptyState title="No contacts yet" action={<Button onClick={() => setImporting(true)}>Import contacts</Button>} />} />{query.isPending ? <PaginationSkeleton /> : <Pagination page={page} pageSize={pageSize} total={query.data.total} nextCursor={query.data.nextCursor} onPageChange={next => update({ page: next })} />}</>}
    {add && <ContactEditor onClose={() => setAdd(false)} />}
    {importing && <ImportContactsDialog listId={listId} onClose={() => setImporting(false)} />}
    {bulk && <BulkSubscribeDialog listId={listId || undefined} searchIgnored={Boolean(search)} onClose={() => setBulk(false)} />}
  </div>
}

function ContactEditor({ contact, onClose }: { contact?: Contact; onClose: () => void }) {
  const { canAdminister } = useWorkspaceAccess()
  const [input, setInput] = useState<ContactInput>(() => contact ? { id: contact.id, email: contact.email, name: contact.name, country: contact.country, status: contact.status, listIds: [...contact.listIds] } : { email: '', name: '', country: '', status: 'unsubscribed', listIds: [] })
  const [listSearch, setListSearch] = useState('')
  const [listCursor, setListCursor] = useState<string | undefined>()
  const lists = useAudienceLists(useDebounced(listSearch.trim()), listCursor, canAdminister)
  const listsChanged = (value: ContactInput) => canAdminister && (!contact ? value.listIds.length > 0 : value.listIds.length !== contact.listIds.length || value.listIds.some(id => !contact.listIds.includes(id)))
  const save = useApiMutation((api, value: ContactInput) => api.contacts.save(value), contact ? 'Contact updated' : 'Contact added', false, (_saved, value) => listsChanged(value) ? invalidate.contactMembership : invalidate.contactProfile)
  async function submit() {
    try { await save.mutateAsync({ ...input, status: contact ? contact.status : 'unknown', listIds: canAdminister ? input.listIds : (contact?.listIds ?? []) }); onClose() } catch { /* Shown inline. */ }
  }
  return <Dialog open onOpenChange={open => { if (!open && !save.isPending) onClose() }} title={contact ? 'Edit contact' : 'Add contact'} footer={<><Button onClick={onClose} disabled={save.isPending}>Cancel</Button><Button variant="primary" type="submit" form="contact-editor" loading={save.isPending} disabled={canAdminister && (lists.isPending || lists.isError)}>{contact ? 'Save changes' : 'Add contact'}</Button></>}>
    <form id="contact-editor" className="stack" onSubmit={event => { event.preventDefault(); void submit() }}>
      <MutationError error={save.error} />
      {!contact && <Field label="Email" htmlFor="contact-email" error={fieldError(save.error, 'email')}><Input id="contact-email" type="email" required value={input.email} onChange={event => setInput({ ...input, email: event.target.value })} /></Field>}
      <div className="form-grid"><Field label="Full name" htmlFor="contact-name" error={fieldError(save.error, 'name')}><Input id="contact-name" value={input.name} onChange={event => setInput({ ...input, name: event.target.value })} /></Field><Field label="Country" htmlFor="contact-country" error={fieldError(save.error, 'country')}><Input id="contact-country" maxLength={2} placeholder="US" autoCapitalize="characters" value={input.country} onChange={event => setInput({ ...input, country: event.target.value.trim().toUpperCase() })} /></Field></div>
      {canAdminister && <>
        <Field label="Find lists" htmlFor="contact-list-search"><SearchField id="contact-list-search" className="audience-list-search" value={listSearch} onChange={event => {setListSearch(event.target.value); setListCursor(undefined)}} /></Field>
        <Field label="Lists" error={fieldError(save.error, 'listIds')}><div className="stack">{lists.isPending ? <LoadingRegion label="Loading lists"><ControlSkeleton /></LoadingRegion> : lists.isError ? <ErrorState error={lists.error} onRetry={() => lists.refetch()} /> : lists.data.length ? lists.data.map(list => <Checkbox key={list.id} checked={input.listIds.includes(list.id)} onCheckedChange={checked => setInput({ ...input, listIds: checked ? [...input.listIds, list.id] : input.listIds.filter(id => id !== list.id) })} label={list.name} />) : <span className="muted">No matching lists.</span>}</div></Field>
        {(listCursor || lists.data?.nextCursor) && <div className="cluster"><Button disabled={save.isPending || lists.isFetching || !listCursor} onClick={() => setListCursor(undefined)}>First matching lists</Button><Button disabled={save.isPending || lists.isFetching || !lists.data?.nextCursor} onClick={() => setListCursor(lists.data?.nextCursor ?? undefined)}>Next matching lists</Button></div>}
      </>}
      {!contact && <Alert tone="info">New contacts start with Unknown consent: campaigns skip them until marked subscribed.</Alert>}
      {contact?.status === 'suppressed' && <Alert tone="warning">Suppressed: {suppressionText(contact.suppressionReason) ?? 'Delivery blocked.'}</Alert>}
    </form>
  </Dialog>
}

// Imported and API-set properties (plan, say), which segments match on, after the fields every contact has.
// Country is a property too, already shown above as its own row. Names and values are free text: addresses in them are
// masked like any other (AddressText).
const customProperties = (contact: Contact) => Object.entries(contact.properties ?? {}).filter(([key, value]) => key !== 'country' && value !== null && value !== '').map(([key, value]): [string, string] => [key, String(value)])
export function ContactDetailPage() {
  const { id = '' } = useParams()
  const query = useApiQuery(['contacts', id], (api, signal) => api.contacts.get(id, signal))
  return query.isPending ? <AudienceRouteSkeleton kind="contact" /> : query.isError ? <><PageHeader title="Contact" backTo="/audience" /><ErrorState error={query.error} onRetry={() => query.refetch()} /></> : <ContactDetails key={id} contact={query.data} />
}
const consentSources: Record<string, string> = { dashboard: 'Dashboard', api: 'API', mcp: 'MCP', 'agent-token': 'Agent token', import: 'CSV import', audienceql: 'Bulk update', 'footer-confirm': 'Unsubscribe link', 'rfc8058-post': 'One-click unsubscribe', 'ses-subscription': 'SES unsubscribe', preferences: 'Preference page' }
const consentAction = (status: Contact['status']) => status === 'subscribed' ? 'Unsubscribe' : status === 'unsubscribed' ? 'Resubscribe' : 'Subscribe'
function ContactDetails({ contact }: { contact: Contact }) {
  const { regionId } = useRegion()
  const [edit, setEdit] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const lists = useAudienceLists()
  const initialConsent = (): ConsentInput => ({ status: contact.status === 'subscribed' ? 'unsubscribed' : 'subscribed', confirmResubscribe: false, evidence: '' })
  const [consentInput, setConsentInput] = useState<ConsentInput>(initialConsent)
  const status = useApiMutation((api, input: ConsentInput) => api.consent(contact.id, { ...input, evidence: input.evidence?.trim() || undefined }), undefined, false, invalidate.contactConsent, contact.id)
  const toast = useToast()
  const allow = useAllowRisk(), { canAdminister } = useWorkspaceAccess()
  // Matching emails waits for the first page of consent history, so the history's height is known before anything sits below it.
  const history = useApiQuery(['consent-history', contact.id, undefined], api => api.consentHistory(contact.id))
  useApiQuery(['emails', 'contact-activity', { search: contact.email, page: 1, pageSize: 5, regionId }], (api, signal) => api.emails.list({ search: contact.email, page: 1, pageSize: 5, regionId }, signal))
  async function changeStatus() {
    try { await status.mutateAsync(consentInput); toast(`${nameTitle(contact.name) ?? 'Contact'} ${consentInput.status}`, 'success'); setConfirm(false) } catch { /* Shown in the consent dialog. */ }
  }
  const subscribing = consentInput.status === 'subscribed'
  const verb = !subscribing ? 'Unsubscribe' : contact.status === 'unsubscribed' ? 'Resubscribe' : 'Subscribe'
  return <div className="audience-page">
    <PageHeader title={contact.name ? <AddressText text={contact.name} /> : <PrivateAddress value={contact.email} />} backTo="/audience" actions={<><Button disabled={contact.status === 'suppressed' || status.isPending} title={contact.status === 'suppressed' ? 'Consent can’t change while the address is suppressed.' : undefined} onClick={() => { status.reset(); setConsentInput(initialConsent()); setConfirm(true) }}>{consentAction(contact.status)}</Button>{canAdminister && contact.risk && <Button loading={allow.pending} title={contact.risk.allowed ? 'Campaigns skip this address again.' : 'Campaigns and marketing sends reach this address.'} onClick={() => void allow.run(contact.id, !contact.risk!.allowed)}>{contact.risk.allowed ? 'Skip again' : 'Send anyway'}</Button>}<Button variant="primary" onClick={() => setEdit(true)}>Edit contact</Button></>} />
    {/* Consent is the badge here (and the suppression reason when there is one), not a second Status row below. */}
    <div className="audience-summary cluster">{contact.name && <PrivateAddress value={contact.email} />}<ContactStatus contact={contact} />{contact.suppressionReason && <span>{suppressionText(contact.suppressionReason)}</span>}{contact.risk && <RiskNote risk={contact.risk} skipped={riskSkipped(contact)} />}</div>
    <div className="section audience-properties"><section><SectionHeader title="Properties" /><dl className="ui-facts">{contact.country && <><dt>Country</dt><dd>{contact.country}</dd></>}<dt>Added</dt><dd>{date(contact.createdAt)}</dd><dt>Last opened</dt><dd>{date(contact.lastOpenedAt)}</dd>{customProperties(contact).map(([key, value]) => <Fragment key={key}><dt>{key === 'plan' ? 'Plan' : <AddressText text={key} />}</dt><dd><AddressText text={value} /></dd></Fragment>)}</dl></section></div>
    <section className="section"><SectionHeader title="Lists" />{lists.isPending ? <LoadingRegion label="Loading list memberships"><SkeletonText width={170} /></LoadingRegion> : lists.isError ? <ErrorState error={lists.error} onRetry={() => lists.refetch()} /> : <div className="cluster audience-links">{contact.listIds.length ? contact.listIds.map(id => <Link key={id} to={`/audience/lists/${id}`}>{lists.data.find(list => list.id === id)?.name || 'Unnamed list'}</Link>) : <span className="muted">Not on any lists.</span>}</div>}</section>
    {contact.topics?.length ? <ContactTopics contact={contact} /> : null}
    <ConsentHistory id={contact.id} topics={contact.topics ?? []} />
    {!history.isPending && <ContactActivity key={`${contact.email}:${regionId}`} email={contact.email} />}
    {edit && <ContactEditor contact={contact} onClose={() => setEdit(false)} />}
    <Dialog open={confirm} onOpenChange={open => { if (!status.isPending) setConfirm(open) }} title={`${verb} ${nameTitle(contact.name) ?? 'this contact'}?`} description={subscribing ? 'Records that they agreed to marketing email.' : 'Transactional email still sends.'} footer={<><Button onClick={() => setConfirm(false)} disabled={status.isPending}>Cancel</Button><Button variant="primary" type="submit" form="contact-consent" loading={status.isPending}>{verb}</Button></>}><form id="contact-consent" className="stack" onSubmit={event => { event.preventDefault(); void changeStatus() }}>
      {contact.status === 'unknown' && <Field label="Status" htmlFor="consent-status"><Select id="consent-status" value={consentInput.status} onValueChange={value => setConsentInput({ ...consentInput, status: value as ConsentInput['status'] })} options={[{ value: 'subscribed', label: 'Subscribed' }, { value: 'unsubscribed', label: 'Unsubscribed' }]} /></Field>}
      <Field label={subscribing ? 'How did they agree?' : 'How did they opt out?'} htmlFor="consent-evidence" error={fieldError(status.error, 'evidence')}><Input id="consent-evidence" maxLength={2000} placeholder={subscribing ? 'Asked by email, Nov 3' : 'Asked by phone to stop'} value={consentInput.evidence ?? ''} onChange={event => setConsentInput({ ...consentInput, evidence: event.target.value })} /></Field>
      {contact.status === 'unsubscribed' && subscribing && <Checkbox checked={consentInput.confirmResubscribe ?? false} onCheckedChange={checked => setConsentInput({ ...consentInput, confirmResubscribe: checked })} label="They opted out before and have subscribed again." />}
      <MutationError error={status.error} />
    </form></Dialog>
  </div>
}
// Why the address was flagged, and for a mistyped provider the address it most likely meant. Allowed, it is a quiet note.
function RiskNote({ risk, skipped }: { risk: NonNullable<Contact['risk']>; skipped: boolean }) {
  return <span className={skipped ? undefined : 'muted'}>{riskLabels[risk.reason]}{risk.suggestion && <> · Did you mean <PrivateAddress value={risk.suggestion} />?</>}{!skipped && ' · sent anyway'}</span>
}
function ContactActivity({ email }: { email: string }) {
  const { regionId } = useRegion()
  const { multiTenant } = useWorkspaceAccess()
  const [page, setPage] = useState(1)
  const params = { search: email, page, pageSize: 5, regionId }
  const query = useApiQuery(['emails', 'contact-activity', params], (api, signal) => api.emails.list(params, signal))
  return <section className="section"><SectionHeader title={multiTenant ? 'Emails' : `Emails in ${regionId}`} />{query.isError ? <ErrorState error={query.error} onRetry={() => query.refetch()} /> : <><DataTable rows={query.data?.items || []} loading={query.isPending} skeletonRows={5} minRows={5} rowKey={row => row.id} empty={<EmptyState title="No email activity" />} columns={[{ ...activityColumns[0], render: row => <Link className="audience-cell-text" title={row.subject} to={`/logs/${row.id}`}>{row.subject}</Link> }, { ...activityColumns[1], render: row => <StatusBadge status={row.status} /> }, { ...activityColumns[2], render: row => date(row.sentAt) }]} />{query.isPending ? <PaginationSkeleton /> : <Pagination page={page} pageSize={5} total={query.data.total} nextCursor={query.data.nextCursor} onPageChange={setPage} />}</>}</section>
}

// Each topic and whether its mail reaches the contact, with a switch. Turning one back on after they opted out of it needs
// the same confirmation as resubscribing; while they're unsubscribed from everything no topic reaches them.
const topicState = (topic: ContactTopic) => topic.chosen ? topic.subscribed ? 'Opted in' : 'Opted out' : topic.subscribed ? 'Gets it by default' : 'Not opted in'
function ContactTopics({ contact }: { contact: Contact }) {
  const [asking, setAsking] = useState<ContactTopic | null>(null)
  const change = useApiMutation((api, input: ConsentInput) => api.consent(contact.id, input), undefined, false, invalidate.contactConsent, contact.id)
  const set = (topic: ContactTopic, on: boolean, confirmResubscribe = false) => change.mutateAsync({ status: on ? 'subscribed' : 'unsubscribed', topicId: topic.topicId, confirmResubscribe })
  const blocked = contact.status !== 'subscribed'
  return <section className="section"><SectionHeader title="Topics" />
    {blocked && <p className="muted">{contact.status === 'suppressed' ? 'Suppressed: no email reaches this address.' : contact.status === 'unsubscribed' ? 'Unsubscribed from all marketing, so no topic reaches them.' : 'No topic reaches them until they subscribe to marketing.'}</p>}
    <MutationError error={asking ? null : change.error} />
    <ul className="audience-topics-list">{contact.topics!.map(topic => <li key={topic.topicId}><Switch checked={topic.subscribed} disabled={change.isPending} label={<>{topic.name} <span className="muted">· {topicState(topic)}</span></>}
      onCheckedChange={on => { change.reset(); if (on && topic.chosen) setAsking(topic); else void set(topic, on).catch(() => {}) }} /></li>)}</ul>
    <ConfirmDialog open={!!asking} onOpenChange={open => { if (!open) setAsking(null) }} title={`Turn ${asking?.name ?? 'this topic'} back on?`} description="They opted out of it before. Turn it back on only if they asked for it again." confirmLabel="They asked again" pending={change.isPending} onConfirm={async () => { await set(asking!, true, true); setAsking(null) }} />
  </section>
}

function ConsentHistory({ id, topics }: { id: string; topics: ContactTopic[] }) {
  const pagination = useCursorPagination(), cursor = pagination.cursor
  const query = useApiQuery(['consent-history', id, cursor], api => api.consentHistory(id, cursor))
  return <section className="section"><SectionHeader title="Consent history" />{query.isError ? <ErrorState error={query.error} onRetry={() => query.refetch()} /> : <><DataTable loading={query.isPending} skeletonRows={1} rows={query.data?.items ?? []} rowKey={row => row.id} empty={<EmptyState title="No consent recorded yet" />} columns={[{ ...consentColumns[0], render: row => { const status = row.status === 'subscribed' ? 'Subscribed' : 'Unsubscribed', topic = row.topicId ? topics.find(item => item.topicId === row.topicId)?.name ?? 'a topic' : null; return topic ? <span className="audience-cell-text" title={`${status} · ${topic}`}>{status} · {topic}</span> : status } }, { ...consentColumns[1], render: row => consentSources[row.source] ?? row.source, cardRender: row => { const source = consentSources[row.source] ?? row.source; return row.policyVersion ? `${source} · Policy ${row.policyVersion}` : source } }, { ...consentColumns[2], render: row => row.evidence ? <span className="audience-cell-text" title={row.evidence}>{row.evidence}</span> : '—', cardRender: row => row.evidence || null }, { ...consentColumns[3], render: row => row.policyVersion || '—' }, { ...consentColumns[4], render: row => date(row.occurredAt) }]} />{query.data && <Pagination page={pagination.page} pageSize={20} nextCursor={query.data.nextCursor} onPageChange={next => pagination.onPageChange(next, query.data?.nextCursor)} />}</>}</section>
}
