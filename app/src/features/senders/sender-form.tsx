import { useEffect, useState, type FormEvent, type RefObject } from 'react'
import { Link } from 'react-router'
import { Button, Checkbox, Dialog, Field, Input, MutationError, fieldError } from '../../components/ui'
import { useApiMutation } from '../../data/context'
import { sendersApi, sendersChanged, type Sender, type SenderChange, type SenderInput } from '../../data/senders'
import { useDomainOptions } from '../settings/create-key'
import '../settings/settings.css'
import '../settings/api-keys.css'

const nameMax = 100
const referenceMax = 200
const limitMax = 100_000_000
const wholeNumber = 'Enter a whole number, 0 or more.'
type Draft = { name: string; dailyLimit: string; clientReference: string; domains: string[] }
// A sender as the form holds it: empty for a new one, the sender's own values when editing.
const draftOf = (sender: Sender | null): Draft => ({ name: sender?.name ?? '', dailyLimit: sender?.dailyLimit == null ? '' : String(sender.dailyLimit), clientReference: sender?.clientReference ?? '', domains: sender?.domains ?? [] })
function validate(draft: Draft) {
  const errors: Record<string, string> = {}
  if (!draft.name.trim()) errors.name = 'Enter a name for this sender.'
  const limit = draft.dailyLimit.trim(), value = Number(limit)
  if (!limit || !Number.isInteger(value) || value < 0 || value > limitMax) errors.dailyLimit = wholeNumber
  return errors
}
const sortedDomains = (domains: string[]) => [...new Set(domains)].sort()
const sameDomains = (a: string[], b: string[]) => a.length === b.length && a.every(domain => b.includes(domain))
// The workspace's sending domains, a page of 10 at a time: Load more reaches the rest. A sender's own domains stay listed
// even while the page that holds them is not loaded.
const domainNames = (query: ReturnType<typeof useDomainOptions>, chosen: string[]) => [...new Set([...(query.data?.pages.flatMap(page => page.items) ?? []).map(domain => domain.name.toLowerCase()), ...chosen])].sort()

/** The workspace's domains, one checkbox each: Create key's domain fieldset without the All domains choice. */
function SenderDomains({ query, chosen, onToggle, disabled, error, onLeave }: { query: ReturnType<typeof useDomainOptions>; chosen: string[]; onToggle: (domain: string, checked: boolean) => void; disabled: boolean; error?: string; onLeave: () => void }) {
  const domains = domainNames(query, chosen)
  return <fieldset className="settings-key-domains" disabled={disabled} aria-describedby={error ? 'sender-domains-error' : undefined}>
    <legend className="ui-field__label">Domains it sends from</legend>
    <p className="ui-field__hint">Mail from a domain assigned to a sender can only be sent as that sender.</p>
    <div className="settings-key-domain-options">
      {query.isPending ? <p className="muted" role="status">Loading domains…</p> : domains.length === 0 && !query.isError ? <Link className="keys-form-note" to="/domains" onClick={onLeave}>Add a domain</Link> : domains.map(domain => <Checkbox key={domain} label={domain} checked={chosen.includes(domain)} onCheckedChange={checked => onToggle(domain, checked)} disabled={disabled} />)}
    </div>
    {query.isError && <div className="stack"><MutationError error={query.error} /><Button onClick={() => { void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch()) }}>Retry loading domains</Button></div>}
    {query.hasNextPage && !query.isError && <Button variant="ghost" loading={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Load more domains</Button>}
    {error && <p id="sender-domains-error" className="ui-field__error" role="alert">{error}</p>}
  </fieldset>
}

/** Create or edit a sender: its name, daily limit, reference and the domains it sends from. An edit sends only what
 *  changed, so a change saved elsewhere isn't undone. */
export function SenderDialog({ open, onOpenChange, sender, returnFocus }: { open: boolean; onOpenChange: (open: boolean) => void; sender: Sender | null; returnFocus?: RefObject<HTMLElement | null> }) {
  const create = useApiMutation((api, input: SenderInput) => sendersApi.create(input), 'Sender created', false, sendersChanged)
  const update = useApiMutation((api, change: SenderChange) => sendersApi.update(sender!.id, change), 'Sender saved', false, sendersChanged, sender?.id)
  const domains = useDomainOptions(open)
  const [draft, setDraft] = useState<Draft>(() => draftOf(sender))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const pending = create.isPending || update.isPending
  const error = sender ? update.error : create.error
  useEffect(() => {
    if (!open) return
    create.reset()
    update.reset()
    setDraft(draftOf(sender))
    setErrors({})
  }, [open]) // eslint-disable-line react-hooks/exhaustive-deps
  const set = <K extends keyof Draft>(field: K, value: Draft[K]) => setDraft(current => ({ ...current, [field]: value }))
  const toggleDomain = (domain: string, checked: boolean) => setDraft(current => ({ ...current, domains: checked ? [...new Set([...current.domains, domain])] : current.domains.filter(item => item !== domain) }))
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (pending) return
    const nextErrors = validate(draft)
    setErrors(nextErrors)
    if (Object.keys(nextErrors).length) return
    const name = draft.name.trim(), clientReference = draft.clientReference.trim(), dailyLimit = Number(draft.dailyLimit.trim()), chosen = sortedDomains(draft.domains)
    try {
      if (!sender) await create.mutateAsync({ name, dailyLimit, ...(clientReference ? { clientReference } : {}), domains: chosen })
      else {
        const change: SenderChange = {}
        if (name !== sender.name) change.name = name
        if (dailyLimit !== sender.dailyLimit) change.dailyLimit = dailyLimit
        if (clientReference !== (sender.clientReference ?? '')) change.clientReference = clientReference || null
        if (!sameDomains(chosen, sender.domains)) change.domains = chosen
        if (!Object.keys(change).length) { onOpenChange(false); return }
        await update.mutateAsync(change)
      }
      onOpenChange(false)
    } catch { /* Shown inline. */ }
  }
  // A field's error shows beside it; only an error that names no field of this form shows above it.
  const formError = error && !['name', 'dailyLimit', 'clientReference', 'domains'].some(field => fieldError(error, field)) ? error : null
  return <Dialog open={open} onOpenChange={next => { if (!pending) onOpenChange(next) }} title={sender ? 'Edit sender' : 'Create sender'} returnFocus={returnFocus}
    footer={<><Button disabled={pending} onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" type="submit" form="sender-form" loading={pending}>{sender ? 'Save changes' : 'Create sender'}</Button></>}>
    <form id="sender-form" className="stack" onSubmit={submit} noValidate>
      <MutationError error={formError} />
      <Field label="Name" htmlFor="sender-name" error={errors.name || fieldError(error, 'name')}><Input id="sender-name" value={draft.name} maxLength={nameMax} required disabled={pending} onChange={event => set('name', event.target.value)} /></Field>
      <Field label="Daily limit" htmlFor="sender-limit" hint="Recipients it may send to in any rolling 24 hours." error={errors.dailyLimit || fieldError(error, 'dailyLimit')}><Input id="sender-limit" type="number" inputMode="numeric" min={0} step={1} value={draft.dailyLimit} disabled={pending} onChange={event => set('dailyLimit', event.target.value)} /></Field>
      <Field label="Reference" htmlFor="sender-reference" hint="Optional. Your own ID for it." error={fieldError(error, 'clientReference')}><Input id="sender-reference" value={draft.clientReference} maxLength={referenceMax} disabled={pending} onChange={event => set('clientReference', event.target.value)} /></Field>
      <SenderDomains query={domains} chosen={draft.domains} onToggle={toggleDomain} disabled={pending} error={fieldError(error, 'domains')} onLeave={() => onOpenChange(false)} />
    </form>
  </Dialog>
}
