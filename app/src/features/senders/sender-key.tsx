import { useState, type FormEvent, type RefObject } from 'react'
import { Button, Dialog, Field, Input, MutationError, SecretDialog, fieldError } from '../../components/ui'
import { useApiMutation } from '../../data/context'
import { invalidate } from '../../data/invalidation'
import type { Sender } from '../../data/senders'
import type { ApiKeyInput } from '../../data/types'

/** The secret and the sender it was made for, which is kept: the page may clear its sender once the key is made. */
type CreatedSenderKey = { secret: string; name: string }

/** A key made for one sender: it only sends, as that sender and from its domains. Like every key's, its secret shows
 *  once. */
export function SenderKeyDialog({ sender, onClose, returnFocus }: { sender: Sender | null; onClose: () => void; returnFocus?: RefObject<HTMLElement | null> }) {
  const [created, setCreated] = useState<CreatedSenderKey | null>(null)
  return <>
    {sender && !created && <SenderKeyForm sender={sender} onClose={onClose} onCreated={setCreated} returnFocus={returnFocus} />}
    <SecretDialog secret={created?.secret ?? null} title="Key created" description={created ? `Shown once. Copy it now. It only sends, as ${created.name}.` : undefined}
      onClose={() => { setCreated(null); onClose() }} />
  </>
}

/** Step one, the key's name. It closes with its dialog, so a sender's next key starts on an empty field. */
function SenderKeyForm({ sender, onClose, onCreated, returnFocus }: { sender: Sender; onClose: () => void; onCreated: (created: CreatedSenderKey) => void; returnFocus?: RefObject<HTMLElement | null> }) {
  const [name, setName] = useState('')
  const [empty, setEmpty] = useState(false)
  const create = useApiMutation((api, input: ApiKeyInput) => api.keys.create(input), undefined, false, invalidate.apiKeys)
  const pending = create.isPending
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!name.trim()) { setEmpty(true); document.getElementById('sender-key-name')?.focus(); return }
    try {
      const result = await create.mutateAsync({ name: name.trim(), permissions: ['send'], senderId: sender.id })
      onCreated({ secret: result.secret, name: sender.name })
    } catch { /* Shown in the form. */ }
  }
  return <Dialog open onOpenChange={next => { if (!next && !pending) onClose() }} title={`Create key for ${sender.name}`} description="It only sends, as this sender and from its domains." returnFocus={returnFocus}
    footer={<><Button disabled={pending} onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="sender-key" loading={pending}>Create key</Button></>}>
    <form id="sender-key" className="stack" onSubmit={submit} noValidate>
      <MutationError error={create.error} />
      <Field label="Name" htmlFor="sender-key-name" error={empty ? 'Enter a name for this key, such as Order notifications.' : fieldError(create.error, 'name')}><Input id="sender-key-name" value={name} onChange={event => { setName(event.target.value); setEmpty(false) }} autoFocus required disabled={pending} autoComplete="off" /></Field>
    </form>
  </Dialog>
}
