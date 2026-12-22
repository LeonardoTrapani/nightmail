import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import * as DropdownPrimitive from '@radix-ui/react-dropdown-menu'
import { useQueryClient } from '@tanstack/react-query'
import { Check, ChevronDown, LogOut, MessageCircleQuestionMark, Plus, UserPlus } from 'lucide-react'
import { sectionPath, useApiMutation, useSession } from '../data/context'
import { isAbortError } from '../data/live'
import { accountApi, accountsKey, initials, useAccounts, withOwnAccount, workspaceMark, type ConnectedAccount } from '../data/accounts'
import { useMembershipCache, workspaceApi } from '../data/workspaces'
import { usePhone } from '../lib/media'
import { PrivateAddress } from './PrivateAddress'
import { Button, Dialog, Field, Input, Sheet, useToast, fieldError, MutationError } from './ui'
import { errorText } from '../data/types'

// The account and workspace switcher: each connected account's address over its workspaces (one radio list), then a
// separator, New workspace…, Add account and Sign out. Picking a workspace of another account switches account and
// workspace together. Multi-tenant only. Onboarding has no shell, so it passes `help` and has Help here too.
type WorkspaceChoice = { value: string; name: string; checked: boolean; onSelect: () => void }
type ActionEntry = { key: string; label: ReactNode; icon: ReactNode; destructive?: boolean; onSelect: () => void }
export function AccountAvatar({ name, email, size = 'md', kind = 'account' }: { name: string | null | undefined; email?: string | null; size?: 'sm' | 'md'; kind?: 'account' | 'workspace' }) {
  const letters = kind === 'workspace'
    ? workspaceMark(name, email)
    : initials(name, email)
  return <span className={`account-avatar account-avatar--${size}`} aria-hidden="true">{letters}</span>
}
export function AccountLabel({ account }: { account: Pick<ConnectedAccount, 'name' | 'email'> }) {
  return account.email
    ? <PrivateAddress className="account-menu__email" value={account.email} />
    : <span className="account-menu__name">{account.name || 'Account'}</span>
}
export function AccountSwitcher({ help }: { help?: (() => void) | null } = {}) {
  const session = useSession()
  const toast = useToast()
  const phone = usePhone()
  const client = useQueryClient()
  const memberships = useMembershipCache()
  const identity = session?.identity
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [creating, setCreating] = useState(false)
  const triggerRef = useRef<HTMLButtonElement>(null)
  // Help leaves focus to the chat it opens: the menu doesn't hand it back to its trigger as it closes.
  const helping = useRef(false)
  const list = useAccounts(open)
  // The menu itself takes focus when it opens, and an address reveals while focus is on anything that holds it: focus
  // the current workspace (or the first action, where there is none) instead, so an account's address stays masked until
  // it is pointed at.
  useEffect(() => {
    if (!open || phone) return
    const frame = requestAnimationFrame(() => {
      const menu = document.querySelector<HTMLElement>('.account-menu')
      const first = menu?.querySelector<HTMLElement>('[role="menuitemradio"][data-state="checked"]') ?? menu?.querySelector<HTMLElement>('[role="menuitem"]')
      first?.focus({ preventScroll: true })
    })
    return () => cancelAnimationFrame(frame)
  }, [open, phone])
  const load = () => client.fetchQuery({ queryKey: accountsKey, queryFn: ({ signal }) => accountApi.list(signal), staleTime: 30_000 })
  const intent = () => { void load().catch(() => {}) }
  // The phone's sheet is anchored to the bottom of the screen and would grow upwards when the list arrived, so it opens
  // with the list already there (it is usually warm from the touch that started the tap).
  async function openSheet() {
    if (busy) return
    setBusy(true)
    try { await load() } catch { /* The sheet still opens with this tab's account. */ } finally { setBusy(false) }
    setOpen(true)
  }
  if (!identity) return null
  const self: ConnectedAccount = { id: identity.id, name: identity.name ?? '', email: identity.email, workspaces: identity.workspaces ?? [] }
  const accounts = withOwnAccount(self, list.data)
  const limit = list.data?.limit ?? 5
  const workspace = self.workspaces.find(item => item.id === identity.workspaceId)
  async function run(action: () => Promise<void> | void, failure: string) {
    setOpen(false); setBusy(true)
    try { await action() } catch (error) { if (isAbortError(error)) return; toast(errorText(error, failure), 'error'); void memberships.refresh() } finally { setBusy(false) }
  }
  const oneWorkspace = identity.canCreateWorkspace === false
  const multiAccount = accounts.length > 1
  const currentWorkspace = `${self.id}:${identity.workspaceId ?? ''}`
  // A signed-in account with no workspace yet still has a row (its own name, under its label), so it can be switched to
  // as it could when accounts were rows: it lands where such an account always has (onboarding). Alone, with nothing
  // to switch between, it is only its label.
  const workspaceGroups = accounts.map(account => {
    const active = account.id === self.id
    if (!account.workspaces.length) return { account, workspaces: !multiAccount ? [] : [{ value: `${account.id}:`, name: account.name || account.email || 'Account', checked: active,
      onSelect: () => { if (active) { setOpen(false); return } void run(() => session!.switchAccount(account.id, sectionPath()), 'Couldn’t switch account.') } } satisfies WorkspaceChoice] }
    return {
      account,
      workspaces: account.workspaces.map<WorkspaceChoice>(item => {
        const checked = active && item.id === identity.workspaceId
        return {
          value: `${account.id}:${item.id}`,
          name: item.name,
          checked,
          onSelect: () => {
            if (checked) { setOpen(false); return }
            void run(() => active ? session!.switchWorkspace(item.id, sectionPath()) : session!.switchAccount(account.id, sectionPath(), item.id), 'Couldn’t switch workspace.')
          },
        }
      }),
    }
  })
  const full = accounts.length >= limit
  const menuActions: ActionEntry[] = [
    // Offered when GET /v1/me reports canCreateWorkspace (false while ineligible or at the owned workspace cap).
    ...!oneWorkspace ? [{ key: 'new-workspace', label: 'New workspace…', icon: <Plus />, onSelect: () => { setOpen(false); setCreating(true) } }] : [],
    ...help ? [{ key: 'help', label: 'Help', icon: <MessageCircleQuestionMark />, onSelect: () => { helping.current = true; setOpen(false); help() } }] : [],
    // At the limit, Add account says why it can't, only when it is chosen.
    { key: 'add', label: 'Add account', icon: <UserPlus />, onSelect: () => { setOpen(false); if (full) toast(`Up to ${limit} accounts. Sign out of one first.`, 'error'); else session!.addAccount() } },
    { key: 'sign-out', label: 'Sign out', icon: <LogOut />, onSelect: () => void run(() => session!.signOutAccount(self.id), 'Couldn’t sign out.') },
    ...multiAccount ? [{ key: 'sign-out-all', label: 'Sign out of all accounts', icon: <LogOut />, destructive: true, onSelect: () => void run(() => session!.signOutAll(), 'Couldn’t sign out.') }] : [],
  ]
  // Names and workspaces are people's data: analytics (lib/analytics.ts) records these controls by name alone.
  const named = (key: string) => 'account/' + key
  const trigger = <button ref={triggerRef} type="button" id="sidebar-workspace" className="ui-select-trigger account-switcher" disabled={busy} data-private data-analytics="account/switcher"
    aria-label={`${self.name || 'Account'}, ${workspace?.name ?? 'workspace'}. Switch account or workspace`} title={[workspace?.name, self.name].filter(Boolean).join(' · ')} onPointerEnter={intent} onPointerDown={intent} onFocus={intent} onClick={phone ? () => void openSheet() : undefined}>
    <AccountAvatar name={workspace?.name || self.name} email={workspace?.name ? undefined : self.email} size="sm" kind="workspace" />
    <span className="account-switcher__workspace">{workspace?.name ?? 'Workspace'}</span>
    <span><ChevronDown size={16} aria-hidden="true" /></span>
  </button>
  const refocus = () => requestAnimationFrame(() => document.getElementById('sidebar-workspace')?.focus())
  const create = <>
    {creating && <CreateWorkspaceDialog onClose={() => { setCreating(false); refocus() }} onCreated={id => void run(() => session!.switchWorkspace(id, '/overview'), 'Couldn’t switch workspace.')} />}
  </>
  // A phone gets a sheet: full-width rows at the bottom of the screen, in thumb reach, and Cancel.
  if (phone) return <>
    {trigger}
    <Sheet open={open} onOpenChange={setOpen} title="Accounts" className="ui-action-sheet account-sheet" returnFocus={triggerRef}>
      <div className="ui-action-sheet__items" role="radiogroup" data-private>
        {workspaceGroups.map(group => <div key={group.account.id} className="account-menu__sheet-group" role="group">
          <div className="account-menu__sheet-label"><AccountLabel account={group.account} /></div>
          {group.workspaces.map(item => <button key={item.value} type="button" role="radio" aria-checked={item.checked} data-analytics="account/workspace"
            className="ui-action-sheet__item"
            onClick={() => { setOpen(false); if (!item.checked) setTimeout(item.onSelect, 0) }}>
            <AccountAvatar name={item.name} size="sm" kind="workspace" />
            <span className="account-menu__workspace-name">{item.name}</span>
            {item.checked && <Check className="account-menu__check" size={16} aria-label="Current workspace" />}
          </button>)}
        </div>)}
      </div>
      <div className="ui-action-sheet__items" role="group" data-private>{menuActions.map(action =>
        <button key={action.key} type="button" data-analytics={named(action.key)}
          className={['ui-action-sheet__item', action.destructive && 'ui-action-sheet__item--danger'].filter(Boolean).join(' ')}
          onClick={() => { setOpen(false); setTimeout(action.onSelect, 0) }}>
          <span className="ui-menu-icon">{action.icon}</span>
          <span className="ui-action-sheet__label">{action.label}</span>
        </button>)}</div>
      <button type="button" className="ui-action-sheet__item ui-action-sheet__cancel" onClick={() => setOpen(false)}>Cancel</button>
    </Sheet>
    {create}
  </>
  // Near the window's edge (Get started's menu, at the right) the menu keeps the header's own inset from it.
  return <>
    <DropdownPrimitive.Root open={open} onOpenChange={next => { setOpen(next); if (next) intent() }}>
      <DropdownPrimitive.Trigger asChild>{trigger}</DropdownPrimitive.Trigger>
      <DropdownPrimitive.Portal><DropdownPrimitive.Content align="start" sideOffset={4} collisionPadding={12} className="ui-popover ui-menu account-menu" aria-label="Accounts and workspaces" data-private
        onCloseAutoFocus={event => { if (helping.current) { helping.current = false; event.preventDefault() } }}>
        <div className="ui-popover-scroll">
          <DropdownPrimitive.RadioGroup value={currentWorkspace}>
            {workspaceGroups.map(group => <DropdownPrimitive.Group key={group.account.id} className="account-menu__group">
              <DropdownPrimitive.Label className="account-menu__label"><AccountLabel account={group.account} /></DropdownPrimitive.Label>
              {group.workspaces.map(item => <WorkspaceRadioItem key={item.value} item={item} />)}
            </DropdownPrimitive.Group>)}
          </DropdownPrimitive.RadioGroup>
        </div>
        <DropdownPrimitive.Separator className="ui-menu-separator account-menu__separator" />
        <DropdownPrimitive.Group className="account-menu__actions">{menuActions.map(action =>
          <DropdownPrimitive.Item key={action.key} onSelect={action.onSelect} data-analytics={named(action.key)}
            className={['ui-menu-item', 'account-menu__action', action.destructive && 'ui-menu-item--danger'].filter(Boolean).join(' ')}>
            <span className="ui-menu-icon">{action.icon}</span>{action.label}
          </DropdownPrimitive.Item>)}
        </DropdownPrimitive.Group>
      </DropdownPrimitive.Content></DropdownPrimitive.Portal>
    </DropdownPrimitive.Root>
    {create}
  </>
}

function WorkspaceRadioItem({ item }: { item: WorkspaceChoice }) {
  return <DropdownPrimitive.RadioItem value={item.value} onSelect={item.onSelect} data-analytics="account/workspace" className="ui-menu-item account-menu__workspace">
    <AccountAvatar name={item.name} size="sm" kind="workspace" />
    <span className="account-menu__workspace-name">{item.name}</span>
    <DropdownPrimitive.ItemIndicator className="account-menu__check"><Check size={14} aria-label="Current workspace" /></DropdownPrimitive.ItemIndicator>
  </DropdownPrimitive.RadioItem>
}

// A new workspace starts like a new signup: switching to it opens onboarding.
function CreateWorkspaceDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const [name, setName] = useState('')
  const create = useApiMutation((_api, value: string) => workspaceApi.create(value), undefined, false, false)
  async function submit(event: FormEvent) {
    event.preventDefault()
    try { const workspace = await create.mutateAsync(name.trim()); onClose(); onCreated(workspace.id) } catch { /* inline */ }
  }
  return <Dialog open onOpenChange={open => { if (!open && !create.isPending) onClose() }} title="Create workspace"
    footer={<><Button onClick={onClose} disabled={create.isPending}>Cancel</Button><Button type="submit" form="create-workspace" variant="primary" loading={create.isPending}>Create workspace</Button></>}>
    <form id="create-workspace" className="stack" onSubmit={submit}>
      <MutationError error={create.error} />
      <Field label="Name" htmlFor="create-workspace-name" error={fieldError(create.error, 'name')}><Input id="create-workspace-name" maxLength={120} value={name} onChange={event => setName(event.target.value)} disabled={create.isPending} autoFocus required /></Field>
    </form>
  </Dialog>
}
