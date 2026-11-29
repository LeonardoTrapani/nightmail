import type { ReactNode } from 'react'
import { useLocation } from 'react-router'
import { Lock } from 'lucide-react'
import { SubNav, type SubNavGroup } from '../../components/ui'
import { useSession, useWorkspaceAccess } from '../../data/context'
import './hosted.css'

// Hosted settings' frame, shared by the page and its skeleton: the grouped list of sections (SubNav, as Docs has) beside
// one section at a time, made of cards. Old links still land: #workspace on General, and #usage (Plan & usage, now part
// of Billing) on Billing.
export type SectionKey = 'general' | 'members' | 'sending' | 'webhooks' | 'activity' | 'billing' | 'account'
const moved: Record<string, SectionKey> = { workspace: 'general', usage: 'billing' }
// Members see every section in the list: owner and admin ones carry a lock and open a short explanation instead of
// controls they can't use, so nothing is silently missing.
const groups: { title: string; items: { key: SectionKey; label: string; admin?: boolean }[] }[] = [
  { title: 'Workspace', items: [{ key: 'general', label: 'General' }, { key: 'members', label: 'Members', admin: true }, { key: 'sending', label: 'Sending', admin: true }, { key: 'webhooks', label: 'Webhooks', admin: true }, { key: 'activity', label: 'Activity', admin: true }, { key: 'billing', label: 'Billing' }] },
  { title: 'Personal', items: [{ key: 'account', label: 'Account' }] },
]

/** The section the URL names (General when it names none, or one this workspace doesn't list), whether it is locked for
 *  this member, and the list beside it. */
export function useSettingsSection() {
  const { hash } = useLocation()
  const { canAdminister } = useWorkspaceAccess()
  const identity = useSession()?.identity
  // Sending is a connected AWS account's section (its role, its health, Disconnect), and the way to one where that is
  // offered. Hosted mail has nothing to set there, so its list has no Sending and an old #sending link opens General.
  const ownAws = identity?.connection?.kind === 'byo' || identity?.byo === true
  const shown = groups.map(group => ({ ...group, items: group.items.filter(item => item.key !== 'sending' || ownAws) }))
  const items = shown.flatMap(group => group.items)
  // A malformed hash (/settings#%) falls back to General instead of throwing during render.
  const requested = (() => { try { return decodeURIComponent(hash.slice(1)) } catch { return '' } })()
  const current = items.find(item => item.key === (moved[requested] ?? requested)) ?? items[0]
  const lockedItem = (item: typeof items[number]) => !canAdminister && Boolean(item.admin)
  const nav: SubNavGroup[] = shown.map(group => ({ title: group.title, items: group.items.map(item => ({ to: `/settings#${item.key}`, label: item.label, current: item === current,
    ...lockedItem(item) && { title: 'Owners and admins only', text: `${item.label} (owners and admins)`, trail: <Lock size={12} aria-label="Owners and admins only" /> } })) }))
  return { section: current.key, label: current.label, locked: lockedItem(current), nav }
}

/** The page: Settings' title over the list, and the section beside it. A section's link replaces the history entry: the
 *  sections are one page. Keyed by section, so switching fades the new one in. */
export function SettingsFrame({ nav, section, children }: { nav: SubNavGroup[]; section: SectionKey; children: ReactNode }) {
  return <SubNav className="hosted-settings" title="Settings" label="Settings sections" replace groups={nav}>
    <div key={section} className="hosted-settings__content" data-section={section}>{children}</div>
  </SubNav>
}

/** What a member sees in place of an owner's or admin's action. */
export const ownersOnly = <Lock size={12} aria-label="Owners and admins only" />

/** A group of settings on one borderless card: an optional title (with `actions` at its end), then its rows. A danger
 *  card holds only what can't be undone. */
export function SettingsCard({ title, actions, danger, children }: { title?: ReactNode; actions?: ReactNode; danger?: boolean; children: ReactNode }) {
  return <section className={danger ? 'settings-card settings-card--danger' : 'settings-card'}>
    {title && <div className="settings-card__head"><h2>{title}</h2>{actions}</div>}
    <div className="settings-rows">{children}</div>
  </section>
}

// A row is its label, its value or control, and the action on its value (Edit) at the row's end, with no caption: a row
// that needs one gets a clearer label or value, or opens its detail. `error` is inline validation, shown only while the
// value is wrong.
export function Row({ title, error, action, children }: { title: ReactNode; error?: ReactNode; action?: ReactNode; children?: ReactNode }) {
  return <div className="settings-row"><div className="settings-row__label"><span>{title}</span>{error && <span className="settings-row__error" role="alert">{error}</span>}</div>
    <div className="settings-row__control">{children}</div>{action && <div className="settings-row__action">{action}</div>}</div>
}
