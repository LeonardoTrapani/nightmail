import type { ReactNode } from 'react'
import { useLocation } from 'react-router'
import { Activity, Lock, Receipt, Send, SlidersHorizontal, User, Users, Webhook, type LucideIcon } from 'lucide-react'
import { Icon, PageHeader, SubNav, type SubNavGroup } from '../../components/ui'
import { useSession, useWorkspaceAccess } from '../../data/context'
import { useCompactShell } from '../../lib/media'
import './hosted.css'

// Hosted settings' frame, shared by the page and its skeleton: the grouped list of sections (SubNav, as Docs has) beside
// one section at a time, made of cards. Old links still land: #workspace on General, and #usage (Plan & usage, now part
// of Billing) on Billing.
export type SectionKey = 'general' | 'members' | 'sending' | 'webhooks' | 'activity' | 'billing' | 'account'
const moved: Record<string, SectionKey> = { workspace: 'general', usage: 'billing' }
// Members see every section in the list: owner and admin ones carry a lock and open a short explanation instead of
// controls they can't use, so nothing is silently missing.
const groups: { title: string; items: { key: SectionKey; label: string; icon: LucideIcon; admin?: boolean }[] }[] = [
  { title: 'Workspace', items: [{ key: 'general', label: 'General', icon: SlidersHorizontal }, { key: 'members', label: 'Members', icon: Users, admin: true }, { key: 'sending', label: 'Sending', icon: Send, admin: true }, { key: 'webhooks', label: 'Webhooks', icon: Webhook, admin: true }, { key: 'activity', label: 'Activity', icon: Activity, admin: true }, { key: 'billing', label: 'Billing', icon: Receipt }] },
  { title: 'Personal', items: [{ key: 'account', label: 'Account', icon: User }] },
]
const allSections = groups.flatMap(group => group.items)

/** The section the URL names (General when it names none, or one this workspace doesn't list), whether it is locked for
 *  this member, and the list beside it. `section` names the section a page of its own belongs to (a webhook's page, a
 *  connected agent's), whose URL names none. */
export function useSettingsSection(section?: SectionKey) {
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
  const current = items.find(item => item.key === (moved[requested] ?? requested)) ?? (section ? items.find(item => item.key === section) : undefined) ?? items[0]
  const lockedItem = (item: typeof items[number]) => !canAdminister && Boolean(item.admin)
  const nav: SubNavGroup[] = shown.map(group => ({ title: group.title, items: group.items.map(item => ({ to: `/settings#${item.key}`, label: item.label, lead: <Icon icon={item.icon} />, current: item === current,
    ...lockedItem(item) && { title: 'Owners and admins only', text: `${item.label} (owners and admins)`, trail: <Lock size={12} aria-label="Owners and admins only" /> } })) }))
  return { section: current.key, label: current.label, locked: lockedItem(current), nav }
}

/** The page: Settings' header, then the list and the section beside it, inside the page's one width. A section's link replaces the history entry: the
 *  sections are one page. Keyed by section, so switching fades the new one in. From 900px, `titleAs="h1"` renders the
 *  active section's label and a sub-page (`titleAs="div"`, a webhook or connected agent) omits the outer header. */
export function SettingsFrame({ nav, section, titleAs = 'h1', children }: { nav: SubNavGroup[]; section: SectionKey; titleAs?: 'h1' | 'div'; children: ReactNode }) {
  const compact = useCompactShell()
  const title = compact ? 'Settings' : allSections.find(item => item.key === section)?.label ?? 'Settings'
  const header = titleAs === 'h1' ? <PageHeader title={title} />
    : compact ? <div className="ui-page-header"><div className="ui-subnav__title">Settings</div></div> : undefined
  return <SubNav inSidebar className="hosted-settings" label="Settings sections" replace groups={nav} header={header}>
    <div key={section} className="hosted-settings__content" data-section={section}>{children}</div>
  </SubNav>
}

/** A page of Settings with its own URL and header (a webhook, a connected agent): the same list and 640px column as the
 *  sections, with the one it belongs to marked. A self-hosted workspace lists no sections, so its page keeps the full
 *  width. */
export function SettingsSubPage({ section, children }: { section: SectionKey; children: ReactNode }) {
  const { multiTenant } = useWorkspaceAccess()
  const { nav } = useSettingsSection(section)
  if (!multiTenant) return <>{children}</>
  return <SettingsFrame nav={nav} section={section} titleAs="div">{children}</SettingsFrame>
}

/** What a member sees in place of an owner's or admin's action. */
export const ownersOnly = <Lock size={12} aria-label="Owners and admins only" />

/** A group of settings on one card: an optional title (with `actions` at its end), then its rows. A danger card holds
 *  only what can't be undone. */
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
