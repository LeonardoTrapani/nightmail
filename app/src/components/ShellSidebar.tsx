import { useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore, type Key, type ReactNode } from 'react'
import { Link } from 'react-router'
import { ChevronDown, Lock, Search, type LucideIcon } from 'lucide-react'
import { modKey } from '../lib/media'
import { Icon, Skeleton } from './ui'

// The shell's sidebar from 900 px, the OpenCode Console's (styles/app.css, "The sidebar shell"): the workspace at its
// head, Search (the command menu), then every page as a row. Pages that belong together (Inbound, Outbound, a page's own
// sections) are a group that opens to list them; a group that would list one page is a row. Which groups are open is
// kept in this browser, and the group of the page shown opens as it is reached, in the same render, so nothing under it
// moves a frame later.

export const SIDEBAR_ID = 'app-sidebar'
/** A page in the sidebar. `key`: a top-level row's path, or `<group key>/<slug>` for a group's row. `warm`: the top-level
 *  path its prefetch warms. `name`: a newsletter's own name, the one label cut to a line. */
export type SidebarRow = { key: string; to: string; label: string; icon?: LucideIcon; locked?: boolean; name?: boolean; warm: string }
export type SidebarGroup = { key: string; label: string; icon: LucideIcon; rows: SidebarRow[] }
export type SidebarEntry = SidebarRow | SidebarGroup
/** Where the page shown sits: its row, and the group that row is in. For an address no row owns, the group holding it
 *  (open, as the skeleton draws it, with no row current), or neither. */
export type SidebarPlace = { group?: SidebarGroup; row?: SidebarRow }
export type SidebarGates = { canAdminister: boolean; hosted: boolean; ownAws: boolean; staff: boolean; uiNotes: boolean }
type Address = { pathname: string; search: string; hash: string }

// A member's link to an owner and admin page: it says who can use it and warms nothing.
export const lockedProps = { title: 'Owners and admins only', 'data-locked': true }

const isGroup = (entry: SidebarEntry): entry is SidebarGroup => 'rows' in entry
const under = (pathname: string, path: string) => pathname === path || pathname.startsWith(`${path}/`)
const pathOf = (to: string) => to.split(/[?#]/)[0]
const view = (at: Address, path: string, name: string, ...values: string[]) => at.pathname === path && values.includes(new URLSearchParams(at.search).get(name) ?? '')
const section = (at: Address, ...values: string[]) => { try { return values.includes(decodeURIComponent(at.hash.slice(1))) } catch { return false } }

// The groups, each in the place of the first of the shell's links it holds. `holds`: those links, in the order the
// group lists them; a link is one row under its own name, or its own pages (`rows`, with the labels and addresses of the
// page's frame: CampaignsFrame, OperatorFrame, GlassFrame, useSettingsSection, Mail routing's sections). `on`: the
// addresses that are that row's; any other address under a link is its first row's. `admin`: locked for a member.
type Nested = { slug: string; label: string; to: string; shown?: (gates: SidebarGates) => boolean; admin?: boolean; on?: (at: Address) => boolean }
type NestedGroup = { key: string; label?: string; when?: (gates: SidebarGates) => boolean; holds: readonly { path: string; rows?: readonly Nested[] }[] }
const manage = (gates: SidebarGates) => gates.canAdminister
const groups: readonly NestedGroup[] = [
  { key: 'inbound', label: 'Inbound', holds: [
    { path: '/receiving', rows: [
      { slug: 'addresses', label: 'Addresses', to: '/receiving' },
      { slug: 'rules', label: 'Rules', to: '/receiving?tab=rules', shown: manage, on: at => under(at.pathname, '/receiving/rules') || view(at, '/receiving', 'tab', 'rules', 'rituals') },
      { slug: 'destinations', label: 'Destinations', to: '/receiving?tab=destinations', shown: manage, on: at => under(at.pathname, '/receiving/webhooks') || view(at, '/receiving', 'tab', 'destinations', 'endpoints') },
    ] },
    { path: '/flows' },
  ] },
  // A newsletter's own name (or Newsletters, past three) after Campaigns' sections.
  { key: 'outbound', label: 'Outbound', holds: [
    { path: '/campaigns', rows: [
      { slug: 'campaigns', label: 'Campaigns', to: '/campaigns' },
      { slug: 'templates', label: 'Templates', to: '/campaigns/templates', on: at => under(at.pathname, '/campaigns/templates') },
    ] },
    { path: '/newsletters' },
    { path: '/audience' },
    { path: '/senders' },
  ] },
  // Hosted settings are sections of one page; a self-hosted installation's Settings is a row.
  { key: 'settings', when: gates => gates.hosted, holds: [{ path: '/settings', rows: [
    { slug: 'general', label: 'General', to: '/settings' },
    { slug: 'members', label: 'Members', to: '/settings#members', admin: true, on: at => section(at, 'members') },
    { slug: 'sending', label: 'Sending', to: '/settings#sending', admin: true, shown: gates => gates.ownAws, on: at => section(at, 'sending') },
    { slug: 'webhooks', label: 'Webhooks', to: '/settings#webhooks', admin: true, on: at => section(at, 'webhooks') || under(at.pathname, '/settings/webhooks') },
    { slug: 'activity', label: 'Activity', to: '/settings#activity', admin: true, on: at => section(at, 'activity') },
    { slug: 'billing', label: 'Billing', to: '/settings#billing', on: at => section(at, 'billing', 'usage') },
    { slug: 'account', label: 'Account', to: '/settings#account', on: at => section(at, 'account') || under(at.pathname, '/settings/mcp') },
  ] }] },
  // Staff's Operator; a self-hosted installation's /operator is its Health row.
  { key: 'operator', when: gates => gates.staff, holds: [{ path: '/operator', rows: [
    { slug: 'queue', label: 'Review queue', to: '/operator' },
    { slug: 'health', label: 'Health', to: '/operator?view=health', on: at => view(at, '/operator', 'view', 'health') },
    { slug: 'signups', label: 'Sign-ups', to: '/operator?view=signups', on: at => view(at, '/operator', 'view', 'signups', 'waitlist') },
    { slug: 'abuse', label: 'Abuse', to: '/operator?view=abuse', on: at => view(at, '/operator', 'view', 'abuse', 'lists') || under(at.pathname, '/operator/abuse') },
    { slug: 'actions', label: 'Actions', to: '/operator?view=actions', on: at => view(at, '/operator', 'view', 'actions') },
    { slug: 'feedback', label: 'Feedback', to: '/operator/feedback', on: at => under(at.pathname, '/operator/feedback') },
    { slug: 'notes', label: 'UI notes', to: '/operator/notes', shown: gates => gates.uiNotes, on: at => at.pathname === '/operator/notes' },
  ] }] },
  { key: 'glass', holds: [{ path: '/glass', rows: [
    { slug: 'live', label: 'Live', to: '/glass' },
    { slug: 'deliverability', label: 'Deliverability', to: '/glass?view=deliverability', on: at => view(at, '/glass', 'view', 'deliverability') },
  ] }] },
]
const matchers = new Map<string, (at: Address) => boolean>(groups.flatMap(group => group.holds.flatMap(held => (held.rows ?? []).flatMap(item => item.on ? [[`${group.key}/${item.slug}`, item.on] as const] : []))))
const groupOf = (path: string) => groups.find(group => group.holds.some(held => under(path, held.path)))

/** The sidebar's entries: the shell's links in order, each a row, or in a group where it lists two pages or more. */
export function sidebarEntries(links: readonly (readonly [path: string, title: string])[], gates: SidebarGates, glyph: (path: string) => LucideIcon | null, locked: (path: string) => boolean): SidebarEntry[] {
  const plain = (path: string, title: string): SidebarRow => ({ key: path, to: path, label: title, icon: glyph(path) ?? undefined, locked: locked(path), name: path.startsWith('/newsletters/'), warm: path })
  const placed = new Set<string>()
  return links.flatMap(([path, title]): SidebarEntry[] => {
    const group = groupOf(path)
    if (!group || (group.when && !group.when(gates))) return [plain(path, title)]
    if (placed.has(group.key)) return []
    placed.add(group.key)
    const rows = group.holds.flatMap(held => links.filter(([link]) => under(link, held.path)).flatMap(([link, name]): SidebarRow[] => held.rows
      ? held.rows.filter(item => !item.shown || item.shown(gates)).map(item => ({ key: `${group.key}/${item.slug}`, to: item.to, label: item.label, locked: locked(link) || (Boolean(item.admin) && !gates.canAdminister), warm: link }))
      : [{ ...plain(link, name), key: `${group.key}${link}`, icon: undefined }]))
    const label = group.label ?? title, icon = glyph(group.holds[0].path)
    return rows.length < 2 || !icon ? [{ key: rows[0].warm, to: rows[0].to, label, icon: icon ?? undefined, locked: rows[0].locked, warm: rows[0].warm }] : [{ key: group.key, label, icon, rows }]
  })
}

/** The row of the page shown. `shownUnder` names a row that owns an address it doesn't hold (an issue's newsletter,
 *  Support for /operator/agents) and wins over everything. */
export function sidebarPlace(entries: SidebarEntry[], at: Address, shownUnder: string | null): SidebarPlace {
  if (shownUnder) {
    for (const entry of entries) {
      const row = (isGroup(entry) ? entry.rows : [entry]).find(item => item.to === shownUnder)
      if (row) return isGroup(entry) ? { group: entry, row } : { row }
    }
  }
  for (const entry of entries) {
    if (!isGroup(entry)) { if (under(at.pathname, pathOf(entry.to))) return { row: entry }; continue }
    const held = entry.rows.filter(row => under(at.pathname, row.warm))
    const row = held.find(item => matchers.get(item.key)?.(at)) ?? held[0]
    if (row) return { group: entry, row }
    if (groupOf(at.pathname)?.key === entry.key) return { group: entry }
  }
  return {}
}

// What this browser keeps: whether the sidebar is hidden, which groups are open, and the sidebar's shape (a row as `-`,
// a group as `<key>:<rows>`) for the skeleton the next visit starts with.
const HIDDEN = 'nightmail.sidebar-hidden', OPEN = 'nightmail.sidebar-open', SHAPE = 'nightmail.sidebar-shape'
const read = (key: string) => { try { return localStorage.getItem(key) } catch { return null } }
const write = (key: string, value: string) => { try { localStorage.setItem(key, value) } catch { /* Kept for this visit only. */ } }
const storedOpen = () => (read(OPEN) ?? '').split(',').filter(Boolean)

let hiddenNow = read(HIDDEN) === '1'
const hiddenListeners = new Set<() => void>()
const subscribeHidden = (listener: () => void) => { hiddenListeners.add(listener); return () => { hiddenListeners.delete(listener) } }
const toggleHidden = () => { hiddenNow = !hiddenNow; write(HIDDEN, hiddenNow ? '1' : '0'); hiddenListeners.forEach(listener => listener()) }
/** Whether the reader hid the sidebar (from 900 px; the compact shell has none), and the top bar's toggle. */
export function useSidebarHidden() {
  return [useSyncExternalStore(subscribeHidden, () => hiddenNow, () => hiddenNow), toggleHidden] as const
}

export function ShellSidebar({ head, entries, place, hidden, onSearch, intent }: { head: ReactNode; entries: SidebarEntry[]; place: SidebarPlace; hidden: boolean; onSearch: () => void; intent: (path: string) => object }) {
  // The group of the page shown is open from the render that reaches it (state adjusted during render, not in an
  // effect, which would open it a commit late and move every row under it). Groups never close by themselves.
  const reached = place.group?.key
  const [open, setOpen] = useState(() => { const stored = storedOpen(); return reached && !stored.includes(reached) ? [...stored, reached] : stored })
  const [seen, setSeen] = useState(reached)
  if (seen !== reached) {
    setSeen(reached)
    if (reached && !open.includes(reached)) setOpen([...open, reached])
  }
  useEffect(() => { write(OPEN, open.join(',')) }, [open])
  const toggle = (key: string) => setOpen(keys => keys.includes(key) ? keys.filter(item => item !== key) : [...keys, key])
  const shape = entries.map(entry => isGroup(entry) ? `${entry.key}:${entry.rows.length}` : '-').join(',')
  useEffect(() => { write(SHAPE, shape) }, [shape])
  // The row of the page shown is brought into view, in a sidebar too short for every row.
  const nav = useRef<HTMLElement>(null)
  const current = place.row?.key
  useLayoutEffect(() => { if (!hidden) nav.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: 'nearest' }) }, [current, hidden])
  const row = (item: SidebarRow, nested: boolean) => <Link key={item.key} to={item.to} className="sidenav__row" data-path={item.warm} aria-current={item.key === current ? 'page' : undefined} {...item.locked ? lockedProps : intent(item.warm)}>
    {!nested && item.icon && <span className="sidenav__icon"><Icon icon={item.icon} /></span>}
    <span className={item.name ? 'sidenav__label sidenav__name' : 'sidenav__label'} title={item.name ? item.label : undefined}>{item.label}</span>
    {item.locked && <Icon icon={Lock} size="xs" className="sidenav__lock" label="Owners and admins only" />}
  </Link>
  const group = (item: SidebarGroup) => {
    const opened = open.includes(item.key), id = `sidenav-group-${item.key}`
    return <div key={item.key} className="sidenav__group" data-open={opened || undefined}>
      <button type="button" className="sidenav__row" aria-expanded={opened} aria-controls={id} onClick={() => toggle(item.key)}>
        <span className="sidenav__icon"><Icon icon={item.icon} /></span>
        <span className="sidenav__label">{item.label}</span>
        <span className="sidenav__chevron"><Icon icon={ChevronDown} /></span>
      </button>
      {opened && <div className="sidenav__sub" id={id}>{item.rows.map(each => row(each, true))}</div>}
    </div>
  }
  return <aside id={SIDEBAR_ID} className="sidenav" hidden={hidden}>
    <div className="sidenav__head">{head}</div>
    <div className="sidenav__search">
      <button type="button" className="sidenav__search-field" aria-label="Search or jump" title="Search or jump" aria-haspopup="dialog" aria-keyshortcuts="Meta+K Control+K" onClick={onSearch}>
        <Icon icon={Search} /><span className="sidenav__search-label">Search</span><kbd className="sidenav__kbd">{`${modKey}K`}</kbd>
      </button>
    </div>
    <nav ref={nav} className="sidenav__nav" aria-label="Main navigation">{entries.map(entry => isGroup(entry) ? group(entry) : row(entry, false))}</nav>
  </aside>
}

// The sidebar before the session answers (components/ShellSkeleton.tsx): the shape the last visit kept, its open groups
// and the group of the address being opened, in the rows' own boxes, so the sidebar arrives into the place kept for it.
const bones = [56, 68, 44, 80, 32, 52, 64, 48]
export function SidebarSkeleton() {
  const shape = (read(SHAPE) ?? '').split(',').filter(Boolean)
  const reached = groupOf(window.location.pathname)?.key
  const open = new Set([...storedOpen(), reached])
  let next = 0
  const row = (key: Key, icon: boolean) => <div key={key} className="sidenav__row">
    {icon && <span className="sidenav__icon"><Skeleton width={16} height={16} /></span>}
    <span className="sidenav__label"><Skeleton width={bones[next++ % bones.length]} /></span>
  </div>
  const entries = shape.length ? shape.map((item, index) => {
    const [key, count] = item.split(':')
    if (count === undefined) return row(index, true)
    const opened = open.has(key)
    return <div key={index} className="sidenav__group" data-open={opened || undefined}>
      {row('head', true)}
      {opened && <div className="sidenav__sub">{Array.from({ length: Number(count) || 0 }, (_, at) => row(at, false))}</div>}
    </div>
  }) : bones.map((_, index) => row(index, true))
  return <aside className="sidenav" aria-hidden="true" hidden={hiddenNow}>
    <div className="sidenav__head"><Skeleton width={16} height={16} /><Skeleton width={96} /></div>
    <div className="sidenav__search"><span className="sidenav__search-field"><Icon icon={Search} /><span className="sidenav__search-label">Search</span><kbd className="sidenav__kbd">{`${modKey}K`}</kbd></span></div>
    <div className="sidenav__nav">{entries}</div>
  </aside>
}
