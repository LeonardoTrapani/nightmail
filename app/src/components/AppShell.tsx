import { Component, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate, useNavigationType, type NavLinkProps } from 'react-router'
import * as DropdownPrimitive from '@radix-ui/react-dropdown-menu'
import { useQueryClient } from '@tanstack/react-query'
import { BookOpen, Bot, Building2, Gauge, Globe, Inbox, KeyRound, LayoutGrid, LifeBuoy, Lock, LogOut, MessageCircleQuestionMark, Moon, Newspaper, ChevronsRight, PanelLeft, ScrollText, Search, Send, Server, Settings, ShieldCheck, StickyNote, Sun, UserPlus, Users, Workflow, type LucideIcon } from 'lucide-react'
import { useRegion, useSession, useWorkspaceAccess } from '../data/context'
import { isAbortError } from '../data/live'
import { accountApi, accountsKey, useAccounts, withOwnAccount, type ConnectedAccount } from '../data/accounts'
import { useMembershipCache } from '../data/workspaces'
import { errorText } from '../data/types'
import { bootPrefetchPaths, preloadRouteChunk, sidebarPaths, usePrefetchQueries, usePrefetchRoute, useRouteIntent } from '../data/prefetch'
import { useRegionCatalog, useRegionDiscovery } from '../data/regions'
import { label, number, percent } from '../lib/format'
import { chunk, ChunkFallback } from '../lib/preloadable'
import { queries } from '../data/queries'
import { openScoreAbout, useScoreAbout } from '../lib/score-about'
import { openConnectAgent, useConnectAgentOpen } from '../lib/connect-agent'
import { Alert, Button, DropdownMenu, EmptyState, ErrorState, Icon, IconButton, Kbd, Meter, Select, Sheet, Skeleton, SkeletonText, useToast } from './ui'
import { CommandMenu, type Command } from './CommandMenu'
import { useRowKeys } from '../lib/row-keys'
import { isTyping, useHotkey } from '../lib/hotkeys'
import { modKey, useCompactShell } from '../lib/media'
import { RouteSkeleton } from './RouteSkeleton'
import { useTheme } from '../lib/theme'
import { AccountAvatar, AccountLabel, AccountSwitcher } from './AccountSwitcher'
import { Notices } from './Notices'
import { AgentWaiting } from './AgentWaiting'
import { LegalFooterLinks } from './LegalLinks'
import { PrivacyToggle } from './PrivacyToggle'
import { TimeZoneToggle } from './TimeZoneToggle'
import { NightmailWordmark } from './NightmailLogo'
import { togglePrivacy } from '../lib/privacy'
import { SupportHost, SupportLauncher, useSupportChat } from './SupportChat'
import { notesModifierLabel, toggleUiNotesMode, useUiNotesMode, useUiNotesShortcut } from '../lib/ui-notes-mode'
import { productName } from '../../../api/src/brand'
import { newsletterLinks, useNewsletters, useShownNewsletter } from '../features/newsletters/shared'
import { lockedProps, ShellSidebar, SIDEBAR_ID, sidebarEntries, sidebarPlace, useSidebarHidden } from './ShellSidebar'

// The sender score card (hosted): its code and data load with the shell, into a slot that already has its final size.
const score = chunk(() => import('../features/score'))
const SidebarScore = score.page(module => module.SidebarScore)
// The sender score explainer: one dialog for every place the score appears, loaded when first opened.
const ScoreAboutHost = score.page(module => module.ScoreAboutHost)
// Connect your agent: one dialog for the whole shell, its code loaded when the sidebar's row is pointed at or first opened.
const connectAgent = chunk(() => import('../features/docs/connect-agent'))
const ConnectAgentHost = connectAgent.page(module => module.ConnectAgentHost)
const preloadConnectAgent = () => { void connectAgent.preload().catch(() => {}) }
// UI notes mode (Nightmail staff with the operator role): its code loads only while the mode is on, as a fixed overlay.
const UiNotesLayer = chunk(() => import('../features/ui-notes')).page(module => module.UiNotesLayer)

// Members can't manage sending infrastructure; the API enforces this too.
const adminOnly = new Set(['/api-keys', '/senders', '/smtp-imap', '/domains'])
type NavItem = readonly [path: string, title: string]
const navigation: readonly NavItem[] = [['/overview', 'Overview'], ['/logs', 'Logs'], ['/receiving', 'Mail routing'], ['/campaigns', 'Campaigns'], ['/audience', 'Audience'], ['/flows', 'Flows'], ['/domains', 'Domains'], ['/api-keys', 'API keys'], ['/senders', 'Senders'], ['/smtp-imap', 'SMTP & IMAP'], ['/docs', 'Docs'], ['/settings', 'Settings']]
// Nightmail staff (a platform operator role in GET /v1/me) also get the support inbox, the operator console and Glass,
// the live board (features/operator/glass.tsx), last.
const staffLinks: readonly NavItem[] = [['/support', 'Support'], ['/operator', 'Operator'], ['/glass', 'Glass']]
// A self-hosted installation has no operator area; the same address is its Health page (features/operator/health.tsx).
const selfHostedLinks: readonly NavItem[] = [['/operator', 'Health']]
// The shell is the OpenCode Console's. From 900 px: the sidebar on the deep frame (the workspace, Search, then every page
// as a row, Inbound, Outbound and a page's own pages as groups; components/ShellSidebar.tsx) beside the app in one
// rounded panel, whose first row is a bar with the sidebar's toggle, where the page sits in the sidebar, the sender
// score, Help and More. Below it: a top bar on the frame (the wordmark, the workspace, ⌘K and More), then the panel,
// whose first row is every page as a tab; a row too long for its width scrolls sideways, its clipped end fading, the
// page you're on brought into view. What isn't a page (Connect your agent, the theme, privacy mode, the legal links,
// SES's quota) is in More.
const icons: Record<string, LucideIcon> = { '/overview': LayoutGrid, '/logs': ScrollText, '/receiving': Inbox, '/campaigns': Send, '/audience': Users, '/flows': Workflow, '/domains': Globe, '/api-keys': KeyRound, '/senders': Building2, '/smtp-imap': Server, '/docs': BookOpen, '/settings': Settings, '/support': LifeBuoy, '/operator': ShieldCheck, '/glass': Gauge }
const glyphOf = (path: string) => icons[path] ?? (path.startsWith('/newsletters') ? Newspaper : null)
// The tabs' order: four groups (unnamed in the row). A newsletter sits with Campaigns; staff and self-hosted pages close Workspace.
// The sidebar takes the same order and groups the pages its own way (ShellSidebar.tsx).
const groups = [['Mail', ['/overview', '/logs', '/receiving']], ['Marketing', ['/campaigns', '/audience', '/flows']], ['Infra', ['/domains', '/api-keys', '/senders', '/smtp-imap']], ['Workspace', ['/docs', '/settings']]] as const
const groupOf = (path: string) => path.startsWith('/newsletters') ? 'Marketing' : groups.find(([, paths]) => (paths as readonly string[]).includes(path))?.[0] ?? 'Workspace'
// Keyboard-first: G then a letter opens a page from anywhere you aren't typing (G O Overview, G L Logs…; G R kept its
// letter when Receiving became Mail routing), ⌘K finds any page or action, and J and K move through a list's rows.
const goKeys: Record<string, string> = { '/overview': 'O', '/logs': 'L', '/receiving': 'R', '/campaigns': 'C', '/audience': 'A', '/flows': 'F', '/domains': 'D', '/api-keys': 'K', '/smtp-imap': 'M', '/settings': 'S' }
// What else ⌘K finds each page by: its old name, the things on it.
const pageWords: Record<string, string> = { '/overview': 'home dashboard', '/flows': 'inbound automations sequences welcome events activate', '/logs': 'emails sent received delivered bounced', '/receiving': 'receiving inbound addresses rules destinations inboxes', '/campaigns': 'outbound marketing broadcast templates', '/newsletters': 'outbound', '/audience': 'outbound contacts lists segments subscribers', '/domains': 'dns dkim verify', '/api-keys': 'tokens app passwords agents', '/senders': 'outbound customers tenants daily limit pause domains keys', '/smtp-imap': 'smtp imap mail app server port password', '/docs': 'documentation guides reference', '/settings': 'billing members webhooks account', '/support': 'inbox conversations', '/operator': 'staff admin health', '/glass': 'live board deliverability health status' }
const commandId = (path: string) => path.startsWith('/newsletters') ? 'go-newsletter' : `go-${path.slice(1).replace(/[^a-z0-9]+/g, '-')}`
const commandKey = `${modKey}K`
// A link of the navigation. `on`: undefined lets the address decide, as everywhere; a boolean decides for it.
function Nav({ on, className, ...props }: Omit<NavLinkProps, 'className' | 'children' | 'style'> & { on?: boolean; className?: string; children: ReactNode }) {
  return on === undefined ? <NavLink className={className} {...props} /> : <Link className={[className, on && 'active'].filter(Boolean).join(' ') || undefined} aria-current={on ? 'page' : undefined} {...props} />
}
export function AppShell() {
  const { regionId, setRegionId } = useRegion()
  const session = useSession()
  const access = useWorkspaceAccess()
  const location = useLocation()
  // SMTP & IMAP is a page only where the installation has a mail gateway; without one it is as unknown as any address
  // outside the shell (no entry, no ⌘K action, and /smtp-imap shows the not-found page).
  const mailGateway = Boolean(session?.identity?.mailServers)
  // Flows likewise only where the installation has them on (GET /v1/me flows).
  const flowsOn = session?.identity?.flows === true
  // Senders likewise only where the installation has them on (GET /v1/me senders).
  const sendersOn = session?.identity?.senders === true
  const pages = navigation.filter(([path]) => (path !== '/smtp-imap' || mailGateway) && (path !== '/flows' || flowsOn) && (path !== '/senders' || sendersOn))
  const scoreAbout = useScoreAbout()
  // The support chat, hosted only: Help is the launcher in the page's bottom-right corner (also in More on a phone or
  // tablet, and ⌘K), one conversation for the whole visit that stays open across pages. A self-hosted installation has no Help.
  const support = useSupportChat({ hosted: access.multiTenant, staff: Boolean(session?.identity?.operator) })
  const help = support.mode ? () => support.setOpen(true) : null
  const signOut = access.multiTenant && session?.identity ? () => void session.logout() : null
  const [scoreAboutMounted, setScoreAboutMounted] = useState(false)
  const connecting = useConnectAgentOpen()
  const [connectMounted, setConnectMounted] = useState(false)
  useEffect(() => { if (connecting) setConnectMounted(true) }, [connecting])
  const toast = useToast()
  // Only for the people the API allows (GET /v1/me uiNotes): nobody else gets the shortcut, its listeners or its code.
  const canNote = session?.identity?.uiNotes === true
  const notesOn = useUiNotesMode(canNote)
  useUiNotesShortcut(canNote, useCallback((on: boolean) => toast(on ? `UI notes on. ${notesModifierLabel}-click anything to leave a note.` : 'UI notes off.'), [toast]))
  useEffect(() => { if (scoreAbout.open) setScoreAboutMounted(true) }, [scoreAbout.open])
  // Hosted workspaces view every region at once, so no page waits on a selected region.
  const needsRegion = !access.multiTenant && ['/overview', '/logs', '/domains'].some(path => location.pathname.startsWith(path))
  // Hosted workspaces view every region at once and never read the SES region catalog.
  const regions = useRegionCatalog({ enabled: !access.multiTenant })
  const enabled = regions.data?.data.filter(region => region.enabled) ?? []
  const current = regions.data?.data.find(region => region.region === regionId && region.enabled)
  // Hosted workspaces reach the shell only once onboarding is done (see App). Their regions are
  // managed by the sending connection, so SES discovery and its sidebar status don't apply.
  const discovery = useRegionDiscovery(access.multiTenant ? undefined : current)
  const quota = discovery.data?.account?.quota
  const provisioning = current?.provisionStatus === 'pending' || current?.provisionStatus === 'running'
  const needsProvisioning = Boolean(current && !provisioning && (current.discoveryStatus === 'needs_provisioning' || (discovery.data && !discovery.data.provisioned)))
  const navigate = useNavigate()
  // The first-grade email's button (api/src/auth/customer-notices.ts) opens the sender score explainer: /overview#sender-score, once.
  useEffect(() => {
    if (location.hash !== '#sender-score') return
    openScoreAbout()
    navigate({ pathname: location.pathname, search: location.search }, { replace: true })
  }, [location.hash, location.pathname, location.search, navigate])
  const prefetchRoute = usePrefetchRoute()
  const intent = useRouteIntent()
  const prefetchQueries = usePrefetchQueries()
  // A newsletter is an item under its own name beside Campaigns (features/newsletters/shared.ts has the rule).
  const newsletters = newsletterLinks(useNewsletters())
  const latest = useRef({ prefetchRoute, pathname: location.pathname, canAdminister: access.canAdminister, newsletters, mailGateway, flowsOn, sendersOn })
  latest.current = { prefetchRoute, pathname: location.pathname, canAdminister: access.canAdminister, newsletters, mailGateway, flowsOn, sendersOn }
  const regionReady = access.multiTenant || Boolean(current)
  // The page in front of the user: its first-screen requests start with its code, not after it, on a cold load too.
  useEffect(() => {
    const path = latest.current.pathname
    // Filtered Logs URLs wait for the page to read URL params; plain /logs with a remembered page size warms with its chunk.
    if (regionReady && path === '/logs' && window.location.search) void preloadRouteChunk(path)
    else if (regionReady && (bootPrefetchPaths.has(path) || path.startsWith('/newsletters') || path.startsWith('/docs/'))) void latest.current.prefetchRoute(path)
    if (access.multiTenant) { void score.preload().catch(() => {}); void prefetchQueries([queries.senderScore()]) }
  }, [regionReady])
  // Once the page in front of the user has settled, warm every other sidebar page's JS chunk one at a time (never
  // firing API requests for unvisited pages). Hovering a link warms its chunk and cheap single-page queries.
  const warming = useRef(false)
  const content = useRef<HTMLElement>(null)
  useEffect(() => {
    const saveData = (navigator as { connection?: { saveData?: boolean } }).connection?.saveData
    if (warming.current || !regionReady || saveData) return
    warming.current = true
    let stopped = false
    let release: (() => void) | undefined
    // A hidden tab waits for the user to come back instead of fetching in the background.
    const visible = () => !document.hidden ? Promise.resolve() : new Promise<void>(resolve => {
      const done = () => { document.removeEventListener('visibilitychange', onChange); release = undefined; resolve() }
      const onChange = () => { if (!document.hidden) done() }
      release = done
      document.addEventListener('visibilitychange', onChange)
    })
    let startTimer: number | undefined
    const idle = () => new Promise<void>(resolve => typeof requestIdleCallback === 'function' ? requestIdleCallback(() => resolve(), { timeout: 3000 }) : void setTimeout(resolve, 300))
    void (async () => {
      // Wait until the active page has had time to settle before background-warming unvisited route chunks.
      await new Promise<void>(resolve => { startTimer = window.setTimeout(resolve, 3500) })
      for (const path of [...sidebarPaths, ...latest.current.newsletters.map(([path]) => path)]) {
        await visible()
        await idle()
        const { pathname, canAdminister, flowsOn, sendersOn } = latest.current
        if (stopped) return
        if (pathname.startsWith(path) || (!canAdminister && adminOnly.has(path)) || (path === '/flows' && !flowsOn) || (path === '/senders' && !sendersOn)) continue
        await preloadRouteChunk(path)
      }
    })()
    return () => { stopped = true; window.clearTimeout(startTimer); release?.(); warming.current = false }
  }, [regionReady])
  // Scroll: a new page starts at the top (filter and tab changes on the same page keep their place); Back and Forward
  // restore where that entry was left, waiting a moment for its (usually cached) content to be tall enough again.
  // The page card scrolls on a desktop; on a phone or tablet the document does, so the browser's bars collapse.
  const compact = useCompactShell()
  const navigationType = useNavigationType()
  const scrolls = useRef(new Map<string, number>())
  const lastPath = useRef(location.pathname)
  const scroller = () => compact ? document.scrollingElement as HTMLElement | null : content.current
  useEffect(() => {
    const el = scroller(), key = location.key, target: HTMLElement | Window | null = compact ? window : el
    if (!el || !target) return
    const save = () => { scrolls.current.set(key, el.scrollTop) }
    target.addEventListener('scroll', save, { passive: true })
    return () => target.removeEventListener('scroll', save)
  }, [location.key, compact])
  useLayoutEffect(() => {
    const el = scroller(), samePage = lastPath.current === location.pathname
    lastPath.current = location.pathname
    if (navigationType === 'POP') {
      const top = scrolls.current.get(location.key) ?? 0
      if (!el) return
      let frame = 0, tries = 0
      const apply = () => { el.scrollTop = top; if (Math.abs(el.scrollTop - top) > 1 && tries++ < 60) frame = requestAnimationFrame(apply) }
      const stop = () => cancelAnimationFrame(frame)
      apply()
      window.addEventListener('wheel', stop, { once: true, passive: true }); window.addEventListener('touchstart', stop, { once: true, passive: true })
      return () => { stop(); window.removeEventListener('wheel', stop); window.removeEventListener('touchstart', stop) }
    }
    if (samePage) return
    window.scrollTo(0, 0)
    content.current?.scrollTo(0, 0)
  }, [location.key])
  useEffect(() => {
    const preferred = regions.data?.defaultRegion
    if (!access.multiTenant && regions.data && !current && enabled.length) setRegionId(enabled.find(region => region.region === preferred)?.region ?? enabled[0].region)
  }, [access.multiTenant, regions.data, current, enabled, setRegionId])
  // "/" jumps to the page's search box, as in most list-heavy tools, unless you are already typing somewhere.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      // No shift check: some layouts type "/" with ⇧.
      if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey || event.defaultPrevented) return
      if (isTyping(event.target) || (event.target as Element | null)?.closest?.('[role="dialog"]')) return
      // A hidden search box (the docs' table of contents on a narrow screen) can't take focus: leave the key alone.
      const search = [...content.current?.querySelectorAll<HTMLInputElement>('input[type="search"]:not(:disabled)') ?? []].find(input => input.getClientRects().length > 0)
      if (!search) return
      event.preventDefault(); search.focus(); search.select()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])
  // ⇧P turns privacy mode (lib/privacy.ts) on or off, unless you are typing.
  useHotkey('p', togglePrivacy, { shift: true })
  // ⌘K (Ctrl+K, on a Mac too) opens or closes the command menu from a field as well, except inside the email editor,
  // where it is the editor's own.
  const [commandOpen, setCommandOpen] = useState(false)
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== 'k' || !(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey || event.defaultPrevented) return
      if (event.target instanceof HTMLElement && event.target.isContentEditable) return
      event.preventDefault(); setCommandOpen(open => !open)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])
  useRowKeys()
  // G then a letter, within a second, opens that page (goKeys), unless you are typing or a dialog or menu has focus.
  const go = useRef(navigate)
  go.current = navigate
  useEffect(() => {
    let armed = 0
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey || event.defaultPrevented || event.repeat || isTyping(event.target)) return
      if ((event.target as HTMLElement | null)?.closest?.('[role="dialog"], [role="menu"], [role="listbox"]')) return
      const key = event.key.toUpperCase()
      if (armed && Date.now() - armed < 1000) {
        armed = 0
        const path = Object.keys(goKeys).find(item => goKeys[item] === key)
        // G M is SMTP & IMAP, which exists only where the installation has a mail gateway (the sidebar's rule, read from
        // a ref so this listener keeps the current one).
        if (path && (path !== '/smtp-imap' || latest.current.mailGateway) && (path !== '/flows' || latest.current.flowsOn)) { event.preventDefault(); go.current(path) }
        return
      }
      armed = key === 'G' && !event.shiftKey ? Date.now() : 0
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])
  function changeRegion(id: string) {
    setRegionId(id)
    const parts = location.pathname.split('/').filter(Boolean)
    if (['logs', 'domains'].includes(parts[0])) {
      if (parts.length > 1) navigate(`/${parts[0]}`)
      else {
        const search = new URLSearchParams(location.search)
        search.delete('page')
        navigate({ pathname: location.pathname, search: search.toString() }, { replace: true })
      }
    }
  }
  // Members see every page: owner and admin ones carry a lock and open a short note on who can use them.
  const links: readonly NavItem[] = [...pages.flatMap(item => item[0] === '/campaigns' ? [...newsletters, item] : [item]), ...session?.identity?.operator || session?.identity?.staffSignIn ? staffLinks : session?.identity && !access.multiTenant ? selfHostedLinks : []]
  // An issue open in the composer or its review belongs to its newsletter: that item is marked, not Campaigns.
  const shown = useShownNewsletter(), issueOf = shown && location.pathname.startsWith('/campaigns/') ? newsletters.find(([path]) => path === `/newsletters/${encodeURIComponent(shown)}`)?.[0] ?? (newsletters[0]?.[0] === '/newsletters' ? '/newsletters' : null) : null
  // Your agents lives at /operator/agents (the address an agent's link carries) but belongs to Support, which opens it.
  const shownUnder = location.pathname === '/operator/agents' ? '/support' : issueOf
  const on = (path: string) => shownUnder ? path === shownUnder : undefined
  const locked = (path: string) => !access.canAdminister && adminOnly.has(path)
  const scoreHost = (scoreAbout.open || scoreAboutMounted) && <Suspense fallback={null}><ScoreAboutHost /></Suspense>
  const connectHost = (connecting || connectMounted) && <Suspense fallback={null}><ConnectAgentHost /></Suspense>
  const context = <>
    {access.multiTenant && <AccountSwitcher actions={false} />}
    {access.canAdminister && !access.multiTenant && <Select id="sidebar-view-region" aria-label="Viewing region" value={current?.region ?? ''} onValueChange={changeRegion} options={enabled.map(region => ({ value: region.region, label: region.region }))} disabled={regions.isPending || !enabled.length} placeholder={regions.isPending ? 'Loading regions…' : 'No enabled regions'} />}
    {access.canAdminister && !access.multiTenant && regions.isError && <Button variant="ghost" onClick={() => regions.refetch()}>Retry regions</Button>}
  </>
  // More's foot: the legal links, privacy mode and, self-hosted, the region's setup and SES's quota.
  const footer = <>
    <LegalFooterLinks />
    <TimeZoneToggle />
    <PrivacyToggle />
    {access.canAdminister && !access.multiTenant && needsProvisioning && <Link className="sidebar-setup" to={`/settings?region=${encodeURIComponent(regionId)}`}><span>Region needs provisioning</span><span className="sidebar-setup-action">Set up {regionId} →</span></Link>}
    <div className="sidebar-quota">{!access.canAdminister || access.multiTenant ? null : quota?.sentLast24Hours != null && quota.max24HourSend != null ? <>
      <div className="quota-label"><span>SES · 24h</span><span>{percent(quota.sentLast24Hours / Math.max(1, quota.max24HourSend), 0)}</span></div>
      {quota.max24HourSend > 0 && <Meter className="quota-meter" max={quota.max24HourSend} value={quota.sentLast24Hours} label="SES daily quota used" />}
      <span>{number(quota.sentLast24Hours)} / {number(quota.max24HourSend)} sent</span>
    </> : discovery.isFetching ? <><div className="quota-label"><span>Checking SES…</span><Skeleton width={28} /></div><Skeleton height={3} /><SkeletonText lineHeight={18} /></> : needsProvisioning ? null : <><span>SES · {discovery.isError ? 'Check failed' : label(current?.discoveryStatus ?? 'not_discovered')}</span><Link to="/settings">Set up SES</Link></>}</div>
  </>
  // ⌘K lists every page of the navigation in the tabs' order, each with its G shortcut.
  const commandLinks: readonly NavItem[] = links
  const commands = useMemo<Command[]>(() => commandLinks.map(([path, title]) => ({ id: commandId(path), path, title, section: 'Pages', icon: glyphOf(path), words: pageWords[path.startsWith('/newsletters') ? '/newsletters' : path], locked: locked(path),
    shortcut: goKeys[path] ? { keys: ['G', goKeys[path]], label: `G then ${goKeys[path]}` } : undefined, run: () => navigate(path) })), [commandLinks.map(([path, title]) => `${path}:${title}`).join('\n'), access.canAdminister, navigate]) // eslint-disable-line react-hooks/exhaustive-deps
  const ordered = groups.flatMap(([name]) => links.filter(([path]) => groupOf(path) === name))
  // The sidebar's rows, built only from /v1/me and the workspace's access, which are there at the first render: no row
  // waits on a later answer, so none arrives under the others and moves them.
  const identity = session?.identity
  const ownAws = identity?.connection?.kind === 'byo' || identity?.byo === true
  const staff = Boolean(identity?.operator || identity?.staffSignIn)
  const entries = sidebarEntries(ordered, { canAdminister: access.canAdminister, hosted: access.multiTenant, ownAws, staff, uiNotes: canNote }, glyphOf, locked)
  const place = sidebarPlace(entries, location, shownUnder)
  // Docs pages name themselves (features/docs). Staff links (including Glass) are absent from `entries` for non-staff,
  // so anyone else sees the generic title there; /newsletters and /newsletters/new aren't listed while 0–3 newsletters show inline.
  const pageTitle = place.row?.label ?? (location.pathname === '/newsletters' || location.pathname === '/newsletters/new' ? 'Newsletters' : productName.toLowerCase())
  useEffect(() => {
    if (location.pathname === '/docs' || location.pathname.startsWith('/docs/')) return
    document.title = `${pageTitle} · ${productName.toLowerCase()}`
  }, [location.pathname, location.search, location.hash, shownUnder, pageTitle])
  const [sidebarHidden, toggleSidebar] = useSidebarHidden()
  const overlays = <><AgentWaiting connectOpen={connecting} />{connectHost}{support.mode && <SupportHost chat={support} />}{notesOn && <UiNotesLayer />}<CommandMenu open={commandOpen} onOpenChange={setCommandOpen} pages={commands} help={help} signOut={signOut} /></>
  // Notices are the shell's, under the bar (the tabs below 900 px) and over the page: in one place on every page, so going from one page to
  // another never moves them (a page's own padding would: Overview's and Logs' run edge to edge, the rest keep a margin).
  const notices = <div className="app-notices">{session?.notice && <div className="page-notice"><Alert tone="danger" title="Invitation not accepted" onDismiss={session.dismissNotice}>{session.notice}</Alert></div>}<Notices /></div>
  const main = <main ref={content} id="main-content" className="page-surface" tabIndex={-1}>
    <ChunkFallback.Provider value={<RouteSkeleton />}><Suspense fallback={<RouteSkeleton />}>
      {needsRegion && regions.isError && !regions.data ? <ErrorState error={regions.error} onRetry={() => regions.refetch()} />
        : needsRegion && (regions.isPending ? !regionId : !current && enabled.length > 0) ? <RouteSkeleton />
        : needsRegion && regions.data && !enabled.length ? <EmptyState title="No enabled regions" action={!access.multiTenant && <Link to="/settings">Set up SES</Link>} />
        : <PageErrorBoundary resetKey={location.key}><Outlet /></PageErrorBoundary>}
    </Suspense></ChunkFallback.Provider>
  </main>
  // `app-shell--support`: pages keep their last line clear of the corner's launcher (styles/app.css).
  // Below 900 px (`app-shell--compact`) the bar is on the frame over the panel and its row of tabs, and the document
  // scrolls, so the browser's bars collapse. From 900 px the sidebar stands beside the panel and the bar is the panel's
  // first row. The panel, its notices and the page keep their places in both, so crossing 900 px never remounts the page.
  const shellClass = ['app-shell', support.mode && 'app-shell--support', compact && 'app-shell--compact'].filter(Boolean).join(' ')
  const wordmark = <NavLink className="wordmark" to="/overview" aria-label={`${productName.toLowerCase()} overview`}><NightmailWordmark /></NavLink>
  const toggleLabel = sidebarHidden ? 'Show sidebar' : 'Hide sidebar'
  // Where the page sits in the sidebar: its group, then its row, which links to the row's page from any deeper address.
  const crumb = place.row, crumbClass = crumb?.name ? 'topbar__crumb topbar__crumb-name' : 'topbar__crumb'
  const crumbs = crumb && <>
    {place.group && <><span key={place.group.key} className="topbar__crumb">{place.group.label}</span><span key={`${place.group.key}/`} className="topbar__crumb-sep" aria-hidden="true">/</span></>}
    {location.pathname === crumb.to.split(/[?#]/)[0]
      ? <span key={crumb.key} className={crumbClass} aria-current="page" title={crumb.name ? crumb.label : undefined}>{crumb.label}</span>
      : <Link key={crumb.key} className={crumbClass} to={crumb.to} title={crumb.name ? crumb.label : undefined}>{crumb.label}</Link>}
  </>
  return <div className={shellClass}>
    <a className="skip-link" href="#main-content">Skip to content</a>
    {compact ? <header className="topbar">
      {wordmark}
      <span className="topbar__divider" aria-hidden="true" />
      <div className="topbar__context">{context}</div>
      <div className="topbar__end">
        <button type="button" className="command-trigger" aria-haspopup="dialog" aria-keyshortcuts="Meta+K Control+K" title="Search or jump" onClick={() => setCommandOpen(true)}><Icon icon={Search} size="md" /><span className="sr-only">Search or jump…</span><Kbd>{commandKey}</Kbd></button>
        <ShellMenu compact={compact} footer={footer} score={access.multiTenant ? <div className="sidebar-score-slot"><SidebarScore /></div> : null} actions={{ help, preloadHelp: support.preload }} />
      </div>
    </header>
      : <ShellSidebar entries={entries} place={place} hidden={sidebarHidden} onSearch={() => setCommandOpen(true)} intent={intent}
        head={access.multiTenant || access.canAdminister ? context : wordmark} />}
    {scoreHost}
    <div className="app-panel">
      {/* Members see every page: owner and admin ones carry a lock and explain who can use them. */}
      {compact ? <div className="app-tabs"><ShellTabs links={ordered} on={on} locked={locked} intent={intent} /></div>
        : <header className="topbar">
          <button type="button" className="topbar__toggle" aria-label={toggleLabel} title={toggleLabel} aria-controls={SIDEBAR_ID} aria-expanded={!sidebarHidden} onClick={toggleSidebar}><Icon icon={PanelLeft} /></button>
          <nav className="topbar__crumbs" aria-label="Breadcrumb">{crumbs}</nav>
          <div className="topbar__end">
            {/* The sender score keeps one place and size in every state, so nothing beside it moves when it loads. */}
            {access.multiTenant && <div className="topbar-score"><SidebarScore /></div>}
            {/* Help is in the bar, so it never lies over the page; on a phone or tablet it is in More. */}
            {support.mode && <SupportLauncher chat={support} />}
            <ShellMenu compact={false} footer={footer} score={null} actions={{ help, preloadHelp: support.preload }} />
          </div>
        </header>}
      {notices}
      {main}
    </div>
    {overlays}
  </div>
}

// Every page as a tab, in one row that scrolls sideways when it must (styles/app.css, .app-tabs). The tab of the page
// shown is scrolled into view before the row is painted, so it never opens on a row that hides where you are. While
// the row is longer than its place, More stands at its end and lists the pages out of view (a menu; a sheet on a phone).
function ShellTabs({ links, on, locked, intent }: { links: readonly NavItem[]; on: (path: string) => boolean | undefined; locked: (path: string) => boolean; intent: ReturnType<typeof useRouteIntent> }) {
  const list = useRef<HTMLElement>(null)
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const order = links.map(([path]) => path).join('\n')
  // The paths of the tabs not wholly in view, in the row's order; empty while every tab fits.
  const [hidden, setHidden] = useState('')
  useLayoutEffect(() => {
    const row = list.current
    if (!row) return
    const reach = () => {
      const tab = row.querySelector<HTMLElement>('.app-tab.active')
      if (!tab || row.scrollWidth - row.clientWidth <= 1) return
      const inset = 48, left = tab.offsetLeft - inset, right = tab.offsetLeft + tab.offsetWidth + inset - row.clientWidth
      if (row.scrollLeft > left) row.scrollLeft = left; else if (row.scrollLeft < right) row.scrollLeft = right
    }
    const measure = () => {
      // Against the whole row's place (More's too), so More arriving or leaving never changes the answer.
      const room = row.parentElement!.clientWidth, fits = row.scrollWidth <= room
      const box = row.getBoundingClientRect()
      const out = fits ? [] : [...row.querySelectorAll<HTMLElement>('.app-tab')].filter(tab => { const at = tab.getBoundingClientRect(); return at.left < box.left - 1 || at.right > box.right + 1 }).map(tab => tab.dataset.path!)
      setHidden(out.join('\n'))
    }
    measure(); reach(); measure()
    const observer = new ResizeObserver(() => { measure(); reach(); measure() })
    observer.observe(row.parentElement!)
    let frame = 0
    const scrolled = () => { cancelAnimationFrame(frame); frame = requestAnimationFrame(measure) }
    row.addEventListener('scroll', scrolled, { passive: true })
    return () => { observer.disconnect(); row.removeEventListener('scroll', scrolled); cancelAnimationFrame(frame) }
  }, [pathname, order])
  // The line under the page shown: placed by layout under its words (left and width, which the browser snaps to whole
  // pixels), and slid there from where it was when the page changes (220 ms, the Console's curve; not under reduced motion).
  const line = useRef<HTMLSpanElement>(null), lineAt = useRef<{ left: number; width: number } | null>(null)
  useLayoutEffect(() => {
    const row = list.current, bar = line.current
    if (!row || !bar) return
    const place = (animate: boolean) => {
      const words = row.querySelector<HTMLElement>('.app-tab.active .app-tab__title'), tab = words?.parentElement
      const at = words && tab ? { left: tab.offsetLeft + words.offsetLeft, width: words.offsetWidth } : null
      const was = lineAt.current
      if (at && was && at.left === was.left && at.width === was.width) return
      const from = animate && at && was ? (() => { const box = row.getBoundingClientRect(), now = bar.getBoundingClientRect(); return { left: now.left - box.left + row.scrollLeft, width: now.width } })() : null
      bar.getAnimations().forEach(running => running.cancel())
      lineAt.current = at
      bar.style.opacity = at ? '1' : '0'
      row.toggleAttribute('data-lined', true)
      if (!at) return
      Object.assign(bar.style, { left: `${at.left}px`, width: `${at.width}px` })
      if (from && at.width > 0 && from.width > 0 && !matchMedia('(prefers-reduced-motion: reduce)').matches)
        bar.animate([{ transformOrigin: '0 0', transform: `translateX(${from.left - at.left}px) scaleX(${from.width / at.width})` }, { transformOrigin: '0 0', transform: 'none' }], { duration: 220, easing: 'cubic-bezier(.77, 0, .175, 1)' })
    }
    place(true)
    // The words' widths change once the web font arrives, and the row's when the window does.
    const observer = new ResizeObserver(() => place(false))
    observer.observe(row)
    void document.fonts?.ready.then(() => place(false))
    return () => observer.disconnect()
  }, [pathname, order])
  const more = hidden ? links.filter(([path]) => hidden.split('\n').includes(path)) : []
  // The row's place for More is kept while the row is longer than its place, whichever tabs are out of view just now.
  const [long, setLong] = useState(false)
  useLayoutEffect(() => { const row = list.current; if (row) setLong(row.scrollWidth > row.parentElement!.clientWidth) }, [hidden, order])
  return <>
    <nav ref={list} className="app-tabs__list" aria-label="Main navigation"><span ref={line} className="app-tabs__line" aria-hidden="true" />{links.map(([path, title]) => <Nav key={path} className="app-tab" data-path={path} to={path} on={on(path)} {...locked(path) ? lockedProps : intent(path)}>
      <span className="app-tab__title" data-text={title}>{title}</span>{locked(path) && <Icon icon={Lock} size="xs" label="Owners and admins only" />}
    </Nav>)}</nav>
    {(long || more.length > 0) && <div className="app-tabs__more"><DropdownMenu label="More pages" title="More pages" trigger={<IconButton size="sm" label="More pages"><Icon icon={ChevronsRight} size="md" /></IconButton>}
      items={more.map(([path, title]) => ({ label: title, onSelect: () => navigate(path), icon: locked(path) ? <Lock /> : undefined }))} /></div>}
  </>
}

// A page that fails to render takes only the page down: the sidebar or tab bar stays, and going anywhere else or Try
// again renders it afresh. App's boundary remains the last resort for the shell itself.
class PageErrorBoundary extends Component<{ resetKey: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  componentDidUpdate(previous: { resetKey: string }) { if (this.state.failed && previous.resetKey !== this.props.resetKey) this.setState({ failed: false }) }
  render() {
    if (!this.state.failed) return this.props.children
    return <EmptyState headingAs="h1" title="This page couldn’t load" action={<div className="cluster"><Button onClick={() => this.setState({ failed: false })}>Try again</Button><Link to="/overview">Return to overview</Link></div>} />
  }
}

// More, at the top bar's end: what the shell offers that isn't a page. A menu from 900 px; below it a sheet, opened as a
// history entry of its own, so Back (or a swipe back) closes it instead of leaving the page.
const issued = new Set<string>()
// On a phone or tablet the sheet also has Help and the sender score card: each row closes More, then acts.
type MoreActions = { help: (() => void) | null; preloadHelp: () => void }
function ShellMenu({ compact, footer, score, actions }: { compact: boolean; footer: ReactNode; score: ReactNode; actions: MoreActions }) {
  const location = useLocation(), navigate = useNavigate(), moreButton = useRef<HTMLButtonElement>(null)
  const session = useSession(), access = useWorkspaceAccess(), toast = useToast(), client = useQueryClient(), memberships = useMembershipCache()
  const identity = session?.identity
  const { theme, toggleTheme } = useTheme()
  const themeLabel = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode', themeGlyph = theme === 'dark' ? Sun : Moon
  const [menuOpen, setMenuOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const opening = useRef(false)
  // Only an entry opened in this visit counts: a reload on it shows the page, not a stale sheet.
  const token = (location.state as { more?: string } | null)?.more
  const open = compact && Boolean(token && issued.has(token))
  const list = useAccounts(access.multiTenant && (menuOpen || open))
  const loadAccounts = () => client.fetchQuery({ queryKey: accountsKey, queryFn: ({ signal }) => accountApi.list(signal), staleTime: 30_000 })
  const intent = () => { if (access.multiTenant) void loadAccounts().catch(() => {}) }
  const notesOn = useUiNotesMode(identity?.uiNotes === true)
  const self: ConnectedAccount | null = identity
    ? { id: identity.id, name: identity.name ?? '', email: identity.email, workspaces: identity.workspaces ?? [] }
    : null
  const accounts = self ? withOwnAccount(self, list.data) : []
  const limit = list.data?.limit ?? 5
  const multiAccount = accounts.length > 1
  const full = accounts.length >= limit
  // The menu or sheet itself takes focus when it opens, and an address reveals while focus is on anything that holds it:
  // focus the first action instead, so the account's address stays masked until it is pointed at.
  useEffect(() => {
    if (compact ? !open : !menuOpen) return
    const frame = requestAnimationFrame(() => {
      const container = document.querySelector<HTMLElement>(compact ? '.more-sheet' : '.shell-menu')
      container?.querySelector<HTMLElement>(compact ? '.more-sheet__link' : '[role="menuitem"]')?.focus({ preventScroll: true })
    })
    return () => cancelAnimationFrame(frame)
  }, [menuOpen, open, compact])
  async function show() {
    if (opening.current) return
    opening.current = true
    try {
      if (access.multiTenant) { try { await loadAccounts() } catch { /* The sheet still opens with this tab's account. */ } }
      const next = `${Date.now()}:${Math.random()}`
      issued.add(next)
      navigate({ pathname: location.pathname, search: location.search, hash: location.hash }, { state: { more: next } })
    } finally { opening.current = false }
  }
  const close = () => { if (open) navigate(-1) }
  async function run(action: () => Promise<void> | void, failure: string) {
    setMenuOpen(false)
    if (open) close()
    setBusy(true)
    try { await action() }
    catch (error) { if (isAbortError(error)) return; toast(errorText(error, failure), 'error'); void memberships.refresh() }
    finally { setBusy(false) }
  }
  const addAccount = () => {
    if (full) toast(`Up to ${limit} accounts. Sign out of one first.`, 'error')
    else session!.addAccount()
  }
  const avatar = <AccountAvatar name={identity?.name} email={identity?.email} size="round" />
  if (!compact) return <DropdownPrimitive.Root open={menuOpen} onOpenChange={next => { setMenuOpen(next); if (next) intent() }}>
    <DropdownPrimitive.Trigger asChild><IconButton className="topbar__button" label="More" onPointerEnter={intent} onPointerDown={intent} onFocus={intent}>{avatar}</IconButton></DropdownPrimitive.Trigger>
    <DropdownPrimitive.Portal><DropdownPrimitive.Content align="end" sideOffset={6} collisionPadding={8} className="ui-popover ui-menu shell-menu" data-private>
      {self && (self.email || self.name) && <>
        <DropdownPrimitive.Label className="account-menu__label"><AccountLabel account={self} /></DropdownPrimitive.Label>
        <DropdownPrimitive.Separator className="ui-menu-separator" />
      </>}
      <DropdownPrimitive.Item className="ui-menu-item" onPointerEnter={preloadConnectAgent} onFocus={preloadConnectAgent} onSelect={openConnectAgent}><span className="ui-menu-icon"><Bot /></span>Connect your agent</DropdownPrimitive.Item>
      <DropdownPrimitive.Item className="ui-menu-item" onSelect={toggleTheme}><span className="ui-menu-icon"><Icon icon={themeGlyph} /></span>{themeLabel}</DropdownPrimitive.Item>
      {identity?.uiNotes === true && <DropdownPrimitive.Item className="ui-menu-item" data-analytics="account/ui-notes" onSelect={() => toggleUiNotesMode()}>
        <span className="ui-menu-icon"><StickyNote /></span>
        <span className="account-menu__toggle">UI notes<span className="account-menu__toggle-state">{notesOn ? 'On' : 'Off'}<Kbd>⇧N</Kbd></span></span>
      </DropdownPrimitive.Item>}
      <DropdownPrimitive.Separator className="ui-menu-separator" />
      {/* A link in the foot leaves the menu behind. */}
      <div className="shell-menu__footer" onClick={event => { if ((event.target as HTMLElement).closest('a')) setMenuOpen(false) }}>{footer}</div>
      {access.multiTenant && self && <>
        <DropdownPrimitive.Separator className="ui-menu-separator" />
        <DropdownPrimitive.Item className="ui-menu-item" disabled={busy} data-analytics="account/add" onSelect={addAccount}><span className="ui-menu-icon"><UserPlus /></span>Add account</DropdownPrimitive.Item>
        <DropdownPrimitive.Item className="ui-menu-item" disabled={busy} data-analytics="account/sign-out" onSelect={() => void run(() => session!.signOutAccount(self.id), 'Couldn’t sign out.')}><span className="ui-menu-icon"><LogOut /></span>Sign out</DropdownPrimitive.Item>
        {multiAccount && <DropdownPrimitive.Item className="ui-menu-item ui-menu-item--danger" disabled={busy} data-analytics="account/sign-out-all" onSelect={() => void run(() => session!.signOutAll(), 'Couldn’t sign out.')}><span className="ui-menu-icon"><LogOut /></span>Sign out of all accounts</DropdownPrimitive.Item>}
      </>}
    </DropdownPrimitive.Content></DropdownPrimitive.Portal>
  </DropdownPrimitive.Root>
  return <>
    <IconButton ref={moreButton} className="topbar__button" label="More" aria-haspopup="dialog" aria-expanded={open} onPointerEnter={intent} onPointerDown={intent} onFocus={intent} onClick={() => void show()}>{avatar}</IconButton>
    <Sheet open={open} onOpenChange={next => { if (!next) close() }} title="More" hideTitle className="more-sheet" returnFocus={moreButton}>
      {self && (self.email || self.name) && <div className="more-sheet__account" data-private><AccountLabel account={self} /></div>}
      <div className="more-sheet__links more-sheet__actions">
        <button type="button" className="more-sheet__link" onPointerDown={preloadConnectAgent} onClick={() => { close(); openConnectAgent() }}><span className="more-sheet__icon" aria-hidden="true"><Icon icon={Bot} size="lg" /></span>Connect your agent</button>
        <button type="button" className="more-sheet__link" onClick={toggleTheme}><span className="more-sheet__icon" aria-hidden="true"><Icon icon={themeGlyph} size="lg" /></span>{themeLabel}</button>
        {identity?.uiNotes === true && <button type="button" className="more-sheet__link" data-analytics="account/ui-notes" onClick={() => { close(); toggleUiNotesMode() }}><span className="more-sheet__icon" aria-hidden="true"><Icon icon={StickyNote} size="lg" /></span><span className="account-menu__toggle">UI notes<span className="account-menu__toggle-state">{notesOn ? 'On' : 'Off'}</span></span></button>}
        {actions.help && <button type="button" className="more-sheet__link" onPointerDown={actions.preloadHelp} onClick={() => { close(); actions.help!() }}><span className="more-sheet__icon" aria-hidden="true"><Icon icon={MessageCircleQuestionMark} size="lg" /></span>Help</button>}
      </div>
      <div className="more-sheet__footer" onClick={event => { if ((event.target as HTMLElement).closest('a')) close() }}>{footer}{score}</div>
      {access.multiTenant && self && <div className="more-sheet__links more-sheet__account-actions" data-private>
        <button type="button" className="more-sheet__link" disabled={busy} data-analytics="account/add" onClick={() => { close(); addAccount() }}><span className="more-sheet__icon" aria-hidden="true"><Icon icon={UserPlus} size="lg" /></span>Add account</button>
        <button type="button" className="more-sheet__link" disabled={busy} data-analytics="account/sign-out" onClick={() => void run(() => session!.signOutAccount(self.id), 'Couldn’t sign out.')}><span className="more-sheet__icon" aria-hidden="true"><Icon icon={LogOut} size="lg" /></span>Sign out</button>
        {multiAccount && <button type="button" className="more-sheet__link more-sheet__link--danger" disabled={busy} data-analytics="account/sign-out-all" onClick={() => void run(() => session!.signOutAll(), 'Couldn’t sign out.')}><span className="more-sheet__icon" aria-hidden="true"><Icon icon={LogOut} size="lg" /></span>Sign out of all accounts</button>}
      </div>}
    </Sheet>
  </>
}
