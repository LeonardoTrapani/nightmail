import { useCallback, useEffect, useRef } from 'react'
import { useQueryClient, type QueryClient } from '@tanstack/react-query'
import { rememberedPageSize } from '../lib/pagination'
import { routeHandle } from '../lib/routes'
import { useApi, useLogsVisibility, useRegion, useSession, useWorkspaceAccess } from './context'
import { queries, type QueryDef } from './queries'
import { firstOverview, overviewQuery } from '../features/inbound/overview'
import type { Api } from './types'
import { openApiQuery } from '../features/docs/openapi'
import { latestRequest } from '../features/overview/latest'
import { keptRangeStart } from '../features/logs/range'
import { issuesRequest, useNewsletters } from '../features/newsletters/shared'
import { flowQueries } from './flows'
import { senderQueries } from './senders'
import { operatorApi } from './operator'
import { prefetchAddressOptions } from './addresses'

// A warmed result stays fresh this long, so repeated hovers and the idle sweep never refetch it.
const FRESH = 30_000
export const sidebarPaths = ['/overview', '/logs', '/receiving', '/campaigns', '/audience', '/flows', '/domains', '/api-keys', '/senders', '/smtp-imap', '/settings'] as const
export const bootPrefetchPaths = new Set<string>([...sidebarPaths, '/docs', '/operator', '/glass'])

// newsletters: whether the workspace has any (Campaigns then leaves their issues out).
type Scope = { regionId: string; multiTenant: boolean; canAdminister: boolean; newsletters: boolean; logsVisibility: string | null; mailGateway: boolean; flows: boolean; senders: boolean; operator: boolean }
/** Preloads only the JS chunk for a route (no API requests): used by the idle sweep so opening one page never scans every other page's data. */
export const preloadRouteChunk = (path: string) => routeHandle(path).handle.preload?.().catch(() => {}) ?? Promise.resolve()

// The first screen of the page currently opening (cold load). Never runs multi-page loops.
function firstScreen(path: string, { regionId, multiTenant, canAdminister, newsletters, logsVisibility, mailGateway, flows, senders }: Scope): QueryDef<unknown>[] {
  const scoped = multiTenant || Boolean(regionId)
  // One newsletter's page: the newsletter with its readers, and its newest issues.
  const newsletter = /^\/newsletters\/(?!new$)([^/]+)$/.exec(path)?.[1]
  if (newsletter) { const id = decodeURIComponent(newsletter); return [queries.newsletter(id), queries.campaigns(issuesRequest(id))] }
  switch (path) {
    case '/overview': return scoped ? [queries.overview(regionId, '24h', 'all'), queries.recentCampaigns(regionId), queries.senderScore(), queries.logs(latestRequest(regionId)), ...(canAdminister ? [queries.overviewSetup(), queries.inboundDomains()] : [])] : []
    case '/logs': { const pageSize = rememberedPageSize('logs'); return scoped && pageSize && logsVisibility ? [queries.logs({ regionId, direction: 'all', search: '', status: undefined, stream: undefined, from: keptRangeStart('30d'), page: 1, pageSize }, logsVisibility)] : [] }
    // Mail routing: overview is prefetched here; FlowPanel's infinite address options are prefetched alongside it below.
    case '/receiving': return [overviewQuery(firstOverview) as QueryDef<unknown>]
    case '/campaigns': return [queries.campaigns(campaignsRequest(newsletters))]
    case '/newsletters': return [queries.newsletters()]
    case '/audience': { const pageSize = rememberedPageSize('contacts'); return [queries.audienceLists(), ...(pageSize ? [queries.contacts({ page: 1, pageSize, search: '', status: '', listId: '' })] : [])] }
    // Self-hosted domain reads call SES for every identity (the list refreshes by default), so only hosted workspaces warm it.
    case '/domains': return multiTenant && canAdminister ? [queries.domains(regionId, 1)] : []
    case '/api-keys': return canAdminister ? [queries.keys(undefined, false), queries.agents(false), queries.appPasswords()] : []
    // SMTP & IMAP: the app passwords under its IMAP settings (the settings themselves come with the session).
    case '/smtp-imap': return canAdminister && mailGateway ? [queries.appPasswords()] : []
    // Flows: the list's first page, only where the installation has flows on.
    case '/flows': return flows ? [flowQueries.list() as QueryDef<unknown>] : []
    // Senders: the list's first page, only where the installation has senders on, and only for who may manage them.
    case '/senders': return senders && canAdminister ? [senderQueries.list() as QueryDef<unknown>] : []
    // Self-hosted settings load their own region and workspace data; hosted memberships come with the session (/v1/me).
    case '/settings': return !multiTenant || !canAdminister ? [] : [queries.connection(), queries.webhooks(), queries.workspaceMembers(), queries.workspaceInvitations()]
    default: return []
  }
}

// Reads safe to warm on an 80 ms hover/focus: warms each tab's first-screen reads while omitting write-on-GET
// endpoints (/v1/newsletters/:id) and multi-page loops.
function hoverQueries(path: string, scope: Scope): QueryDef<unknown>[] {
  const newsletter = /^\/newsletters\/(?!new$)([^/]+)$/.exec(path)?.[1]
  if (newsletter) return [queries.campaigns(issuesRequest(decodeURIComponent(newsletter)))]
  return firstScreen(path, scope)
}

/** The Campaigns page's first request. With newsletters, their issues are on their own pages, not here. */
export const campaignsRequest = (newsletters: boolean) => ({ search: '', archived: false, status: undefined, page: 1, pageSize: 10, ...(newsletters ? { newsletter: false } : {}) })

export function prefetchQueries(cache: QueryClient, api: Api, defs: QueryDef<unknown>[]) {
  return Promise.allSettled(defs.map(query => cache.prefetchQuery({ queryKey: ['nightmail', ...query.key], queryFn: ({ signal }) => query.read(api, signal), staleTime: FRESH })))
}

// Warms a few queries for the current API (GET only; anything fresh or in flight is skipped).
export function usePrefetchQueries() {
  const cache = useQueryClient()
  const api = useApi()
  return useCallback((defs: QueryDef<unknown>[]) => prefetchQueries(cache, api, defs), [cache, api])
}

// Loads a sidebar page's code and warms its queries. mode='active' warms full first-screen queries for the page
// currently opening; mode='hover' warms only cheap single-page queries (never heavy aggregates or write-on-GET).
export function usePrefetchRoute(mode: 'active' | 'hover' = 'active') {
  const cache = useQueryClient()
  const api = useApi()
  const { regionId } = useRegion()
  const { multiTenant, canAdminister } = useWorkspaceAccess()
  const logsVisibility = useLogsVisibility()
  const newsletters = useNewsletters().length > 0
  const identity = useSession()?.identity, mailGateway = Boolean(identity?.mailServers), flows = identity?.flows === true, senders = identity?.senders === true, operator = Boolean(identity?.operator)
  return useCallback(async (path: string) => {
    const chunk = preloadRouteChunk(path)
    const defs = (mode === 'hover' ? hoverQueries : firstScreen)(path, { regionId, multiTenant, canAdminister, newsletters, logsVisibility, mailGateway, flows, senders, operator })
    const data = defs.length ? prefetchQueries(cache, api, defs) : undefined
    const addresses = path === '/receiving' ? prefetchAddressOptions(cache, api).catch(() => {}) : undefined
    // Warm the public definition only. The mounted Docs page can walk all 50 pages of sending domains.
    const docs = path === '/docs' || path.startsWith('/docs/') ? cache.prefetchQuery(openApiQuery) : undefined
    // Operator and Glass use their own query keys outside ['nightmail', ...].
    const staff = operator && path === '/operator'
      ? cache.prefetchQuery({ queryKey: ['operator', 'queue', '', ''], queryFn: ({ signal }) => operatorApi.queue({}, signal), staleTime: FRESH })
      : operator && path === '/glass'
        ? Promise.allSettled([
            cache.prefetchQuery({ queryKey: ['operator', 'glass'], queryFn: ({ signal }) => operatorApi.glass(signal), staleTime: 4_000 }),
            cache.prefetchQuery({ queryKey: ['operator', 'glass', 'activity'], queryFn: ({ signal }) => operatorApi.glassActivity(undefined, signal), staleTime: 4_000 }),
          ])
        : undefined
    await Promise.all([chunk, data, addresses, docs, staff])
  }, [cache, api, mode, regionId, multiTenant, canAdminister, newsletters, logsVisibility, mailGateway, flows, senders, operator])
}

const MAX_INTENT_INFLIGHT = 2
const saveDataEnabled = () => Boolean((navigator as { connection?: { saveData?: boolean } }).connection?.saveData)

// Hover/focus/touch intent: a pointer or keyboard focus resting on a tab for 80 ms (never a sweep across the row)
// or a press/touch start warms that route's chunk and first-screen queries. Bounded to avoid prefetch storms and
// disabled when the user enabled Data Saver (navigator.connection.saveData).
export function useRouteIntent() {
  const prefetchHover = usePrefetchRoute('hover')
  const prefetchActive = usePrefetchRoute('active')
  const timer = useRef<number | undefined>(undefined)
  const inFlight = useRef(new Set<string>())
  useEffect(() => () => window.clearTimeout(timer.current), [])
  const run = (path: string, immediate: boolean) => {
    if (saveDataEnabled() || inFlight.current.has(path)) return
    if (!immediate && inFlight.current.size >= MAX_INTENT_INFLIGHT) return
    inFlight.current.add(path)
    void (immediate ? prefetchActive(path) : prefetchHover(path)).finally(() => { inFlight.current.delete(path) })
  }
  const schedule = (path: string) => {
    window.clearTimeout(timer.current)
    if (saveDataEnabled()) return
    timer.current = window.setTimeout(() => run(path, false), 80)
  }
  const cancel = () => window.clearTimeout(timer.current)
  const press = (path: string) => { window.clearTimeout(timer.current); run(path, true) }
  return (path: string) => ({
    onPointerEnter: () => schedule(path),
    onPointerLeave: cancel,
    onPointerDown: () => press(path),
    onTouchStart: () => press(path),
    onFocus: () => schedule(path),
    onBlur: cancel,
  })
}
