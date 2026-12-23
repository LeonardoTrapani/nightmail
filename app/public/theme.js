// The dashboard's storage keys were bane.* before the rename. Before anything reads them, each moves to its nightmail.*
// name, so the theme, privacy mode, region and this tab's account carry over. Once the nightmail.* name exists it wins:
// a bane.* key seen later was written by a tab still on the old build, and is dropped. The workspace choice is never
// carried over, so a stale one can't send this tab's requests to another workspace: the tab picks it as on a first
// visit (the server's choice, then remembered). features/support still keeps its conversations under bane.support.*.
// Remove after rename cleanup.
;(() => {
  for (const area of ['localStorage', 'sessionStorage']) {
    let storage, old = []
    try { storage = window[area]; for (let i = 0; i < storage.length; i++) old.push(storage.key(i)) } catch { continue }
    for (const key of old) {
      if (!key?.startsWith('bane.') || key.startsWith('bane.support.')) continue
      const name = 'nightmail.' + key.slice('bane.'.length)
      try {
        if (!key.startsWith('bane.workspace') && storage.getItem(name) === null) storage.setItem(name, storage.getItem(key))
        storage.removeItem(key)
      } catch {}
    }
  }
})()

// A page painted at build time (home.html, app/home-tv.ts; app/painted-page.ts's pages) can't tell its reader, so what
// differs for someone signed in is in it twice: the homepage's way in, and the public bar's action (components/
// PublicHeader.tsx). Where this browser has signed in, as far as data/live.ts's sessionLikely can tell (the same test),
// it is marked (data-member) before the first paint and the page's CSS shows the member's, Open dashboard, so the app
// taking over moves nothing.
;(() => {
  const set = document.currentScript?.dataset
  if (set?.home === undefined && set?.plain === undefined) return
  try {
    const hint = localStorage.getItem('nightmail.session')
    if (hint === 'in' || (hint === null && (localStorage.getItem('nightmail.dashboard-ready') !== null || sessionStorage.getItem('nightmail.account') !== null))) document.documentElement.dataset.member = ''
  } catch {}
})()

// home.html's first screen (app/home-tv.ts) is the plain homepage's: off at any other address, and where "/" shows
// something else (an invitation, another account, ?home=). (Only home.html's script tag has data-home.)
;(() => {
  if (!document.currentScript?.hasAttribute('data-home')) return
  const query = new URLSearchParams(location.search)
  if (location.pathname !== '/' || ['invitation', 'account', 'home'].some(name => query.has(name))) document.documentElement.dataset.shell = 'off'
})()

// A painted page (app/painted-page.ts: the price pages, the legal and docs pages) is drawn at build time for its
// plain address, so the app draws it instead, from the start (app/painted-boot.js), wherever the address could change what
// it shows: a query key the app may read (the calculator's sizes, ?auth=, ?invitation=, ?account=), or the hash its
// script tag names (data-plain). A tracking key (utm_*, gad_*, ref, a click ID) is read by no page, so it never does: whoever
// follows a tagged link, crawler or reader, gets the same painted page. A page painted for an address (data-origin: the
// docs pages, whose examples name it) is the app's anywhere else. A page painted for visitors (data-members) is the
// app's from the start too where this browser has signed in (data-member, above), so a member gets the app as before.
;(() => {
  const set = document.currentScript?.dataset
  if (set?.plain === undefined) return
  const tracking = name => name.startsWith('utm_') || name.startsWith('gad_') || ['ref', 'ref_src', 'gclid', 'gbraid', 'wbraid', 'dclid', 'fbclid', 'msclkid', 'twclid', 'ttclid', 'rdt_cid', '_gl', 'li_fat_id', 'mc_cid', 'mc_eid', 'igshid', 'yclid', 'srsltid', '_hsenc', '_hsmi'].includes(name)
  if ([...new URLSearchParams(location.search).keys()].some(name => !tracking(name)) || (set.plain && location.hash === set.plain)) document.documentElement.dataset.shell = 'off'
  if (set.origin && location.origin !== set.origin) document.documentElement.dataset.shell = 'off'
  // A page that names the hashes it answers (data-anchors: the docs overview's sections) is the app's at any other: the
  // app moves an old address elsewhere (/docs#guide-rituals, /docs#sendEmail; features/docs/index.tsx, legacyPath).
  if (set.anchors !== undefined && location.hash.length > 1) {
    let id = ''
    try { id = decodeURIComponent(location.hash.slice(1)) } catch {}
    if (!set.anchors.split(' ').includes(id)) document.documentElement.dataset.shell = 'off'
  }
  if (set.members !== undefined && document.documentElement.dataset.member !== undefined) document.documentElement.dataset.shell = 'off'
})()

;(() => {
  // The homepage has no theme switch: it is in the system's theme (lib/theme.tsx). Elsewhere a saved choice wins.
  let saved = null
  try { if (location.pathname !== '/') saved = localStorage.getItem('nightmail.theme') } catch {}
  const theme = saved === 'light' || saved === 'dark'
    ? saved
    : matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  document.documentElement.dataset.theme = theme
  document.documentElement.style.colorScheme = theme
  // The browser's own bars (a phone's status bar, Safari's toolbar) take the page's frame colour: the dashboard's deep
  // ground (tokens.css, --color-deep), or a public page's, which keeps the one it was drawn with.
  const dashboard = !new RegExp('%PUBLIC_PAGE%').test(location.pathname)
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) meta.setAttribute('content', theme === 'dark' ? (dashboard ? '#080808' : '#111111') : dashboard ? '#FAFAFA' : '#EFEFEF')
})()

// Overview's detail column, where this browser hid it (features/overview/panel.ts): laid out without it from the first paint.
try { if (localStorage.getItem('nightmail.overview-panel') === 'hidden') document.documentElement.dataset.overviewPanel = 'hidden' } catch {}
// Time zone (lib/timezone.ts): Local by default, UTC when chosen; marked before the first paint.
try { document.documentElement.dataset.timezone = localStorage.getItem('nightmail.timezone') === 'utc' ? 'utc' : 'local' } catch {}

// Start the session check while the app's scripts download. The app (data/live.ts) takes these
// responses over, and only when the account and workspace headers match what it would have sent itself.
// The account is this tab's (sessionStorage); a new tab asks as the browser default account.
;(() => {
  const path = location.pathname, query = new URLSearchParams(location.search)
  if (query.get('invitation') || query.get('account')) return
  let account = null, workspace = null, ready = null, session = null, bootHint = null, logsSize = null
  try {
    account = sessionStorage.getItem('nightmail.account')
    workspace = account && localStorage.getItem('nightmail.workspace:' + account)
    ready = localStorage.getItem('nightmail.dashboard-ready')
    session = localStorage.getItem('nightmail.session')
    if (account && workspace) {
      const raw = sessionStorage.getItem('nightmail.boot:' + account + ':' + workspace)
      if (raw) {
        const parsed = JSON.parse(raw)
        if ((parsed?.role === 'admin' || parsed?.role === 'owner') && typeof parsed.at === 'number' && Date.now() - parsed.at >= 0 && Date.now() - parsed.at < 30 * 60 * 1000) bootHint = parsed
      }
    }
    const compact = matchMedia('(max-width: 899px)').matches
    logsSize = compact ? '25' : localStorage.getItem('nightmail.page-size.logs')
  } catch {}
  // A visitor on a public page with no trace of a session here isn't asked about one (data/live.ts, sessionLikely). The
  // pages are api/src/docs/site-index.ts's PUBLIC_PAGE, filled in by vite.config.ts, as data/live.ts's asksOnlyIfLikely reads them.
  // When session === 'out' (signed out), start no authenticated /v1/* requests on dashboard routes either: let the app check /v1/me itself.
  const marketing = new RegExp('%PUBLIC_PAGE%').test(path)
  const signedOut = session === 'out'
  const visitor = signedOut || (marketing && session !== 'in' && ready === null && account === null)
  const header = '%HEADER_PREFIX%' // api/src/brand.ts's headerPrefix, filled in by vite.config.ts
  const start = url => {
    const response = fetch(url, { credentials: 'include', headers: { Accept: 'application/json', ...(account ? { [header + 'Account']: account } : {}), ...(workspace ? { [header + 'Workspace']: workspace } : {}) } })
    response.catch(() => {}) // The app awaits the real rejection; this only silences the unhandled one.
    return response
  }
  const startPublic = url => {
    const response = fetch(url, { headers: { Accept: 'application/json' } })
    response.catch(() => {})
    return response
  }
  const responses = visitor ? {} : { '/v1/me': start('/v1/me') }
  // The public homepage check, for visitors whose workspace is not remembered as ready.
  if (path === '/' && ready !== (workspace ?? '*')) responses['/health'] = start('/health')
  const isDocs = path === '/docs' || path.startsWith('/docs/')
  const paintedWaiting = document.currentScript?.dataset?.plain !== undefined && document.documentElement.dataset.shell !== 'off'
  if (isDocs && !paintedWaiting) responses['/openapi.json'] = startPublic('/openapi.json')
  // Only administrators can safely reuse a list fetched before we know its visibility. A member
  // waits for /v1/me. The app checks the exact role and staff access again before using any rows.
  const readyHosted = session === 'in' && account && workspace && ready === workspace && bootHint
  const isOperator = Boolean(bootHint?.operator)
  if (readyHosted && (!marketing || isDocs)) {
    responses['/v1/sender-score'] = start('/v1/sender-score')
    const minuteIso = days => new Date(Math.floor((Date.now() - days * 86400000) / 60000) * 60000).toISOString()
    if (path === '/overview') {
      const stream = query.get('stream'), range = query.get('range')
      const validStream = stream === 'transactional' || stream === 'marketing' ? stream : ''
      if (!range || range === '24h') {
        const metricsParams = new URLSearchParams({ from: minuteIso(1) })
        if (validStream) metricsParams.set('stream', validStream)
        metricsParams.set('granularity', '10m')
        metricsParams.set('include', 'previous')
        const metricsUrl = '/v1/metrics?' + metricsParams
        responses[metricsUrl] = start(metricsUrl)
      }
      responses['/v1/campaigns?limit=4&archived=false'] = start('/v1/campaigns?limit=4&archived=false')
      const latestUrl = validStream ? '/v1/logs?limit=100&direction=sent&kind=' + validStream : '/v1/logs?limit=100'
      responses[latestUrl] = start(latestUrl)
      responses['/v1/overview/setup'] = start('/v1/overview/setup')
      responses['/v1/inbound/domains'] = start('/v1/inbound/domains')
    } else if (path === '/logs' && !query.toString()) {
      const n = Number(logsSize)
      if (Number.isInteger(n) && n >= 5 && n <= 100) {
        const logsUrl = '/v1/logs?' + new URLSearchParams({ limit: String(n), from: minuteIso(30) })
        responses[logsUrl] = start(logsUrl)
      }
      if (matchMedia('%LOGS_RAIL_QUERY%').matches) {
        responses['/v1/logs/facets?mode=last&range=30d'] = start('/v1/logs/facets?mode=last&range=30d')
      }
    } else if (path === '/receiving' && !query.toString()) {
      responses['/v1/inbound/overview?limit=50'] = start('/v1/inbound/overview?limit=50')
      responses['/v1/inbound/addresses?limit=100'] = start('/v1/inbound/addresses?limit=100')
    } else if (path === '/operator' && !query.toString() && isOperator) {
      responses['/v1/operator/workspaces?limit=200'] = start('/v1/operator/workspaces?limit=200')
    } else if (path === '/glass' && !query.get('view') && isOperator) {
      responses['/v1/operator/glass'] = start('/v1/operator/glass')
      responses['/v1/operator/glass/activity'] = start('/v1/operator/glass/activity')
    } else if (path === '/docs' || path === '/docs/') {
      responses['/v1/domains?limit=10&refresh=false'] = start('/v1/domains?limit=10&refresh=false')
    }
  }
  const early = window.__nightmailEarly = { account, workspace: workspace || null, session, role: bootHint?.role, operator: bootHint?.operator, at: Date.now(), responses }
  // A tab can sign us out while the app and its account listener are still downloading.
  // Signing out just one account can leave the browser's shared session hint set to 'in'.
  if (!visitor && typeof BroadcastChannel !== 'undefined') {
    try {
      const channel = new BroadcastChannel('bane.accounts')
      channel.onmessage = ({ data }) => {
        if (data?.type === 'signed-out' && window.__nightmailEarly === early) delete window.__nightmailEarly
      }
      setTimeout(() => channel.close(), 4_000)
    } catch {}
  }
})()
