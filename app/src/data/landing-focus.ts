import { WORKSPACE_FOCUS, type WorkspaceFocus } from '../../../api/src/auth/workspace-focus.js'
import { SITE_ROOT_PAGES } from '../../../api/src/docs/site-index.js'

// Why a visitor came, from a landing link: a price page's Get started opens /overview?focus=<focus> (WORKSPACE_FOCUS;
// a public page's own ?focus= works too, as a sign-in from it returns to /overview with its query). Noted from whatever
// address it lands on, on boot and as the app moves (no request), and kept in this browser so it outlives the sign-in page,
// the account service, the callback and a stay on the waitlist, until onboarding saves it as the workspace's focus or the
// workspace turns out to need none. The address keeps ?focus= until then, so a sign-in started there returns with it.
const key = 'nightmail.landing-focus', LIFETIME_MS = 30 * 24 * 60 * 60_000
/** focus: what the link asked for; from: the page it came from (sourceOf), if known. */
export type LandingFocus = { focus: WorkspaceFocus; from: string | null; at: number }
// Where storage is off, this page load's copy: the callback's return URL brings the query back to the dashboard.
let memory: LandingFocus | null = null
let noted: string | null = null, lastPath: string | null = null

/** The price page a path is, as the pick's name says it: a comparison by its vendor's slug alone, its pricing and
 *  alternatives pages by theirs (pricing-resend), and a page by use by its own name (cheapest-email-api). */
function sourceOf(path: string | null | undefined) {
  if (!path) return null
  const [, kind, slug] = /^\/(?:(compare|pricing|alternatives)\/)?([a-z0-9-]{1,32})\/?$/.exec(path) ?? []
  if (kind) return kind === 'compare' ? slug! : `${kind}-${slug}`
  return slug && SITE_ROOT_PAGES.includes(`/${slug}`) ? slug : null
}
const valid = (value: unknown): value is LandingFocus => {
  const v = value as LandingFocus | null
  return !!v && (WORKSPACE_FOCUS as readonly unknown[]).includes(v.focus) && (v.from === null || /^[a-z0-9-]{1,45}$/.test(v.from))
    && typeof v.at === 'number' && Date.now() - v.at < LIFETIME_MS
}
function referrerPath() {
  try { const from = new URL(document.referrer); return from.origin === window.location.origin ? from.pathname : null } catch { return null }
}

/** Notes ?focus= from an address the app opened or moved to (unknown values are ignored), and which price page it came
 *  from: this one, the one the app was on before, or the one that linked here. Cheap to call on every render. */
export function noteLandingLocation(pathname: string, search: string) {
  if (pathname + search === noted) return
  const before = lastPath
  noted = pathname + search; lastPath = pathname
  const focus = new URLSearchParams(search).get('focus')
  if (focus === null || !(WORKSPACE_FOCUS as readonly string[]).includes(focus)) return
  const kept = readLandingFocus()
  keep(focus as WorkspaceFocus, sourceOf(pathname) ?? sourceOf(before) ?? (before === null ? sourceOf(referrerPath()) : null) ?? (kept?.focus === focus ? kept.from : null))
}
/** A price page's Get started (data/context.tsx startLogin): its focus and page, kept before the browser leaves for
 *  the account service. Its ?focus= rides only in the sign-in's return URL, which a sign-in that ends on the waitlist never
 *  opens, and which comes back from another site, so it can't say which page sent it. */
export function rememberLandingFocus(focus: WorkspaceFocus, pathname: string) { keep(focus, sourceOf(pathname)) }
function keep(focus: WorkspaceFocus, from: string | null) {
  memory = { focus, from, at: Date.now() }
  try { localStorage.setItem(key, JSON.stringify(memory)) } catch { /* This page load keeps it. */ }
}
export function readLandingFocus(): LandingFocus | null {
  try { const stored: unknown = JSON.parse(localStorage.getItem(key) ?? 'null'); if (valid(stored)) return stored } catch { /* Storage is off. */ }
  return valid(memory) ? memory : null
}
/** Done with it (used, or nothing left for it to answer): forgotten, and gone from the address. */
export function clearLandingFocus() {
  memory = null
  try { localStorage.removeItem(key) } catch { /* Storage is off. */ }
  const url = new URL(window.location.href)
  if (!url.searchParams.has('focus') || sourceOf(url.pathname)) return
  url.searchParams.delete('focus')
  window.history.replaceState(window.history.state, '', url.pathname + url.search + url.hash)
}
