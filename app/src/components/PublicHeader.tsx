import type { ReactNode } from 'react'
import { LoaderCircle } from 'lucide-react'
import { Link } from 'react-router'
import { productName, repositoryUrl } from '../../../api/src/brand'
import { useSession } from '../data/context'
import { sessionLikely } from '../data/live'
import { useRouteIntent } from '../data/prefetch'
import { useSignupsFull } from '../features/home/signups-open'
import { countdown, useSecondsLeft } from '../lib/countdown'
import { GitHubMark } from './GitHubMark'
import { NightmailWordmark } from './NightmailLogo'
import { ThemeToggle } from './ThemeToggle'
import { buttonClass, ButtonLink, Icon, type ButtonVariant } from './ui'
import './public-header.css'

export type PublicSection = 'pricing' | 'docs' | 'legal'
const sections: { id: PublicSection; label: string; to: string }[] = [
  { id: 'pricing', label: 'Pricing', to: '/pricing' },
  { id: 'docs', label: 'Docs', to: '/docs' },
  { id: 'legal', label: 'Legal', to: '/legal' },
]

/**
 * The bar at the top of the public pages (the docs signed out, the legal pages): the wordmark, the site's sections, the
 * repository, the theme switch and one action, into the dashboard or to sign in. As tall as the console's command bar,
 * so /docs keeps its top line signed in or out (public-header.css).
 * `section`: the one this page is in. `tone`: `surface` for a page in the theme's own surface; `room` for one that is
 * dark in either theme, where the bar has no fill, the wordmark is the brand's paper, there is no theme switch and the
 * header action is omitted because the non-sticky bar sits right above the page's own primary way in. `extra`: a page's
 * own control, before the icons (a price page's Sound: a `public-header__icon` button).
 */
export function PublicHeader({ section, tone = 'surface', extra }: { section?: PublicSection; tone?: 'surface' | 'room'; extra?: ReactNode }) {
  const session = useSession()
  // Someone signed in goes to the dashboard. While the session check is out, a browser that has signed in before is
  // taken as signed in (data/live.ts, sessionLikely), so the action is drawn once; a page drawn at build time has no
  // session at all, and draws a visitor's.
  const signedIn = session !== null && (session.identity !== null || sessionLikely())
  return <header className="public-header" data-tone={tone}>
    <Link className="wordmark public-header__brand" to="/" aria-label={`${productName.toLowerCase()} home`}><NightmailWordmark /></Link>
    <nav className="public-header__nav" aria-label="Site">
      {sections.map(item => <Link key={item.id} to={item.to} data-label={item.label} aria-current={item.id === section ? 'page' : undefined}><span>{item.label}</span></Link>)}
    </nav>
    <div className="public-header__tools">
      {extra}
      <a className="public-header__icon" href={repositoryUrl} target="_blank" rel="noopener" aria-label={`${productName} on GitHub`} title={`${productName} on GitHub`}><GitHubMark /></a>
      {tone === 'surface' && <ThemeToggle />}
    </div>
    {/* Drawn at build time (a painted page: app/painted-page.ts, app/home-tv.ts) there is no session to tell the reader
        by, so both actions are in the page and the one for this reader is shown (public-header.css, by public/theme.js's
        data-member): the bar is laid out once for either, and the app's bar taking its place moves nothing. */}
    {tone !== 'room' && (session === null ? <><GetStarted variant="primary" reader="visitor" /><ButtonLink variant="primary" className="public-header__action" href="/overview" data-reader="member">Open dashboard</ButtonLink></>
      : signedIn ? <DashboardLink variant="primary" /> : <GetStarted variant="primary" />)}
  </header>
}

// Overview's code and first data start loading when the pointer rests on the link or presses it, as the dashboard's own
// links do.
function DashboardLink({ variant }: { variant: ButtonVariant }) {
  return <ButtonLink variant={variant} className="public-header__action" to="/overview" {...useRouteIntent()('/overview')}>Open dashboard</ButtonLink>
}

// A visitor's way in: it signs in, back to this page. Its label, the spinner while a sign-in starts and the wait after a
// refused start (data/context.tsx, signInWaitUntil) share one cell, so the button keeps its width. Busy or held it is
// unavailable but not disabled, so it keeps keyboard focus and its name; a press is ignored. Drawn at build time it has
// no session: the page's boot script holds a press on it for the app's own button (app/painted-boot.js, and the
// homepage's features/home/tv/shell/boot.js).
function GetStarted({ variant, reader }: { variant: ButtonVariant; reader?: 'visitor' }) {
  const session = useSession()
  const full = useSignupsFull(session !== null)
  const left = useSecondsLeft(session?.signInWaitUntil), busy = session?.signingIn ?? false
  const shown = left ? 'wait' : busy ? 'busy' : 'idle'
  const label = full ? 'Join the waitlist' : 'Get started'
  return <button type="button" className={buttonClass(variant, 'md', 'public-header__action')} data-reader={reader} data-analytics="sign-in/public-header" data-cta="sign-in" data-full={full || undefined} aria-disabled={shown !== 'idle' || undefined} aria-busy={busy || undefined} aria-label={shown === 'idle' ? undefined : label}
    onClick={shown === 'idle' ? () => session?.signIn() : undefined} onPointerDown={event => session?.signInIntent(event)}>
    <span className="public-header__label">
      <span data-shown={(shown === 'idle' && !full) || undefined} aria-hidden={full || shown !== 'idle' || undefined}>Get started</span>
      <span data-shown={(shown === 'idle' && full) || undefined} aria-hidden={!full || shown !== 'idle' || undefined}>Join the waitlist</span>
      <span data-shown={shown === 'busy' || undefined} aria-hidden="true"><Icon icon={LoaderCircle} size="sm" className="ui-spinner" /></span>
      <span data-shown={shown === 'wait' || undefined} aria-hidden="true">{countdown(left)}</span>
    </span>
  </button>
}
