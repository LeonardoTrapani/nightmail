import { useMemo } from 'react'
import { Link } from 'react-router'
import { PublicHeader } from '../../../components/PublicHeader'
import { useSession } from '../../../data/context'
import { sessionLikely } from '../../../data/live'
import type { HomeStart } from '../../home'
import { StartButton } from '../../home/start'
import { useSignupsFull } from '../../home/signups-open'
import { PricingCalculator } from '../calculator'
import type { Comparison } from '../prices'
import { comparisonDoc } from './comparison'
import { hubDoc } from './hub'
import { PricePageView, SITE_LINKS, type Start } from './page'
import type { PageDoc } from './shape'
import { Television } from './set'
import '../../home/tv/tv.css'
import './page.css'

// The public price pages as the app shows them (../index.tsx: taking over from the page's painted HTML,
// app/price-pages.ts, or reached from another of the app's pages): the calculator (../calculator.tsx) and the pages
// drawn from their data (page.tsx), with the site's bar (PublicHeader, in Pricing, on the room) and their styles:
// page.css, and the television's (home/tv/tv.css) for the airmail label and the set. The way in is the same on each: the
// homepage's Get started, which signs in with the page's focus and opens Overview, says Join the waitlist when no place
// is open, and is Open dashboard for someone signed in.

function useStart(focus?: PageDoc['focus']): Start {
  const session = useSession()
  const signedIn = Boolean(session && (session.identity || sessionLikely()))
  const start: HomeStart = signedIn ? { signedIn: true }
    : { signedIn: false, onSignIn: () => session?.signIn(focus), onSignInIntent: event => session?.signInIntent(event, focus), busy: session?.signingIn ?? false, waitUntil: session?.signInWaitUntil ?? null }
  const full = useSignupsFull(!start.signedIn)
  return { signedIn: start.signedIn, full, button: className => <StartButton start={start} className={className} /> }
}

/** The site's bar on a price page: Pricing its section, on the room. (prerender.tsx paints the same.) */
const header = <PublicHeader section="pricing" tone="room" />

export function ComparisonView({ comparison }: { comparison: Comparison }) {
  const doc = useMemo(() => comparisonDoc(comparison), [comparison]), start = useStart(doc.focus)
  return <PricePageView doc={doc} start={start} header={header} />
}
/** A vendor's pricing page (/pricing/<vendor>: docs/), drawn from its data as the comparisons are. */
export function DocView({ doc }: { doc: PageDoc }) {
  return <PricePageView doc={doc} start={useStart(doc.focus)} header={header} />
}
/** /compare: with the television over it (set), or without. */
export function HubView({ set }: { set?: boolean }) {
  const doc = useMemo(hubDoc, []), start = useStart(doc.focus)
  return <PricePageView doc={doc} start={start} header={header} set={set ? <Television doc={doc} /> : undefined} />
}
/** The calculator (/pricing). */
export function CalculatorView() {
  return <PricingCalculator start={useStart()} header={header} />
}
/** An address under the price pages with no page: said in the pages' own frame, with the ways on. */
export function NotFoundView() {
  return <div className="pp">
    {header}
    <main className="pp-col"><section className="pp-hero pp-missing" aria-labelledby="pp-h1">
      <h1 id="pp-h1" className="pp-verdict"><span className="pp-line">Page not found</span></h1>
      <p className="pp-caption">No price page has this address.</p>
    </section></main>
    <footer className="pp-end"><nav aria-label="More pages">{SITE_LINKS.map(link => <Link key={link.path} to={link.path}>{link.title}</Link>)}</nav></footer>
  </div>
}
