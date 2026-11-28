import { ArrowRight } from 'lucide-react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { PublicHeader } from '../../../components/PublicHeader'
import { GetStartedButton } from '../../home/get-started'
import type { Start } from '../board'
import { PricePageView } from './page'
import { Television } from './set'
import type { PageDoc } from './shape'

// A page drawn by page.tsx, as HTML, for app/price-pages.ts to paint before any of the app's code, with Get started as a
// visitor sees it (as the boards' prerender.tsx paints theirs) and the site's bar as view.tsx gives it; the app's page
// then takes its place (pricing.tsx). What differs for someone signed in is painted too, and public/theme.js's
// data-member picks the one shown: the bar's action (components/PublicHeader.tsx draws both with no session) and the
// way in, Open dashboard as home/start.tsx draws it (written out here: its link needs the app's data), without the terms.
// Rendered in Node at build time: nothing here may need a browser. set: /compare with the television over it.
const visitor: Start = {
  signedIn: false, button: className => <GetStartedButton className={className} />,
  member: className => <a className={className} href="/overview"><span className="srt-cta-label">Open dashboard<ArrowRight className="srt-cta-arrow" size={16} strokeWidth={2} aria-hidden="true" /></span></a>,
}
export const renderPage = (doc: PageDoc, set = false) => renderToStaticMarkup(<MemoryRouter initialEntries={[doc.path]}>
  <PricePageView doc={doc} start={visitor} header={<PublicHeader section="pricing" tone="room" />} set={set ? <Television doc={doc} /> : undefined} />
</MemoryRouter>)
