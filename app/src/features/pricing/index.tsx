import { lazy, use, useEffect, useLayoutEffect, useRef, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { useShellTakeover as usePaintedTakeover } from '../../lib/shell-takeover'
import { productName } from '../../../../api/src/brand'
import { comparisons } from './compare'
import { PRICE_PAGES } from './pages'
import { hubDoc } from './page/hub'

// The public price pages, no sign-in: the calculator (/pricing), every comparison on one page (/compare), one page per
// competitor (/compare/:vendor) and the pages of vendors and uses (docs/: /pricing/:vendor, /alternatives/:vendor and the
// rest). Each is painted from its own HTML before this code (app/price-pages.ts) and drawn the same here, when the app
// takes over from that or reaches the page from another of its own. The pages, their styles and the television's are a
// module of their own (page/view.tsx), loaded only here.
const view = () => import('./page/view')
const CalculatorView = lazy(() => view().then(m => ({ default: m.CalculatorView })))
const ComparisonView = lazy(() => view().then(m => ({ default: m.ComparisonView })))
const HubView = lazy(() => view().then(m => ({ default: m.HubView })))
const DocView = lazy(() => view().then(m => ({ default: m.DocView })))
const NotFoundView = lazy(() => view().then(m => ({ default: m.NotFoundView })))

// Prose here uses proportional figures, and the local fallback faces are sized for the tabular ones (tokens.css): text
// painted before the web fonts arrive rewraps when they do. So the pages wait for them, as long as 3 seconds.
const fontsReady = Promise.race([
  Promise.all(['400 16px Inter', '700 16px "OpenTUI Mono"', '400 16px "OpenTUI Mono"'].map(font => document.fonts.load(font, 'a1'))),
  new Promise(resolve => setTimeout(resolve, 3000)),
]).catch(() => {})

/** A price page's frame: the fonts first, the tab's title (the one the page's HTML carries, so search engines read one
 *  title either way), and the page's place: it takes over from the page's painted HTML (#price-shell: the reader's
 *  scroll, focus, what they typed and a press made while the app loaded carry over), or opens at its top. */
function Frame({ title, children }: { title: string; children: ReactNode }) {
  use(fontsReady)
  useEffect(() => { document.title = title }, [title])
  const painted = usePaintedTakeover('price-shell', '#root .pp'), opened = useRef(false)
  useLayoutEffect(() => { if (opened.current || !painted) window.scrollTo(0, 0); opened.current = true }, [title, painted])
  return children
}

/** One component for every price page (App.tsx), so moving between them keeps the frame. */
export function PricePage() {
  const { pathname } = useLocation()
  const at = pathname.replace(/\/+$/, '')
  if (at === '/pricing') return <Frame title={PRICE_PAGES.find(page => page.path === at)!.searchTitle}><CalculatorView /></Frame>
  if (at === '/compare' || at === '/compare/with-set') return <Frame title={hubDoc().searchTitle}><HubView set={at === '/compare/with-set'} /></Frame>
  const vendor = at.startsWith('/compare/') ? at.slice('/compare/'.length) : null
  const comparison = vendor !== null && Object.hasOwn(comparisons, vendor) ? comparisons[vendor]! : null
  if (comparison) return <Frame title={PRICE_PAGES.find(page => page.comparison === comparison)!.searchTitle}><ComparisonView comparison={comparison} /></Frame>
  const doc = PRICE_PAGES.find(page => page.path === at)?.doc
  if (doc) return <Frame title={doc.searchTitle}><DocView doc={doc} /></Frame>
  return <Frame title={`Page not found · ${productName.toLowerCase()}`}><NotFoundView /></Frame>
}
