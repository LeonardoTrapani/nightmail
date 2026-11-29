import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runnerImport, type Plugin } from 'vite'
import { productName, publicOrigin as canonicalOrigin } from '../api/src/brand.ts'
import { CRAWL_DISALLOW, isPublicPage, SITE_ROOT_PAGES } from '../api/src/docs/site-index.ts'
import { linkCard, shareTitle, withCard, type Card } from './link-card.ts'
import { appFiles, bootScript, FIRST_FONTS, noCss, pageCss, paint } from './painted-page.ts'
import { ENTRIES } from './src/features/pricing/compare/index.ts'
import { docProblems } from './src/features/pricing/docs/index.ts'
import { PRICE_PAGES_LIVE } from './src/features/pricing/live.ts'
import { PRICE_PAGES, type PricePage } from './src/features/pricing/pages.ts'
import { comparisonDoc } from './src/features/pricing/page/comparison.ts'
import { hubCard, hubDoc, hubMarkdown } from './src/features/pricing/page/hub.ts'
import type { PageDoc } from './src/features/pricing/page/shape.ts'
import { PANEL_IDS } from './src/features/pricing/panels.ts'
import { entryProblems } from './src/features/pricing/prices.ts'
import * as words from './src/features/home/tv/readable.ts'
import { jsonLd, llmsSiteIndex, markdownPath } from './src/features/pricing/readable.ts'

// The public price pages and what's made with them (features/pricing):
// - pricing.html (the calculator), compare.html (every comparison on one page: page/hub.ts), compare/<slug>.html, one
//   for every comparison's entry (compare/index.ts), and a page for each vendor and use (docs/): index.html with the
//   page's own title, description, canonical address, link preview (its card, drawn here from its words: pages.ts,
//   link-card.ts), Markdown twin and structured data, and the page itself painted from the HTML alone (page/prerender.tsx:
//   the page as the app first draws it, in #price-shell) with the CSS it needs inlined, so it shows before any of the
//   app's code (painted-page.ts says how, and how the app's page takes the painted one's place, what the reader typed
//   carried over). The Worker answers /pricing and /compare with their files from the assets, compressed
//   (api/src/worker.ts), and api/src/server.ts does the same on Node; an address under /compare/ with no page is not
//   found. compare/with-set.html is /compare with the homepage's television over it, while Ryan chooses (noindex, its
//   canonical /compare).
// - Each page's Markdown twin, and the homepage's (readable.ts, home/tv/readable.ts): pricing.md, compare.md,
//   compare/<slug>.md, index.md; llms-site.txt, the lines the API's llms.txt puts under its title
//   (api/src/docs/site-index.ts); llms-full.txt.
// - robots.txt (every crawler welcome to the pages, not to the API: api/src/docs/site-index.ts, CRAWL_DISALLOW; and where the
//   sitemap is) and sitemap.xml: the homepage and the price pages.
// The canonical address, og:url, the twins' links and the sitemap name the hosted site (brand.ts) on every stage; the
// card is fetched from the stage's own host, as index.html's is. While PRICE_PAGES_LIVE is false each page asks search
// engines not to index it and the sitemap leaves it out. The build stops on an entry without its sources (prices.ts,
// entryProblems).
const attr = (value: string) => value.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;')
const pagesModule = fileURLToPath(new URL('./src/features/pricing/page/prerender.tsx', import.meta.url))
export function pricePages(): Plugin {
  let publicDir = '', root = ''
  return {
    name: 'nightmail:price-pages', apply: 'build', enforce: 'post',
    configResolved(config) { publicDir = config.publicDir; root = config.root },
    generateBundle: { order: 'post', async handler(_options, bundle) {
      const today = new Date().toISOString().slice(0, 10)
      const problems = [...ENTRIES.flatMap(entry => entryProblems(entry, today, PANEL_IDS)), ...docProblems()]
      if (new Set(ENTRIES.map(entry => entry.slug)).size !== ENTRIES.length) problems.push('Two comparisons have the same slug.')
      // Every page written here is a public page, where a visitor isn't asked for a session (public/theme.js, data/live.ts),
      // and the top-level ones are the API's list of them (site-index.ts, SITE_ROOT_PAGES), which the Worker serves.
      const roots = PRICE_PAGES.map(page => page.path).filter(path => /^\/[^/]+$/.test(path) && path !== '/pricing' && path !== '/compare')
      for (const path of roots) if (!SITE_ROOT_PAGES.includes(path)) problems.push(`${path} is a page at the top level that api/src/docs/site-index.ts's SITE_ROOT_PAGES leaves out.`)
      for (const path of SITE_ROOT_PAGES) if (!roots.includes(path)) problems.push(`api/src/docs/site-index.ts's SITE_ROOT_PAGES names ${path}, which the build doesn't write.`)
      for (const page of PRICE_PAGES) {
        if (!isPublicPage(page.path)) problems.push(`${page.path} isn't a public page to api/src/docs/site-index.ts (PUBLIC_PAGE): a visitor would be asked for a session there.`)
        if (!(page.searchTitle?.length <= 60)) problems.push(`${page.path}'s title is over 60 characters: ${page.searchTitle}`)
        if (!(page.description?.length <= 160)) problems.push(`${page.path}'s description is over 160 characters: ${page.description}`)
      }
      if (problems.length) return this.error(`The price pages can't be built (features/pricing/compare):\n  ${problems.join('\n  ')}`)

      const index = bundle['index.html']
      if (index?.type !== 'asset') return this.error('The price pages are made from index.html, and the bundle has none.')
      const source = String(index.source)
      const origin = /<meta property="og:image" content="([^"]+)\/og\.png"/.exec(source)?.[1]
      if (!origin) return this.error('The price pages need index.html\'s og:image, to name their own address beside it.')

      // The app's files, out of the page (the boot script starts them), and the CSS the price pages load.
      const files = appFiles(source)
      if (!files) return this.error('index.html is not shaped as the price pages expect: one entry module and one stylesheet, and #root.')
      const { template } = files
      // The CSS the pages load in the app (page/view.tsx: page.css and the television's tv.css), and the set's
      // photograph, for /compare drawn with it.
      const css = [...new Set([files.css.slice(1), ...pageCss(bundle, ['/features/pricing/page/view.tsx'])])].map(file => {
        const asset = bundle[file]
        if (asset?.type !== 'asset') this.error(`The price pages' stylesheet ${file} isn't in the bundle.`)
        return String((asset as { source: string | Uint8Array }).source)
      }).join('')
      const scene = Object.values(bundle).find(item => item.type === 'asset' && item.originalFileNames.some(name => name.endsWith('home/tv/crt/scene.webp')))
      if (!scene) return this.error('The price pages need home/tv/crt/scene.webp in the bundle (page/set.tsx imports it).')
      const boot = `/${this.getFileName(this.emitFile({ type: 'asset', name: 'page-boot.js', source: readFileSync(bootScript) }))}`
      for (const font of FIRST_FONTS) if (!existsSync(resolve(publicDir, font.url.slice(1)))) return this.error(`public${font.url} is missing (features/pricing/fonts/README.md makes it).`)
      const { module: prerender } = await runnerImport<typeof import('./src/features/pricing/page/prerender.tsx')>(pagesModule, { root, configFile: false, logLevel: 'error', plugins: [noCss] })
      const hub = hubDoc(), hubPage: PricePage = { path: hub.path, file: 'compare.html', title: hub.title, searchTitle: hub.searchTitle, shareTitle: 'Email API pricing compared', description: hub.description, card: hubCard(), comparison: null, modified: hub.modified }
      // Each page with what draws it: its data (a comparison's, a vendor's or a use's page, /compare), or for the calculator none.
      const written: { page: PricePage; file: string; doc?: PageDoc; set?: boolean; robots?: boolean }[] = [
        ...PRICE_PAGES.map(page => ({ page, file: page.file, doc: page.doc ?? (page.comparison ? comparisonDoc(page.comparison) : undefined) })),
        { page: hubPage, file: hubPage.file, doc: hub }, { page: hubPage, file: 'compare/with-set.html', doc: hub, set: true, robots: true },
      ]

      const cards = new Map<string, Card>()
      for (const { page, file, doc, set: withSet, robots } of written) {
        // Search results get the page's search title; link previews a short one (link-card.ts, shareTitle).
        const title = page.searchTitle, share = shareTitle(page.shareTitle, page.title, page.searchTitle), canonical = canonicalOrigin + page.path, card = linkCard(page.card)
        cards.set(card.file, card)
        let html = withCard(template, card, origin)
        const set = (pattern: RegExp, value: string) => {
          if (!pattern.test(html)) this.error(`index.html has no ${pattern.source} for ${file}.`)
          html = html.replace(pattern, (_match, start: string) => start + value)
        }
        set(/(<title>)[^<]*/, attr(title))
        set(/(<meta name="description" content=")[^"]*/, attr(page.description))
        set(/(<meta property="og:title" content=")[^"]*/, attr(share))
        set(/(<meta property="og:description" content=")[^"]*/, attr(page.description))
        set(/(<meta name="twitter:title" content=")[^"]*/, attr(share))
        set(/(<meta name="twitter:description" content=")[^"]*/, attr(page.description))
        set(/(<!-- Link previews\.)[^>]*-->/, ' This page\'s own (app/price-pages.ts). -->')
        set(/(<meta property="og:type" content="website" \/>)/, `\n    <meta property="og:url" content="${attr(canonical)}" />\n    <link rel="canonical" href="${attr(canonical)}" />`)
        set(/(<link rel="alternate" type="text\/markdown" href=")[^"]*(?=" title=")/, attr(canonicalOrigin + markdownPath(page.path)))
        set(/(<link rel="alternate" type="text\/markdown" href="[^"]*" title=")[^"]*/, attr(`${page.title}, in Markdown`))
        if (!PRICE_PAGES_LIVE) set(/(<meta charset="UTF-8" \/>)/, '\n    <meta name="robots" content="noindex" />')
        if (robots && !html.includes('<meta name="robots"')) set(/(<meta charset="UTF-8" \/>)/, '\n    <meta name="robots" content="noindex" />')
        // The page as the app first draws it, and its structured data, with where it sits for a page drawn from its data.
        const body = (doc ? prerender.renderPage(doc, withSet) : prerender.renderCalculator()).replace(/\/src\/features\/home\/tv\/crt\/scene\.webp/g, `/${scene.fileName}`)
        set(/(<link rel="manifest" href="\/site.webmanifest" \/>)/, `\n    <script type="application/ld+json">${jsonLd(page === hubPage ? hubData(page, hub) : doc ? withCrumbs(words.structuredData(page), page, doc) : words.structuredData(page))}</script>`)
        // Painted as a visitor sees it (#price-shell), and the app's page takes over from it at the reader's first touch,
        // key or scroll (features/pricing/index.tsx): its Get started then signs in, or says Join the waitlist, or is
        // Open dashboard.
        html = paint(html, { shell: 'price-shell', body, css, preloads: withSet ? [`<link rel="preload" href="/${scene.fileName}" as="image" fetchpriority="high" />`] : [], keep: '.boot-loader, .pp', boot, files })
        this.emitFile({ type: 'asset', fileName: file, source: html })
      }
      for (const card of cards.values()) if (!bundle[card.file]) this.emitFile({ type: 'asset', fileName: card.file, source: await card.source })
      for (const { file, source } of words.markdownFiles()) this.emitFile({ type: 'asset', fileName: file, source })
      this.emitFile({ type: 'asset', fileName: 'compare.md', source: hubMarkdown(hub) })
      this.emitFile({ type: 'asset', fileName: 'llms-site.txt', source: llmsSiteIndex([`- [Compare](${canonicalOrigin}/compare.md): ${hub.llms}`]) })
      this.emitFile({ type: 'asset', fileName: 'llms-full.txt', source: words.llmsFull() })
      // The homepage's lastmod: the newest figure it quotes or links (every comparison's, which the price pages carry).
      const listed = [{ path: '/', modified: PRICE_PAGES.map(page => page.modified).sort().at(-1)! }, ...PRICE_PAGES_LIVE ? [...PRICE_PAGES, hubPage].map(page => ({ path: page.path, modified: page.modified })) : []]
      this.emitFile({ type: 'asset', fileName: 'robots.txt', source: `User-agent: *\nAllow: /\n${CRAWL_DISALLOW.map(path => `Disallow: ${path}\n`).join('')}\nSitemap: ${canonicalOrigin}/sitemap.xml\n` })
      this.emitFile({ type: 'asset', fileName: 'sitemap.xml', source: `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${listed.map(({ path, modified }) => `  <url><loc>${canonicalOrigin}${path}</loc>${modified ? `<lastmod>${modified}</lastmod>` : ''}</url>\n`).join('')}</urlset>\n` })
    } },
  }
}

/** The files a price page's app needs, for the cache rules (asset-headers.ts): next in line after the homepage's. Its
 *  boot script, and the app's price pages (features/pricing/index.tsx's chunk, and page/view.tsx's with its styles). */
export const priceFirstFiles = (files: string[]) => files.filter(name => /^assets\/(?:page-boot|pricing|view)-[\w-]+\.(?:js|css)$/.test(name))

const home = { '@type': 'ListItem', position: 1, name: productName, item: `${canonicalOrigin}/` }
/** A page's structured data with where it sits (its crumbs: Home › Compare › the vendor), as its breadcrumb shows. */
function withCrumbs(data: object, page: PricePage, doc: PageDoc) {
  const graph = (data as { '@graph'?: object[] })['@graph']
  graph?.push({ '@type': 'BreadcrumbList', '@id': `${canonicalOrigin}${page.path}#breadcrumb`, itemListElement: doc.crumbs.map((crumb, i) => ({ '@type': 'ListItem', position: i + 1, name: crumb.name, item: canonicalOrigin + crumb.path })) })
  return data
}
/** /compare's structured data (the SEO audit's spec): the page as a collection, the comparisons it lists in its order,
 *  and where it sits (Home › Compare). */
function hubData(page: PricePage, doc: PageDoc) {
  const url = canonicalOrigin + page.path, rows = doc.sections.flatMap(section => section.blocks.flatMap(block => block.kind === 'table' ? block.rows.flatMap(row => row.cells[0]!.flatMap(part => typeof part === 'object' && 'href' in part ? [part] : [])) : []))
  return { '@context': 'https://schema.org', '@graph': [
    { '@type': 'CollectionPage', '@id': url, url, name: page.searchTitle, description: page.description, inLanguage: 'en', dateModified: page.modified, mainEntity: { '@id': `${url}#list` }, breadcrumb: { '@id': `${url}#breadcrumb` } },
    { '@type': 'ItemList', '@id': `${url}#list`, numberOfItems: rows.length, itemListElement: rows.map((row, i) => ({ '@type': 'ListItem', position: i + 1, name: `${productName} vs ${row.text}`, url: canonicalOrigin + row.href })) },
    { '@type': 'BreadcrumbList', '@id': `${url}#breadcrumb`, itemListElement: [home, { '@type': 'ListItem', position: 2, name: 'Compare', item: url }] },
  ] }
}
