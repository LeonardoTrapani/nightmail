import { createHash } from 'node:crypto'
import { SECURITY_HEADERS } from '../api/src/core/security-headers.ts'
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { legalMarkdown } from './legal-markdown.ts'
import { homePage } from './home-tv.ts'
import { pricePages } from './price-pages.ts'
import { sitePages } from './site-pages.ts'
import { headerPrefix, publicOrigin as hostedOrigin } from '../api/src/brand.ts'
import { PUBLIC_PAGE } from '../api/src/docs/site-index.ts'
import { LOGS_RAIL_QUERY } from './src/features/logs/rail.ts'

// @react-email/editor's own "react-email" imports resolve to a slim shim (src/features/campaigns/react-email-shim.ts
// explains why); everything else, the shim included, gets the real package.
const reactEmailShim = fileURLToPath(new URL('./src/features/campaigns/react-email-shim.ts', import.meta.url))
const slimReactEmail: Plugin = {
  name: 'nightmail:slim-react-email', enforce: 'pre',
  resolveId(source, importer) { return source === 'react-email' && importer?.includes('/node_modules/@react-email/editor/') ? reactEmailShim : null },
}

// The commit a build was made from, recorded with each UI note (features/ui-notes). Only that lazy chunk reads it.
const buildSha = (() => {
  const named = process.env.NIGHTMAIL_BUILD_SHA ?? process.env.GITHUB_SHA
  if (named) return named.slice(0, 12)
  try { return execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() } catch { return 'unknown' }
})()

// Link-preview images need an absolute URL: the deploy sets VITE_PUBLIC_URL per stage; other builds name the hosted origin.
// A stage on another host than the hosted site's (the dev stage) also asks search engines to leave its pages out: they
// are the hosted site's pages over again, and a search result should open the real one. home.html and the price pages
// are made from index.html, so they ask too.
const stageOrigin = (process.env.VITE_PUBLIC_URL || hostedOrigin).replace(/\/$/, '')
const publicOrigin: Plugin = {
  name: 'nightmail:public-origin',
  transformIndexHtml(html) {
    html = html.replaceAll('%PUBLIC_ORIGIN%', stageOrigin)
    if (stageOrigin === hostedOrigin || html.includes('<meta name="robots"')) return html
    if (!html.includes('<meta charset="UTF-8" />')) throw new Error('index.html has no <meta charset="UTF-8" /> to put the stage\'s robots line after.')
    return html.replace('<meta charset="UTF-8" />', '<meta charset="UTF-8" />\n    <meta name="robots" content="noindex" />')
  },
}

// The homepage's link-preview card (public/og.png), served at a content-hashed path (og/home-<hash>.png) like the
// generated cards (app/link-card.ts), so updating public/og.png gives X and other crawlers a new URL to fetch.
const homeOgCard = (): Plugin => {
  let bytes: Buffer, file = ''
  return {
    name: 'nightmail:home-og-card',
    configResolved(config) {
      bytes = readFileSync(resolve(config.publicDir, 'og.png'))
      file = `og/home-${createHash('sha256').update(bytes).digest('hex').slice(0, 10)}.png`
    },
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        if (request.url?.split('?')[0] !== `/${file}`) return next()
        response.setHeader('Content-Type', 'image/png')
        response.end(bytes)
      })
    },
    transformIndexHtml(html) {
      const pattern = /(<meta (?:property="og:image"|name="twitter:image") content="[^"]+)\/og\.png"/g
      if ([...html.matchAll(pattern)].length !== 2) throw new Error('index.html has no og:image and twitter:image pointing at /og.png.')
      return html.replace(pattern, `$1/${file}"`)
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: file, source: bytes })
    },
  }
}

// public/theme.js runs before the app's modules and is served as written, so what it shares with the app and the API is
// filled in here, in the dev server and in the build: %HEADER_PREFIX% becomes brand.ts's X-Nightmail-, and '%PUBLIC_PAGE%'
// site-index.ts's PUBLIC_PAGE (the public pages, where a visitor isn't asked for a session), so its list and the app's
// (data/live.ts) are one. The build stops if either mark is gone.
const brandedBootScript = (): Plugin => {
  const file = 'theme.js'
  let publicDir = '', outDir = ''
  const filled = () => {
    const source = readFileSync(resolve(publicDir, file), 'utf8')
    for (const mark of ['%HEADER_PREFIX%', "'%PUBLIC_PAGE%'", "'%LOGS_RAIL_QUERY%'"]) if (!source.includes(mark)) throw new Error(`public/${file} has no ${mark} to fill in.`)
    return source.replaceAll('%HEADER_PREFIX%', headerPrefix).replaceAll("'%PUBLIC_PAGE%'", JSON.stringify(PUBLIC_PAGE.source)).replaceAll("'%LOGS_RAIL_QUERY%'", JSON.stringify(LOGS_RAIL_QUERY))
  }
  return {
    name: 'nightmail:branded-boot-script',
    configResolved(config) { publicDir = config.publicDir; outDir = resolve(config.root, config.build.outDir) },
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        if (request.url?.split('?')[0] !== `/${file}`) return next()
        response.setHeader('Content-Type', 'text/javascript; charset=utf-8')
        response.end(filled())
      })
    },
    writeBundle() { writeFileSync(resolve(outDir, file), filled()) },
  }
}

// Inject before homePage/pricePages copy index.html, so a static document needs no React for collection.
const publicBeacon: Plugin = {
  name: 'nightmail:public-beacon',
  transformIndexHtml(html) {
    const js = readFileSync(new URL('./public-beacon.js', import.meta.url), 'utf8').trim()
    const hash = "'sha256-" + createHash('sha256').update(js).digest('base64') + "'"
    if (Buffer.byteLength(js) >= 1024 || !SECURITY_HEADERS['Content-Security-Policy']!.includes(hash)
      || !readFileSync(new URL('./public/_headers', import.meta.url), 'utf8').includes(hash)) throw new Error('Check public beacon size and CSP hash.')
    return html.replace('</body>', '<script>' + js + '</script></body>')
  },
  // Every page the build writes carries it byte for byte (its CSP hash allows only these bytes), the pages made from
  // index.html included (home-tv.ts, price-pages.ts; inlineScriptsKept checks that they change nothing of it).
  writeBundle(_options, bundle) {
    const tag = '<script>' + readFileSync(new URL('./public-beacon.js', import.meta.url), 'utf8').trim() + '</script>'
    const missing = Object.values(bundle).filter(file => file.type === 'asset' && file.fileName.endsWith('.html') && !String(file.source).includes(tag)).map(file => file.fileName)
    if (missing.length) throw new Error(`The public beacon is missing or changed in ${missing.join(', ')}: its CSP hash would refuse it.`)
  },
}

// Every page made from index.html (home.html, the price pages, the docs and legal pages) keeps each script index.html carries inline byte for
// byte: the CSP allows an inline script by the hash of its exact bytes, so one rewritten on the way would be refused.
const inlineScriptsKept = (): Plugin => ({
  name: 'nightmail:inline-scripts-kept', apply: 'build', enforce: 'post',
  generateBundle: { order: 'post', handler(_options, bundle) {
    const source = (name: string) => { const file = bundle[name]; return file?.type === 'asset' ? String(file.source) : '' }
    const scripts = [...source('index.html').matchAll(/<script>[\s\S]*?<\/script>/g)].map(match => match[0])
    for (const name of Object.keys(bundle).filter(name => name.endsWith('.html') && name !== 'index.html'))
      for (const script of scripts) if (!source(name).includes(script)) this.error(`${name} lost or changed index.html's inline script ${script.slice(0, 60)}…: its CSP hash would refuse it.`)
  } },
})

// NIGHTMAIL_SPA_ONLY=1 (bun run build:app) builds the dashboard alone, for working on it: none of the pages painted from
// index.html (home.html, the price, docs and legal pages, their cards, Markdown twins and sitemap). Every deploy, image
// and check builds them all (bun run build, or vite build).
const pages = !process.env.NIGHTMAIL_SPA_ONLY

export default defineConfig({
  // VITE_DESIGN_SHEET is always a literal, set or not, so a build without it folds the design sheet's gate to false and
  // drops its chunk (src/lib/design-sheet.ts).
  define: { __NIGHTMAIL_BUILD__: JSON.stringify(buildSha), 'import.meta.env.VITE_DESIGN_SHEET': JSON.stringify(process.env.VITE_DESIGN_SHEET ?? '') },
  build: { rolldownOptions: {
    input: { index: fileURLToPath(new URL('./index.html', import.meta.url)) },
    // Consolidate shared modules into a handful of cacheable chunks instead of dozens of tiny per-edge splits,
    // while keeping route chunks and heavy lazy editors (EmailComposer, CodeMirror rules) code-split.
    output: { codeSplitting: { groups: [
      { name: 'react', test: /node_modules[\\/](?:react|react-dom|scheduler)[\\/]/, tags: ['$initial'], priority: 5 },
      { name: 'vendor', test: /node_modules[\\/]/, tags: ['$initial'], priority: 4 },
      { name: 'shell', test: (id: string) => /[\\/](?:app|api)[\\/]src[\\/]/.test(id) && !id.endsWith('.css') && !id.endsWith('/PublicHeader.tsx'), tags: ['$initial'], minShareCount: 2, includeDependenciesRecursively: false, priority: 3 },
      { name: 'icons-lazy', test: /node_modules[\\/]lucide-react[\\/]/, minShareCount: 2, priority: 2 },
      { name: 'shared-lazy', test: (id: string) => /(?:[\\/](?:app[\\/]src[\\/](?:lib|data|components)|api[\\/]src)|node_modules[\\/]@tanstack)[\\/]/.test(id) && !id.endsWith('.css') && !id.endsWith('/PublicHeader.tsx'), minShareCount: 2, maxModuleSize: 20_000, includeDependenciesRecursively: false, priority: 1 },
    ] } },
  } },
  plugins: [slimReactEmail, legalMarkdown(), react(), publicOrigin, homeOgCard(), brandedBootScript(), publicBeacon, ...homePage({ shell: pages }), ...pages ? [pricePages(), sitePages({ address: process.env.VITE_PUBLIC_URL ? stageOrigin : null })] : [], inlineScriptsKept()],
  server: {
    host: '127.0.0.1', port: 5173, strictPort: true,
    proxy: Object.fromEntries(['/v1', '/api/auth', '/mcp', '/.well-known', '/unsubscribe', '/health', '/openapi.json', '/internal'].map(path => [path, {target: 'http://127.0.0.1:8793', changeOrigin: false}])),
  },
})
