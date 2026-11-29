import { createHash } from 'node:crypto'
import { SECURITY_HEADERS } from '../api/src/core/security-headers.ts'
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { MAX_RULES, withFileRules } from './asset-headers.ts'
import { legalMarkdown } from './legal-markdown.ts'
import { homeFirstFiles, homePage } from './home-tv.ts'
import { priceFirstFiles, pricePages } from './price-pages.ts'
import { sitePages } from './site-pages.ts'
import { headerPrefix, publicOrigin as hostedOrigin } from '../api/src/brand.ts'
import { PUBLIC_PAGE } from '../api/src/docs/site-index.ts'

// @react-email/editor's own "react-email" imports resolve to a slim shim (src/features/campaigns/react-email-shim.ts
// explains why); everything else, the shim included, gets the real package.
const reactEmailShim = fileURLToPath(new URL('./src/features/campaigns/react-email-shim.ts', import.meta.url))
const slimReactEmail: Plugin = {
  name: 'nightmail:slim-react-email', enforce: 'pre',
  resolveId(source, importer) { return source === 'react-email' && importer?.includes('/node_modules/@react-email/editor/') ? reactEmailShim : null },
}

// dist/_headers for Cloudflare: public/_headers, then a cache rule for each built file under assets/ and each font
// (asset-headers.ts explains why they are listed by name). Past Cloudflare's rule limit the rest only revalidate, so
// the order is by need: the files every page loads, the fonts, then the rest of the code nearest a first screen first
// (the homepage's and each route's chunk with what it imports, then what else loads lazily, level by level), and
// media last.
const fileHeaders = (): Plugin => {
  let publicDir = '', outDir = ''
  return {
    name: 'nightmail:file-headers', apply: 'build',
    configResolved(config) { publicDir = config.publicDir; outDir = resolve(config.root, config.build.outDir) },
    writeBundle(_options, bundle) {
      const listed = new Set<string>()
      const add = (name: string) => {
        const file = bundle[name]
        if (listed.has(name) || !file) return
        listed.add(name)
        if (file.type === 'chunk') for (const dependency of [...file.imports, ...file.viteMetadata?.importedCss ?? []]) add(dependency)
      }
      // The dashboard's entry, then what the homepage's first screen loads (home-tv.ts), then the price pages' (price-pages.ts).
      for (const file of Object.values(bundle)) if (file.type === 'chunk' && file.isEntry && file.name === 'index') add(file.fileName)
      for (const file of homeFirstFiles(Object.keys(bundle))) if (file.startsWith('fonts/')) listed.add(file); else add(file)
      for (const file of priceFirstFiles(Object.keys(bundle))) add(file)
      const fonts = readdirSync(resolve(publicDir, 'fonts')).sort().map(name => `fonts/${name}`)
      for (const font of fonts) if (font.endsWith('.woff2')) listed.add(font)
      // A level's pages (a feature's index: the homepage, each dashboard route) go before what else it loads lazily.
      const page = (name: string) => { const file = bundle[name]; return file?.type === 'chunk' && /[\\/]src[\\/]features[\\/][^\\/]+[\\/]index\.tsx?$/.test(file.facadeModuleId ?? '') }
      for (let level = [...listed]; level.length;) {
        const before = new Set(listed), lazy = level.flatMap(name => { const file = bundle[name]; return file?.type === 'chunk' ? file.dynamicImports : [] })
        for (const name of [...lazy.filter(page), ...lazy]) add(name)
        level = [...listed].filter(name => !before.has(name))
      }
      const code = (name: string) => /\.(?:js|css)$/.test(name)
      const rest = Object.keys(bundle).sort()
      const { headers, uncached } = withFileRules(readFileSync(resolve(publicDir, '_headers'), 'utf8'), [...listed, ...rest.filter(code), ...rest, ...fonts])
      writeFileSync(resolve(outDir, '_headers'), headers)
      if (uncached.length) this.warn(`${uncached.length} files have no cache rule and revalidate on every load (Cloudflare reads ${MAX_RULES} rules, and a rule needs a plain file name): ${uncached.join(', ')}`)
    },
  }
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

// public/theme.js runs before the app's modules and is served as written, so what it shares with the app and the API is
// filled in here, in the dev server and in the build: %HEADER_PREFIX% becomes brand.ts's X-Nightmail-, and '%PUBLIC_PAGE%'
// site-index.ts's PUBLIC_PAGE (the public pages, where a visitor isn't asked for a session), so its list and the app's
// (data/live.ts) are one. The build stops if either mark is gone.
const brandedBootScript = (): Plugin => {
  const file = 'theme.js'
  let publicDir = '', outDir = ''
  const filled = () => {
    const source = readFileSync(resolve(publicDir, file), 'utf8')
    for (const mark of ['%HEADER_PREFIX%', "'%PUBLIC_PAGE%'"]) if (!source.includes(mark)) throw new Error(`public/${file} has no ${mark} to fill in.`)
    return source.replaceAll('%HEADER_PREFIX%', headerPrefix).replaceAll("'%PUBLIC_PAGE%'", JSON.stringify(PUBLIC_PAGE.source))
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

// (VITE_HOME, which once chose between two homepages, is read by nothing: the workflows that still set it change no build.)
export default defineConfig({
  // VITE_DESIGN_SHEET is always a literal, set or not, so a build without it folds the design sheet's gate to false and
  // drops its chunk (src/lib/design-sheet.ts).
  define: { __NIGHTMAIL_BUILD__: JSON.stringify(buildSha), 'import.meta.env.VITE_DESIGN_SHEET': JSON.stringify(process.env.VITE_DESIGN_SHEET ?? '') },
  build: { rolldownOptions: {
    input: { index: fileURLToPath(new URL('./index.html', import.meta.url)) },
    // Left alone, Rolldown gives each lucide-react icon that two lazy chunks share a chunk of its own (200-400 bytes),
    // each one a request, a modulepreload and one of Cloudflare's 100 cache rules (fileHeaders). So the icons the first
    // screen draws are one chunk, and those lazy chunks share another; an icon only one chunk draws stays in it. React
    // is its own group first, so the icons' groups (which take what their modules import) leave it where it was.
    output: { codeSplitting: { groups: [
      { name: 'react', test: /node_modules[\\/]react[\\/]/, priority: 3 },
      { name: 'icons', test: /node_modules[\\/]lucide-react[\\/]/, tags: ['$initial'], priority: 2 },
      { name: 'icons-lazy', test: /node_modules[\\/]lucide-react[\\/]/, minShareCount: 2, priority: 1 },
    ] } },
  } },
  plugins: [slimReactEmail, legalMarkdown(), react(), fileHeaders(), publicOrigin, brandedBootScript(), publicBeacon, ...homePage({ shell: pages }), ...pages ? [pricePages(), sitePages({ address: process.env.VITE_PUBLIC_URL ? stageOrigin : null })] : [], inlineScriptsKept()],
  server: {
    host: '127.0.0.1', port: 5173, strictPort: true,
    proxy: Object.fromEntries(['/v1', '/api/auth', '/mcp', '/.well-known', '/unsubscribe', '/health', '/openapi.json', '/internal'].map(path => [path, {target: 'http://127.0.0.1:8793', changeOrigin: false}])),
  },
})
