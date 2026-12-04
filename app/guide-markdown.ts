// A docs guide written as Markdown in the repository's docs/ (docs/migrate-from-inbound.md), imported with ?guide and
// turned at build time into the blocks the guide page draws with its own parts (guides.tsx: Section, Table, Code), so
// the page looks like every other guide, its code blocks have a copy button, and the page ships no Markdown parser.
// The same file is the page's Markdown twin (site-pages.ts). Each ## heading is a section; what comes before the first
// (the # title and its lead) is for readers of the file, since the page has the guide's title and summary
// (guide-names.ts). Blocks: paragraphs, ### headings, lists, tables and fenced code. The source is ours and trusted,
// so its inline HTML is used as is.
import { readFileSync } from 'node:fs'
import { Marked, type Token, type Tokens } from 'marked'
import type { Plugin } from 'vite'

export type GuideBlock =
  | { kind: 'p'; html: string }
  | { kind: 'h3'; html: string }
  | { kind: 'list'; ordered: boolean; start: number; items: string[] }
  | { kind: 'table'; head: string[]; rows: string[][] }
  | { kind: 'code'; code: string; language: string }
export type GuideMarkdown = { sections: { title: string; blocks: GuideBlock[] }[] }

const escape = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
// Straight quotes to curly, as the other guides are written: an opening quote follows the start, a space or a bracket.
const smart = (text: string) => text.replace(/(^|[\s([{—-])"/g, '$1“').replace(/"/g, '”').replace(/(^|[\s([{—-])'/g, '$1‘').replace(/'/g, '’')
const marked = new Marked({ gfm: true, renderer: {
  text(token: Tokens.Text | Tokens.Escape) { return 'tokens' in token && token.tokens ? this.parser.parseInline(token.tokens) : 'escaped' in token && token.escaped ? token.text : escape(smart(token.text)) },
  link({ href, tokens }: Tokens.Link) { return `<a href="${escape(href)}"${/^https?:/.test(href) ? ' rel="noopener"' : ''}>${this.parser.parseInline(tokens)}</a>` },
} })
const inline = (source: string) => marked.parseInline(source, { async: false })

export function renderGuide(source: string, file: string): GuideMarkdown {
  const sections: GuideMarkdown['sections'] = []
  for (const token of marked.lexer(source.replace(/\r\n/g, '\n')) as Token[]) {
    if (token.type === 'heading' && token.depth === 2) { sections.push({ title: smart(token.text), blocks: [] }); continue }
    const section = sections.at(-1)
    if (!section || token.type === 'space') continue
    if (token.type === 'paragraph') section.blocks.push({ kind: 'p', html: inline(token.text.trim()) })
    else if (token.type === 'heading' && token.depth === 3) section.blocks.push({ kind: 'h3', html: inline(token.text) })
    else if (token.type === 'list') section.blocks.push({ kind: 'list', ordered: token.ordered, start: typeof token.start === 'number' ? token.start : 1, items: (token as Tokens.List).items.map(item => inline(item.text)) })
    else if (token.type === 'table') section.blocks.push({ kind: 'table', head: (token as Tokens.Table).header.map(cell => inline(cell.text)), rows: (token as Tokens.Table).rows.map(row => row.map(cell => inline(cell.text))) })
    else if (token.type === 'code') section.blocks.push({ kind: 'code', code: token.text, language: token.lang || 'text' })
    else throw new Error(`${file}: a guide has paragraphs, ### headings, lists, tables and code blocks; this ${token.type} isn't one.`)
  }
  if (!sections.length) throw new Error(`${file}: a guide needs ## sections.`)
  return { sections }
}

export const guideMarkdown = (): Plugin => ({
  name: 'nightmail:guide-markdown',
  load(id) {
    if (!id.endsWith('.md?guide')) return null
    const file = id.slice(0, -'?guide'.length)
    this.addWatchFile(file)
    return { code: `export default ${JSON.stringify(renderGuide(readFileSync(file, 'utf8'), file))}`, map: null }
  },
})