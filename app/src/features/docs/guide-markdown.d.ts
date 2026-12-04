// A guide written as Markdown, rendered at build time by the nightmail:guide-markdown plugin (app/guide-markdown.ts).
declare module '*.md?guide' {
  const guide: import('../../../guide-markdown').GuideMarkdown
  export default guide
}