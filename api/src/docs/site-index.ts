// The website's own pages in /llms.txt: the dashboard build lists them in llms-site.txt (app/price-pages.ts: the product,
// the price calculator and every comparison, as Markdown), and the Worker (src/worker.ts) and the Node server
// (src/server.ts) put that under llms.txt's title and summary, before the API's own sections (openapi-docs.ts,
// createLlmsText). Without a dashboard build, llms.txt is the API's alone. No imports: the Worker loads it eagerly.

/** The build's file with the site's lines for llms.txt. */
export const SITE_INDEX = '/llms-site.txt';
/** What robots.txt asks crawlers not to fetch (app/price-pages.ts writes it): the API, its auth and MCP endpoints, and
 *  the addresses in customers' mail. They answer a crawler 401, 403 or 404 and hold nothing to index; Google found
 *  /v1/… addresses in the docs' code samples and crawled them by the hundred. Nothing public is under them: the pages,
 *  their Markdown twins, /llms.txt, /llms-full.txt, /docs.md, /docs/operations/ and /openapi.json are all elsewhere. Not
 *  /health: the docs page reads the installation's address from it before it shows anything, and a search engine
 *  rendering the page fetches only what robots.txt allows. (/v1/me, refused the same way, leaves the docs signed out.) */
export const CRAWL_DISALLOW = ['/v1/', '/api/', '/mcp', '/internal/', '/unsubscribe/', '/i/'];
/** The site's own pages at the top level that the build writes (app/price-pages.ts: the use-case pages, docs/agents.ts).
 *  Served from the build's files before the Worker, as the pages under isSitePage's directories are; the Worker answers
 *  only an address under them with no file (not found). The build stops when this list and the pages it writes differ
 *  (price-pages.ts). */
export const SITE_ROOT_PAGES = ['/email-for-ai-agents', '/cheapest-email-api', '/free-email-api'];
/** The public pages, as one pattern: the homepage, the price calculator and every page under /pricing, /compare,
 *  /alternatives, /docs and /legal, and the top-level pages above. Search engines may index them; every other address
 *  the dashboard's shell answers is a signed-in screen (Overview, Domains, Connect …), which a crawler sees only as the
 *  sign-in, so the Worker and the Node server send it with X-Robots-Tag: noindex. A visitor with no trace of a session
 *  isn't asked for one on them: public/theme.js's early check (vite.config.ts fills this pattern in at build) and the
 *  app's (data/live.ts, asksOnlyIfLikely) both read it, and the layout gate (app/scripts/cls.mjs) fails a page it matches
 *  that asks. The build stops if a page it writes isn't matched (price-pages.ts, site-pages.ts). */
export const PUBLIC_PAGE = new RegExp(`^/$|^/(?:pricing|compare|alternatives|docs|legal)(?:/|$)|^(?:${SITE_ROOT_PAGES.map(page => page.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})$`);
export const isPublicPage = (pathname: string) => PUBLIC_PAGE.test(pathname);
/** One of those, or its address with a trailing slash (which the build's files answer with a redirect). */
export const isSiteRootPage = (pathname: string) => SITE_ROOT_PAGES.some(page => pathname === page || pathname === `${page}/`);
/** An address under the directories the build writes the site's own pages into (app/price-pages.ts): a comparison
 *  (/compare/<vendor>), a vendor's pricing page (/pricing/<vendor>) or its alternatives page (/alternatives/<vendor>). The
 *  Worker serves them from the build's files. */
export const isSitePage = (pathname: string) => /^\/(?:compare|pricing|alternatives)\//.test(pathname);
/** Where one of those the build didn't make is (and /compare, without its page): nowhere (404), never the dashboard. */
export const isMissingComparePage = (pathname: string) => pathname === '/compare' || isSitePage(pathname) || (SITE_ROOT_PAGES.some(page => pathname.startsWith(`${page}/`)) && !isSiteRootPage(pathname));
/** Where a reference page the build didn't make is (app/site-pages.ts writes one per operation): not found, rather than
 *  the docs' "Page not found" with 200, which search engines count as a soft 404. */
export const isMissingDocsPage = (pathname: string) => pathname.startsWith('/docs/api/') || /^\/docs\/[^/]+\.md$/.test(pathname);
/** Where a legal document the build didn't make a page for is (app/site-pages.ts writes one per document): not found,
 *  for the same reason. (/legal itself, and /legal/ on its way there, are the index.) */
export const isMissingLegalPage = (pathname: string) => /^\/legal\/[^/]/.test(pathname);
/** Reference pages search engines indexed under an operation's old name (Search Console, 26 Nov 2026): rules were
 *  called rituals, and AI decisions omens. Each old address moves for good (301) to the page under the new name, so it
 *  keeps what it had; the other operations that left the API (the support agent's, and the removed ones) stay not found.
 *  The old names are in no sitemap or llms.txt. app/site-pages.ts refuses a build where a new name has no page. */
export const RENAMED_OPERATIONS: Record<string, string> = {
  applyRituals: 'applyRules', attachRituals: 'attachRules', checkRitual: 'checkRule', createRitualFromRecipe: 'createRuleFromRecipe',
  deleteRitual: 'deleteRule', getRitual: 'getRule', getRituals: 'getRules', getRitualTypings: 'getRuleTypings', getRitualVersion: 'getRuleVersion',
  listRitualRecipes: 'listRuleRecipes', listRitualTemplates: 'listRuleTemplates', listRitualVersions: 'listRuleVersions',
  restoreRitualVersion: 'restoreRuleVersion', saveRitual: 'saveRule', testRituals: 'testRules', updateRitual: 'updateRule',
  updateRitualFromRecipe: 'updateRuleFromRecipe', setOmenOptIns: 'setDecisionOptIns',
};
/** Where a reference page under an operation's old name went, or null. */
export const renamedDocsPage = (pathname: string) => {
  const id = pathname.startsWith('/docs/api/') ? pathname.slice('/docs/api/'.length) : '';
  return Object.hasOwn(RENAMED_OPERATIONS, id) ? `/docs/api/${RENAMED_OPERATIONS[id]}` : null;
};

/** Where an address the site moved goes, or null: an operation's reference page under its old name, and the alternatives
 *  pages' directory itself (/alternatives, with or without its slash), which is /compare, the page that lists them. */
export const movedPage = (pathname: string) => renamedDocsPage(pathname) ?? (pathname === '/alternatives' || pathname === '/alternatives/' ? '/compare' : null);

export function withSiteIndex(llms: string, site: string): string {
  const lines = site.trim();
  if (!lines) return llms;
  const at = llms.indexOf('\n## ');
  return at < 0 ? `${llms.trimEnd()}\n\n${lines}\n` : `${llms.slice(0, at + 1)}${lines}\n\n${llms.slice(at + 1)}`;
}
