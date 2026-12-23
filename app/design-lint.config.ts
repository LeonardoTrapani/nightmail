// The dashboard's design rules, checked by scripts/design-lint (bun run design-lint). Each rule says why it exists and
// what to use instead, from tokens.css, ui.css and components/ui; the allowlists below are the exceptions the design
// system itself makes, each with its reason. Every rule is at level 'error': the pre-merge check
// (api/scripts/check-premerge.ts) and CI fail on a violation. (A new rule can start at 'report', which prints and never
// fails, until the code it finds is fixed.) Inline, a CSS line can opt out with
// `/* stylelint-disable-next-line nightmail/<rule> -- <reason> */`.

/** Files by glob (relative to app/), a CSS rule by its selector, or both. */
export type Allow = { files?: string[]; selector?: RegExp; reason: string }
export type Level = 'report' | 'error'
export type Rule = { level: Level; title: string; why: string; use: string; allow?: Allow[] }

// Pages outside the dashboard keep a design of their own.
const ignore: Allow[] = [
  { files: ['src/styles/tokens.css'], reason: 'where the tokens are defined' },
  { files: ['src/features/home/tv/**'], reason: 'the homepage\'s television, outside the console: a photographed set with its own palette, sizes and edges' },
  { files: ['src/features/pricing/**'], reason: 'the price and compare pages, outside the console: their own rules, rings and colours' },
  { files: ['src/features/legal/**'], reason: 'the legal documents, outside the console: they rule their tables (--color-border)' },
]

// The campaign composer's sheet shows the email as it is delivered: mail clients get the email's own literal styles
// (colours, px, fonts, its divider block), not the dashboard's custom properties.
// The docs read signed out (.docs-page, features/docs/frame.tsx) are outside the dashboard and keep the type they were
// drawn with; the same pages in the dashboard take its rules.
const publicDocs: Allow = { selector: /^\.docs-page\b/, reason: 'the docs read signed out, outside the dashboard: their own mono labels' }
const email: Allow = { selector: /\.composer-(?:document|static-doc)\b/, reason: 'the email itself, styled as delivered (mail clients get no tokens)' }


const config = {
  include: ['src/**/*.css', 'src/**/*.ts', 'src/**/*.tsx'],
  ignore,
  rules: {
    flat: {
      level: 'error',
      title: 'Flat: no gradients, no decorative shadows',
      why: 'The dashboard wears the OpenCode Console\'s system flat: an area is a card (a faint border, one step of fill) and a control a hairlined box; nothing carries a gradient, a glow, a gloss or a shadow of its own. Only what floats over the page lifts (tokens.css, --shadow-popover and --shadow-dialog), and the app\'s one panel has the Console\'s raised edge instead of a border (--shadow-panel: a half-pixel ring and the faintest lift).',
      use: 'Remove the gradient or shadow. A card: border: 1px solid var(--color-border-muted); background: var(--color-card) (or <Panel>). What floats over the page: box-shadow: var(--shadow-popover) (a menu, a toast) or var(--shadow-dialog).',
      allow: [
        email,
        { selector: /mask|fade|skeleton/, reason: 'a mask or a scroll fade is not paint' },
        { selector: /support-status__text/, reason: 'a working status shimmers, as the Console\'s TextShimmer does: motion that says the agent is working' },
        { selector: /color-swatch/, reason: 'the slash through an unset colour is a glyph drawn with hard stops, not a gradient fill' },
        { selector: /privacy|private/, reason: 'privacy mode blurs an address with a text shadow: it hides, it does not decorate' },
      ],
    },
    'sentence-case': {
      level: 'error',
      title: 'Sentence case, never uppercase labels',
      why: 'Labels are sentence case in Inter (a group\'s name, a table\'s head, a section\'s title); tracked uppercase labels were the old mono system\'s.',
      use: 'Remove text-transform: uppercase and its letter-spacing; a small label is font-size: var(--text-label); font-weight: var(--font-weight-medium); color: var(--color-muted).',
      allow: [email, publicDocs, { selector: /\[data-method\]|method/, reason: 'an HTTP method is written in capitals (GET, POST)' }],
    },
    'no-mono-alias': {
      level: 'error',
      title: 'Mono only for code',
      why: 'The interface is Inter throughout: figures, counts, timestamps and labels take tabular figures from body, not a monospace face. --font-mono is the old data face\'s name and is defined only outside the dashboard now; monospace is --font-code, for code, IDs, keys, DNS values and editors.',
      use: 'Remove the font-family (the text is Inter already; add font-variant-numeric: tabular-nums if it lost it), or var(--font-code) where the text is code, an ID, a key, a DNS value or an address to copy.',
      allow: [email, publicDocs],
    },
    'token-color': {
      level: 'error',
      title: 'Colours from tokens',
      // A scope that sets a token again (--color-surface: #FFFFFF on the composer's light email sheet) is not checked.
      why: 'Every colour is a token from tokens.css (the OpenCode Console\'s greys, alpha lines and state colours), so both themes stay in step; hue appears only as the one blue, status inks and tags, and chart series.',
      use: 'A token for the role (tokens.css): a neutral (--color-text, --color-muted, --color-layer-1, --color-control …), a status ink or marker (--color-danger, --color-success-marker …) or a chart series (--color-series-*).',
      allow: [
        email,
        { files: ['src/components/EmailFrame.tsx', 'src/components/EmailPreview.tsx'], reason: 'the email itself, rendered as delivered' },
        { selector: /\.composer-(?:skeleton-canvas|starting)\b/, reason: 'a skeleton on the email\'s sheet, white in both themes (--color-email-surface), where a theme token would turn dark' },
        { files: ['src/components/AwsLogo.tsx'], reason: 'AWS\'s brand orange in its mark' },
        { selector: /\.campaign-presence__face\b|\.presence-(?:pointer|tag)\b/, reason: 'each collaborator\'s own colour (PRESENCE_COLORS) with white ink, the same in both themes, as a person\'s colour is theirs everywhere' },
      ],
    },
    'token-space': {
      level: 'error',
      title: 'Spacing from tokens',
      why: 'Margins, padding and gaps come from the spacing scale (--space-4 … --space-40, and --space-2 for a track\'s inset or the split between two filled rows), so rhythm stays even across pages.',
      use: 'var(--space-N), or calc(-1 * var(--space-N)) for a negative margin.',
      properties: ['margin', 'margin-top', 'margin-right', 'margin-bottom', 'margin-left', 'margin-block', 'margin-block-start', 'margin-block-end', 'margin-inline', 'margin-inline-start', 'margin-inline-end', 'padding', 'padding-top', 'padding-right', 'padding-bottom', 'padding-left', 'padding-block', 'padding-block-start', 'padding-block-end', 'padding-inline', 'padding-inline-start', 'padding-inline-end', 'gap', 'row-gap', 'column-gap', 'grid-gap'],
      allow: [email],
    },
    'token-radius': {
      level: 'error',
      title: 'Radii from tokens',
      why: 'Corners come from the radius scale (--radius-2xs 2 for tags and marks, --radius-xs 4, --radius-sm 6 for controls and cards, --radius-lg 8, --radius-dialog 12, --radius-sheet 14), so controls and surfaces round alike.',
      use: 'var(--radius-xs | --radius-sm | --radius-md | --radius-lg), var(--radius-2xs) for a mark, var(--radius-sheet) for a sheet; 50% for a dot or a face.',
      allow: [email],
    },
    'token-font-size': {
      level: 'error',
      title: 'Font sizes from tokens',
      why: 'Type has one size per role (--text-label 11, --text-md 13 for everything read, --text-heading and --text-title 15, --text-figure 24, --text-display 26; tokens.css).',
      use: 'var(--text-…) for the role: label, xs, sm, md (body), section, heading, lg, title, xl, figure, display.',
      allow: [email],
    },
    'font-family': {
      level: 'error',
      title: 'Fonts from tokens',
      why: 'The dashboard sets Inter for the interface and OpenTUI Mono for code, through the font tokens and their metric-matched fallbacks.',
      use: 'var(--font-body) (Inter) or var(--font-code) (code, IDs, keys); inherit to follow the parent. Most rules need no font-family at all.',
      allow: [email],
    },
    'lucide-icons': {
      level: 'error',
      title: 'Icons from lucide-react',
      why: 'Every glyph is a static Lucide icon on one size and stroke scale (components/ui/icon.tsx); other packs and hand-drawn SVGs draw at other weights.',
      use: 'Import the glyph from lucide-react and render <Icon icon={Glyph} size="md" /> (components/ui/icon.tsx).',
      // An inline <svg> counts as an icon when it is small: a literal square-ish viewBox up to 48 units, or a literal
      // width or height up to 32. Charts and the brand's marks have computed or wide viewBoxes and are not icons.
      maxViewBox: 48,
      maxSize: 32,
      allow: [
        { files: ['src/components/NightmailLogo.tsx', 'src/components/AnomalyLogo.tsx'], reason: 'the brand\'s marks' },
        { files: ['src/components/AwsLogo.tsx'], reason: 'AWS\'s mark, a third party\'s brand (onboarding\'s AWS option): Lucide draws no brands' },
        { files: ['src/components/GitHubMark.tsx'], reason: 'GitHub\'s mark, for the link to the repository: Lucide carries no brand marks' },
        { files: ['src/styles/ui.css'], selector: /select\.ui-native-select/, reason: 'Lucide\'s chevron-down, drawn in CSS because a native select has no children' },
      ],
    },
    'page-full-width': {
      level: 'error',
      title: 'Page widths from the page tokens',
      why: 'Every page is one width (tokens.css, --page-width: at most 1368px, the Console\'s frame), centred by the shell (app.css, .page-surface), with a side selector (<SubNav>) or a rail (<PageColumns>) inside it. A cap of its own puts a page off the two edges every other page shares.',
      use: 'Remove the max-width; the page takes the shell\'s width. Lay it out with <SubNav> for a side selector or <PageColumns> for a main column and a rail. Keep a reading measure on prose itself (max-width in ch or rem on the <p>).',
      // A cap of at least this many px on a block that is not text, a control or an overlay is a page container's cap.
      // Measures in ch or em are text measures and never count.
      minCapPx: 400,
      notContainers: /(^|[\s>+~(,])(p|li|ol|ul|h[1-6]|dd|dt|label|code|pre|summary|blockquote|input|textarea|select)\b|input|field|search|select|chip|trigger|tooltip|popover|menu|toast|dialog|crumb|caption|label|cm-/,
      allow: [
        email,
        { selector: /\.campaign-compose-sheet\b|\.studio-notices\b|\.email-text\b/, reason: 'an email at its own width: the composer\'s sheet (680px) and its notices, and an email\'s plain text (800px)' },
        { selector: /\.onboarding-workspace\b/, reason: 'the onboarding header\'s workspace picker: half the header, and a longer name wraps' },
        { selector: /\.onboarding(?:--(?:narrow|choice|wide))?(?![\w-])|\.onboarding-notice(?![\w-])/, reason: 'Ryan: onboarding is a centred reading column (2026-11-25)' },
      ],
    },
    'no-label-truncation': {
      level: 'error',
      title: 'Labels are never truncated',
      why: 'A label (navigation, a tab, a field\'s or fact\'s name, a status, a title, a button) reads whole: an ellipsis hides what a control does.',
      use: 'Let the label wrap (drop white-space: nowrap and text-overflow; overflow-wrap: anywhere) or give it room. Long data has components of its own: Identifier for IDs, PrivateAddress for addresses.',
      // What may be cut: long free text whose whole is a click away (the row, the detail page, the copy button), matched
      // against the CSS selector. Derived from the comments beside each cut in the stylesheets.
      allow: [
        email,
        { selector: /snippet|subject|preview|__said\b|__body\b|__detail\b|[_-]note\b|-desc\b|__desc\b|sample|recent/, reason: 'message content and free text: snippets, subjects, a server\'s reply, notes, details and descriptions' },
        { selector: /__hint\b/, reason: 'a figure\'s or disclosure\'s hint: secondary detail beside a label, which gives way so the label reads whole' },
        { selector: /address|email|sender|recipient|__from\b|__who\b|-who\b|__people\b|-to\b|__to\b|user|people/, reason: 'people and addresses (PrivateAddress cuts a revealed address in place)' },
        { selector: /identifier|[-_]id\b|\bcode\b|__key\b|prefix|token|__link\b|url|host|domain|chain|match|__local\b/, reason: 'IDs, keys, links, hosts and patterns: compared by their ends and copied whole' },
        { selector: /names?\b|__workspace\b|file|attachment|issue|__ritual\b|__first\b|-rule\b|-from\b/, reason: 'names people gave things (a campaign, contact, file, workspace or rule) and who made a change' },
        { selector: /\.studio-bar__crumb-text\b|\.studio-title\b|\.rule-page \.ui-page-header h1\b|\.campaign-audience-source\b/, reason: 'a campaign\'s, newsletter\'s, list\'s or rule\'s name on an editor\'s or review\'s reserved line; the name field, its title and the list say it whole' },
        { selector: /\.billing-summary__card-brand\b/, reason: 'a payment card\'s brand gives way on the summary\'s one-line figure, so its last four digits always show; the card\'s menu says it whole' },
        { selector: /\.ui-select-trigger > span|select\.ui-native-select/, reason: 'a select\'s chosen value on a control\'s one line (a native select cannot wrap); its menu lists every option whole' },
        { selector: /\bdd\b|input|clip\b/, reason: 'a fact\'s value (dd), a field\'s typed value, a cell value Receiving clips to one line (inbound.css)' },
        { selector: /(^|[\s.-])[\w-]*cell\b|\.ui-table td\b|\.recipe-sentence\b|\.glass-region:not\(\.glass-region--head\)|\.glass-region__place\b|\.dlv-row:not/, reason: 'a table cell\'s value in a fixed column and row (DataTable, a recipe\'s rule, Glass\'s region and deliverability tables): the row or its page says it whole' },
        { selector: /\.ui-card__(title|segment|link|line)\b|button\.ui-card__link/, reason: 'a phone\'s card shows a row\'s values in a fixed height; the card opens it whole (DataTable)' },
        { selector: /\.campaign-status-line\b|\.dlv-status\b|\.support-tray__line\b|\.score-card__pending\b/, reason: 'a status message on lines reserved so it arriving or changing moves nothing (a sending campaign\'s wait, VDM\'s read, an upload\'s error in the support tray\'s 24px line, the sender score\'s 64px tile); its title, page or detail says it whole' },
        { selector: /\.standing-banner__/, reason: 'the standing banner reserves its lines so a late reason moves nothing; the page it links says it whole (app.css)' },
        { selector: /\.ui-status__label\b/, reason: 'a status tag is one 16px line; a word cut by its cell is said whole on hover (StatusBadge)' },
      ],
    },
  },
} satisfies { include: string[]; ignore: Allow[]; rules: Record<string, Rule & Record<string, unknown>> }

export default config
export type RuleId = keyof typeof config.rules
