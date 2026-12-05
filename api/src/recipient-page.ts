import { productName } from './brand.js';
import { WORDMARK } from './brand-marks.js';

// The pages a recipient of someone's email opens, with no account: forwarding's confirm and stop pages
// (webhooks/endpoints.ts), the unsubscribe and preference pages (audience/unsubscribe.ts), the shared link host's root
// (domains/link-hosts.ts) and the support Worker's own pages (support/src/worker.ts). One centred flat card in the
// reader's light or dark: the dashboard's ink and primary button (#111 with white words on light, #F2F2F2 with #111 on
// dark), system sans. Below 480 px buttons go full width. No script, font or picture to fetch (the wordmark is inline),
// so each page's policy allows nothing but its inline style. It imports only the brand, so the support Worker compiles it.

const BASE = `*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,Helvetica,Arial,sans-serif;font-size:16px;line-height:24px;color:#171717;background:#f4f4f3;-webkit-font-smoothing:antialiased;-webkit-text-size-adjust:100%}
main{max-width:480px;margin:0 auto;padding:12vh 20px 48px}
.mark{display:block;width:129px;height:12px;margin:0 auto 28px;fill:#171717}
.card{background:#fff;border:1px solid #e4e4e2;border-radius:12px;padding:32px}
h1{font-size:22px;line-height:28px;font-weight:600;letter-spacing:-0.01em;margin:0 0 12px;text-wrap:balance}
p{margin:0 0 16px;color:#3d3d3d}p:last-child{margin-bottom:0}
strong{font-weight:600;color:#171717;overflow-wrap:anywhere}
a{color:#171717;text-decoration:underline;text-underline-offset:3px;overflow-wrap:anywhere}
.muted{font-size:14px;line-height:20px;color:#5d5d5d}
button{font:inherit;font-size:15px;line-height:20px;font-weight:600;min-height:44px;padding:11px 20px;border-radius:8px;border:1px solid #111;background:#111;color:#fff;cursor:pointer}
button.secondary{background:transparent;color:#171717;border-color:#d4d4d2}
button:focus-visible,a:focus-visible{outline:2px solid #171717;outline-offset:2px}
@media (max-width:480px){main{padding-top:40px}.card{padding:24px 20px}button{width:100%}}
@media (prefers-color-scheme:dark){body{background:#0e0e0e;color:#ededed}.mark{fill:#ededed}.card{background:#181818;border-color:#2a2a2a}p{color:#c7c7c7}strong,h1,a{color:#ededed}.muted{color:#a3a3a3}button{background:#f2f2f2;border-color:#f2f2f2;color:#111}button.secondary{background:transparent;color:#ededed;border-color:#3d3d3d}button:focus-visible,a:focus-visible{outline-color:#ededed}}`;
const WORDMARK_SVG = `<svg class="mark" viewBox="0 0 ${WORDMARK.w} ${WORDMARK.h}" role="img" aria-label="${productName}"><path fill-rule="evenodd" d="${WORDMARK.d}"/></svg>`;
const escapeTitle = (value: string) => value.replace(/[&<>"']/g, ch => `&#${ch.charCodeAt(0)};`);

/**
 * A whole recipient page: `title` as its title and heading (text, escaped here), `body` as markup the caller escaped.
 * `wordmark: false` for a page on a customer's own link host that speaks for the sender (unsubscribe and preferences),
 * which names no installation. `style` adds the page's own rules after the shared ones; `head`, more for the head.
 */
export function recipientPage(title: string, body: string, options: { wordmark?: boolean; style?: string; head?: string } = {}) {
  const heading = escapeTitle(title);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>${heading}</title>${options.head ?? ''}<style>${BASE}${options.style ?? ''}</style></head>`
    + `<body><main>${options.wordmark === false ? '' : WORDMARK_SVG}<div class="card"><h1>${heading}</h1>${body}</div></main></body></html>`;
}