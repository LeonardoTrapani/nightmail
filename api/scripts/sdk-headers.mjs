// Runs after openapi-ts in `bun run sdk`: the generated client loses headers passed as a Headers instance or as
// [name, value] pairs (hey-api/hey-api#4478), so an Idempotency-Key given that way was never sent.
// - Each operation that adds a Content-Type spreads options.headers into an object: it now spreads
//   headerRecord(options.headers) (sdk/src/headers.ts), which copies every form.
// - mergeHeaders, which every request goes through, read pairs as an object (index keys): it now takes them as pairs.
// Every rewrite must match: when the generator changes its output, this fails instead of shipping the bug again.
import { readFileSync, writeFileSync } from 'node:fs';

const sdk = new URL('../../sdk/src/', import.meta.url);
function rewrite(file, steps) {
  const path = new URL(file, sdk);
  let text = readFileSync(path, 'utf8');
  for (const [name, from, to, done] of steps) {
    const before = text;
    text = text.replace(from, to);
    if (text === before && !done.test(text)) throw new Error(`api/scripts/sdk-headers.mjs: ${file} no longer has ${name}. Update this script for the generator's new output.`);
  }
  writeFileSync(path, text);
}
rewrite('sdk.gen.ts', [
  ['its client import', /^(import \{ client \} from '\.\/client\.gen\.js';\n)(?!import \{ headerRecord \})/m, "$1import { headerRecord } from './headers.js';\n", /^import \{ headerRecord \} from '\.\/headers\.js';$/m],
  ['operations spreading options.headers', /\.\.\.options(\??)\.headers\b/g, '...headerRecord(options$1.headers)', /\.\.\.headerRecord\(options\??\.headers\)/],
]);
rewrite('client/utils.gen.ts', [
  ['mergeHeaders reading each header', 'header instanceof Headers ? headersEntries(header) : Object.entries(header)', 'header instanceof Headers ? headersEntries(header) : Array.isArray(header) ? header : Object.entries(header)', /Array\.isArray\(header\) \? header : Object\.entries\(header\)/],
]);
