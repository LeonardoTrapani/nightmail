// Run once on a clean Vite dist, under the deploy workflow's stage lock. The manifest and
// all files it names ship atomically in the Worker version; failed builds never advance it.
import assert from 'node:assert/strict';
import { readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

if (process.env.RETAIN_ASSETS === 'skip') {
  console.log('::warning::Skipping prior dashboard asset retention (RETAIN_ASSETS=skip).');
  process.exit(0);
}

// The stage's origin, then its earlier one: the deploy that first adds nightmail.dev builds while only bane.mx serves
// the live version. Both custom domains serve the same Worker, so the first that answers the manifest is the source.
const origins = { 'https://nightmail.dev': ['https://nightmail.dev', 'https://bane.mx'], 'https://dev.nightmail.dev': ['https://dev.nightmail.dev', 'https://dev.bane.mx'] }[process.argv[2]];
assert(origins, `Unknown origin ${process.argv[2]}`);
let origin;
const dist = 'app/dist', assets = join(dist, 'assets'), manifest = 'asset-history.json';
const hashed = /^[\w.~\-]+-[\w-]{8}\.[a-zA-Z0-9]+$/;
const maxSize = 25 * 1024 * 1024, maxFiles = 20_000;
const retryDelaysMs = [1_000, 3_000];
const current = (await readdir(assets)).filter(name => hashed.test(name)).sort();
assert(current.length > 0);
const local = new Set(current);
const written = [];

class OriginUnreachableError extends Error {
  constructor(message, options) { super(message, options); this.name = 'OriginUnreachableError'; }
}

function isUnreachable(error) {
  const code = error?.code ?? error?.cause?.code;
  if (error instanceof TypeError && error.cause?.message === 'unexpected redirect') return false;
  return error instanceof OriginUnreachableError
    || error?.name === 'TimeoutError'
    || error?.name === 'AbortError'
    || error instanceof TypeError
    || (typeof code === 'string' && code.startsWith('UND_ERR_'));
}

async function get(path) {
  const url = origin + path;
  for (let attempt = 1; ; attempt++) {
    let response;
    try {
      response = await fetch(url, { cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(30_000) });
      if (response.status >= 500 && response.status <= 599) {
        await response.body?.cancel().catch(() => {});
        throw new OriginUnreachableError(`${path} returned ${response.status}`);
      }
      if (response.status === 200) {
        return { contentType: response.headers.get('content-type') ?? '', body: Buffer.from(await response.arrayBuffer()) };
      }
    } catch (error) {
      if (!isUnreachable(error)) throw error;
      const wrapped = error instanceof OriginUnreachableError
        ? error : new OriginUnreachableError(`${path} failed: ${error.message}`, { cause: error });
      if (attempt > retryDelaysMs.length) throw wrapped;
      const delay = retryDelaysMs[attempt - 1];
      console.log(`::warning::${url} attempt ${attempt}/${retryDelaysMs.length + 1} failed (${wrapped.message}); retrying in ${delay / 1000}s.`);
      await new Promise(resolve => setTimeout(resolve, delay));
      continue;
    }
    assert.equal(response.status, 200, `${path} returned ${response.status}`);
  }
}

async function materialize(name) {
  assert(typeof name === 'string' && hashed.test(name), 'Invalid asset name in history');
  if (local.has(name)) return;
  const { contentType, body } = await get('/assets/' + name);
  assert(!contentType.includes('text/html'), `Dashboard shell returned for ${name}`);
  assert(body.length && body.length <= maxSize, `Invalid size for ${name}`);
  const dest = join(assets, name);
  await writeFile(dest, body, { flag: 'wx' });
  written.push(dest);
  local.add(name);
}

// Pre-manifest versions serve index.html at the manifest URL. Follow their actual Vite
// import/preload graph, including dynamic imports nested inside other lazy chunks.
async function legacyBuild(html) {
  const refs = text => Array.from(text.matchAll(/["'`](?:\/?assets\/|\.\/)([\w.~\-]+-[\w-]{8}\.(?:js|css))["'`]/g), m => m[1]);
  const names = new Set(refs(html));
  assert([...names].some(name => /^index-.*\.js$/.test(name)), 'Expected live Nightmail dashboard');
  for (const name of names) {
    assert(names.size <= maxFiles);
    await materialize(name);
    if (name.endsWith('.js')) for (const dep of refs(await readFile(join(assets, name), 'utf8'))) names.add(dep);
  }
  return [...names].sort();
}

let live, previous;
try {
  let hardError;
  for (const candidate of origins) {
    try { origin = candidate; live = await get('/' + manifest); break; }
    catch (error) {
      console.log(`${candidate}: ${error.message}`);
      if (!(error instanceof OriginUnreachableError)) hardError ??= error;
      if (candidate === origins.at(-1)) {
        throw hardError ?? new OriginUnreachableError(`All origins unreachable (last: ${error.message})`, { cause: error });
      }
    }
  }
  const text = live.body.toString('utf8');
  const history = live.contentType.includes('text/html')
    ? [await legacyBuild(text)] : JSON.parse(text);
  assert(Array.isArray(history) && history.length >= 1 && history.length <= 4);
  previous = history.slice(0, 3);
  assert(previous.every(build => Array.isArray(build) && build.length > 0 && build.length <= maxFiles));
  const missing = [...new Set(previous.flat())].filter(name => !local.has(name));
  for (let i = 0; i < missing.length; i += 8) {
    const results = await Promise.allSettled(missing.slice(i, i + 8).map(materialize));
    const failure = results.find(r => r.status === 'rejected' && !(r.reason instanceof OriginUnreachableError))
      ?? results.find(r => r.status === 'rejected');
    if (failure) throw failure.reason;
  }
} catch (error) {
  if (error instanceof OriginUnreachableError) {
    await Promise.allSettled(written.map(file => rm(file, { force: true })));
    console.log(`::warning::Skipping prior dashboard asset retention because the live origin is unreachable: ${error.message}`);
    process.exit(0);
  }
  throw error;
}
await writeFile(join(dist, manifest), JSON.stringify([current, ...previous]), { flag: 'wx' });

const files = (await readdir(dist, { recursive: true, withFileTypes: true })).filter(f => f.isFile());
assert(files.length <= maxFiles, `Workers asset file limit exceeded: ${files.length}`);
for (const f of files) assert((await stat(join(f.parentPath, f.name))).size <= maxSize, `${f.name} exceeds 25 MiB`);
console.log(`Dashboard assets: ${current.length} current; ${local.size - current.length} additional files from ${previous.length} prior build(s).`);
