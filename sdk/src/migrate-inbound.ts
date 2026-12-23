// `nightmail migrate-inbound`: copies an inbound.new setup (domains, addresses, catch-alls, webhooks, forwards, Slack and
// Discord endpoints, IMAP mailboxes) into a Nightmail workspace. A dry run by default; --apply creates what's missing and
// skips what exists, so it can run again after DNS is published. It never deletes anything, on either side, and never
// changes DNS. It talks to both APIs with fetch alone (no dependencies) and never prints or logs either API key.
import { randomBytes } from 'node:crypto'
import { chmod, readFile, rename, unlink, writeFile } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'
import { envNames, hostedDomain, publicOrigin, sdkPackage } from './brand.js'

const INBOUND_ORIGIN = 'https://inbound.new'
const INBOUND_IMAP = 'imap.inboundemail.com'
const MANAGED_ROOT = 'inbnd.dev'
const MIGRATED_BY = 'Migrated from inbound.new'
/** How long one request may take, headers and body, before the run gives up on it. */
const REQUEST_TIMEOUT_MS = 30_000
/** More pages than any real account has: a server that keeps answering "more" fails the run instead of looping. */
const MAX_PAGES = 10_000

export const migrateInboundUsage = `Usage: INBOUND_API_KEY=… NIGHTMAIL_API_KEY=… npx ${sdkPackage} migrate-inbound [options]

Copies domains, addresses, catch-alls, webhooks, forwards, Slack/Discord endpoints and IMAP mailboxes from
inbound.new to Nightmail. Nothing is created without --apply, nothing is ever deleted, and DNS is never changed.

  --apply                  Create what's missing in Nightmail (default: a dry run that only prints the plan)
  --secrets-out <file>     Save new webhook secrets and app passwords to this file (mode 0600)
  --show-secrets           Print new secrets in full instead of masked
  --create-app-passwords   Also create an IMAP/SMTP app password for each migrated mailbox
  --sending-only           Only add sending domains. Skip receiving hosts, routes, inboxes and receiving MX records.
  --domain <name>          Only migrate this domain (repeatable)
  --json                   Print the plan and results as JSON
  --inbound-base <url>     inbound.new origin (default ${INBOUND_ORIGIN})
  --nightmail-base <url>   Nightmail origin (default ${publicOrigin}, or NIGHTMAIL_API_URL)

NIGHTMAIL_API_KEY must be an unrestricted workspace key with manage permission (API keys → Create key).`

type Json = Record<string, any>
type Options = { sendingOnly: boolean; apply: boolean; json: boolean; showSecrets: boolean; appPasswords: boolean; secretsOut?: string; domains: string[]; inboundBase: string; nightmailBase: string }
type State = 'create' | 'created' | 'exists' | 'waiting' | 'failed'
type Step = { kind: string; name: string; detail: string; state: State; error?: string; run?: () => Promise<string | void> }
type Destination = { ref: string; kind: 'webhook' | 'forward' | 'slack' | 'discord' }
/** plain: an existing receiving address, not a persistent inbox (no IMAP, no app passwords). problem: why it can't be used. */
type Inbox = { id?: string; name: string; plain?: boolean; problem?: string }

class ApiError extends Error { constructor(readonly status: number, readonly code: string, message: string) { super(message) } }
class UsageError extends Error {}

function parseOptions(argv: string[]): Options {
  const options: Options = { sendingOnly: false, apply: false, json: false, showSecrets: false, appPasswords: false, domains: [], inboundBase: INBOUND_ORIGIN, nightmailBase: envNames('API_URL').map(key => process.env[key]).find(Boolean) ?? publicOrigin }
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!
    const next = () => { const value = argv[++i]; if (!value || value.startsWith('--')) throw new UsageError(`${flag} needs a value.`); return value }
    if (flag === '--apply') options.apply = true
    else if (flag === '--dry-run') options.apply = false
    else if (flag === '--sending-only') options.sendingOnly = true
    else if (flag === '--json') options.json = true
    else if (flag === '--show-secrets') options.showSecrets = true
    else if (flag === '--create-app-passwords') options.appPasswords = true
    else if (flag === '--secrets-out') options.secretsOut = next()
    else if (flag === '--domain') options.domains.push(next().toLowerCase())
    else if (flag === '--inbound-base') options.inboundBase = next()
    else if (flag === '--nightmail-base') options.nightmailBase = next()
    else if (flag === '--help' || flag === '-h') continue
    // A key on the command line shows up in `ps` and shell history.
    else if (/key|token/i.test(flag)) throw new UsageError('Pass API keys in INBOUND_API_KEY and NIGHTMAIL_API_KEY, not on the command line.')
    else throw new UsageError(`Unknown option ${flag}.`)
  }
  for (const key of ['inboundBase', 'nightmailBase'] as const) {
    options[key] = options[key].replace(/\/+$/, '')
    if (!/^https?:\/\/[^/?#]+$/.test(options[key])) throw new UsageError(`${options[key]} isn't an origin like https://example.com.`)
  }
  if (options.sendingOnly && options.appPasswords) throw new UsageError('--sending-only cannot create mailbox passwords.')
  return options
}

/** A JSON API client. The key goes only in the Authorization header, never into a message. */
function client(origin: string, key: string, errorOf: (body: Json, status: number) => { code: string; message: string }) {
  return async function call(method: string, path: string, body?: unknown): Promise<Json> {
    const where = `${method} ${path.split('?')[0]}`
    for (let attempt = 0; ; attempt++) {
      let response: Response, text: string
      try {
        // The signal bounds the body too: a server that sends headers and then stalls times out as well.
        response = await fetch(origin + path, { method, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS), headers: { authorization: `Bearer ${key}`, accept: 'application/json', ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, body: body === undefined ? undefined : JSON.stringify(body) })
        text = await response.text()
      } catch (error) {
        const name = (error as Error).name
        if (name === 'TimeoutError' || name === 'AbortError') throw new ApiError(0, 'TIMEOUT', `${where}: no answer in ${REQUEST_TIMEOUT_MS / 1000} s.`)
        const cause = (error as Error & { cause?: Error }).cause
        throw new ApiError(0, 'NETWORK', `${where}: ${cause?.message || (cause as NodeJS.ErrnoException | undefined)?.code || (error as Error).message}`)
      }
      let parsed: Json | null = null
      try { parsed = JSON.parse(text) as Json } catch { /* not JSON */ }
      if (response.status === 429 && attempt < 3) { await new Promise(resolve => setTimeout(resolve, Math.min(30, Number(response.headers.get('retry-after')) || 2 ** attempt) * 1000)); continue }
      if (!response.ok) { const { code, message } = errorOf(parsed ?? {}, response.status); throw new ApiError(response.status, code, `${where}: ${response.status} ${code}${message ? `: ${message}` : ''}`) }
      return parsed ?? {}
    }
  }
}
type Call = ReturnType<typeof client>

/** inbound.new pages: limit (at most 100) and offset, until pagination.hasMore is false. */
async function inboundAll(call: Call, path: string): Promise<Json[]> {
  const all: Json[] = [], seen = new Set<string>()
  for (let offset = 0, pages = 0; ; offset += 100) {
    if (++pages > MAX_PAGES) throw new ApiError(0, 'PAGINATION', `GET ${path}: more than ${MAX_PAGES} pages; stopped.`)
    const page = await call('GET', `${path}?limit=100&offset=${offset}`)
    const data: Json[] = Array.isArray(page.data) ? page.data : []
    // A page whose every item came before means the offset is ignored: it would repeat forever.
    const ids = data.map(item => item?.id != null ? String(item.id) : JSON.stringify(item))
    if (ids.length && ids.every(id => seen.has(id))) throw new ApiError(0, 'PAGINATION', `GET ${path}: offset ${offset} repeated an earlier page; stopped.`)
    ids.forEach(id => seen.add(id))
    all.push(...data)
    if (!page.pagination?.hasMore || !data.length) return all
  }
}
/** Nightmail pages: cursor, until nextCursor is null. */
async function nightmailAll(call: Call, path: string, limit: number): Promise<Json[]> {
  const all: Json[] = [], seen = new Set<string>()
  for (let cursor: string | null = null, pages = 0; ;) {
    if (++pages > MAX_PAGES) throw new ApiError(0, 'PAGINATION', `GET ${path}: more than ${MAX_PAGES} pages; stopped.`)
    const page: Json = await call('GET', `${path}?limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`)
    all.push(...(Array.isArray(page.data) ? page.data : []))
    cursor = typeof page.nextCursor === 'string' && page.nextCursor ? page.nextCursor : null
    if (!cursor) return all
    if (seen.has(cursor)) throw new ApiError(0, 'PAGINATION', `GET ${path}: the same page cursor came back twice; stopped.`)
    seen.add(cursor)
  }
}

/** An endpoint or rule name: lowercase letters, digits and hyphens, at most 63. */
const slug = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63).replace(/-+$/, '') || 'endpoint'
const hostOf = (address: string) => address.slice(address.lastIndexOf('@') + 1).toLowerCase()
const isManaged = (domain: string) => domain === MANAGED_ROOT || domain.endsWith(`.${MANAGED_ROOT}`)
/** inbound.new posts to Slack and Discord through a webhook endpoint whose URL is theirs. Nightmail takes only the
 *  providers' own URL shapes (api/src/webhooks/endpoints.ts pinnedUrl): a discordapp.com URL becomes discord.com, its
 *  query and /slack suffix are dropped, and any other URL stays an ordinary webhook. */
function chatEndpoint(url: string): { kind: 'slack' | 'discord'; url: string } | null {
  const slack = /^https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+$/.exec(url.trim())
  if (slack) return { kind: 'slack', url: slack[0] }
  const discord = /^https:\/\/(?:discord|discordapp)\.com\/api\/webhooks\/([0-9]+)\/([A-Za-z0-9_-]+)(?:\/slack)?\/?(?:\?.*)?$/.exec(url.trim())
  return discord ? { kind: 'discord', url: `https://discord.com/api/webhooks/${discord[1]}/${discord[2]}` } : null
}
const mask = (secret: string) => secret.length > 12 ? `${secret.slice(0, secret.indexOf('_') + 1)}••••${secret.slice(-4)}` : '••••'
const shellQuote = (text: string) => `'${text.replace(/'/g, `'\\''`)}'`
const chatName = (kind: 'slack' | 'discord') => kind === 'slack' ? 'Slack' : 'Discord'
/** Steps that wait on DNS or on an earlier step: they finish when the command runs again. */
const WAITING = new Set(['WAITING', 'RECEIVING_NOT_ACTIVE', 'RECEIVING_DOMAIN_REQUIRED', 'FORWARD_SENDER_REQUIRED', 'UNKNOWN_HOST'])

const isRecord = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value)
const errnoOf = (error: unknown) => (error as NodeJS.ErrnoException).code ?? (error as Error).message
const tempBeside = (path: string) => join(dirname(resolve(path)), `.${basename(path)}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`)
/** Reads --secrets-out and proves it can be replaced, before anything is created: a secret is shown once, so the run must not
 *  make one it can't keep. Only a missing file is fine; an unreadable or foreign one is never overwritten. */
async function prepareSecretsFile(path: string): Promise<Json> {
  if (/[\\/]$/.test(path)) throw new Error(`${path} names a folder. Nothing was created: pass a file path to --secrets-out.`)
  let text: string | null = null
  try { text = await readFile(path, 'utf8') } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw new Error(`Can't read ${path} (${errnoOf(error)}). Nothing was created: fix it or choose another --secrets-out.`)
  }
  let previous: Json = {}
  if (text !== null) {
    let parsed: unknown
    try { parsed = JSON.parse(text) } catch { /* checked below */ }
    if (!isRecord(parsed) || (parsed.webhooks !== undefined && !isRecord(parsed.webhooks)) || (parsed.appPasswords !== undefined && !isRecord(parsed.appPasswords)))
      throw new Error(`${path} isn't a secrets file this command wrote (a JSON object of webhooks and appPasswords). It was left unchanged and nothing was created: move it aside or choose another --secrets-out.`)
    previous = parsed
  }
  // Each save writes a temporary file beside it and renames it over: prove that works here now.
  const probe = tempBeside(path)
  try { await writeFile(probe, '', { flag: 'wx', mode: 0o600 }) } catch (error) {
    throw new Error(`Can't write in ${dirname(resolve(path))} (${errnoOf(error)}). Nothing was created: create the folder or choose another --secrets-out.`)
  }
  await unlink(probe).catch(() => {})
  return previous
}
/** Replaces the file in one step (a crash leaves the old file or the new one, never half of one), mode 0600. */
async function writeSecretsFile(path: string, content: Json) {
  const temp = tempBeside(path)
  try {
    await writeFile(temp, `${JSON.stringify(content, null, 2)}\n`, { flag: 'wx', mode: 0o600 })
    await chmod(temp, 0o600)
    await rename(temp, path)
  } catch (error) { await unlink(temp).catch(() => {}); throw error }
}

export async function migrateInbound(argv: string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) { console.log(migrateInboundUsage); return 0 }
  let options: Options
  try { options = parseOptions(argv) } catch (error) { console.error(`${(error as Error).message}\n\n${migrateInboundUsage}`); return 2 }
  const inboundKey = process.env.INBOUND_API_KEY, nightmailKey = envNames('API_KEY').map(key => process.env[key]).find(Boolean)
  if (!inboundKey || !nightmailKey) { console.error(`Set INBOUND_API_KEY and NIGHTMAIL_API_KEY.\n\n${migrateInboundUsage}`); return 2 }
  let previousSecrets: Json = {}
  if (options.apply && options.secretsOut) try { previousSecrets = await prepareSecretsFile(options.secretsOut) } catch (error) { console.error((error as Error).message); return 2 }
  const inbound = client(`${options.inboundBase}/api/e2`, inboundKey, body => ({ code: String(body.code ?? body.error ?? 'ERROR'), message: String(body.message ?? '') }))
  const nightmail = client(options.nightmailBase, nightmailKey, (body, status) => ({ code: String(body.error?.code ?? status), message: String(body.error?.message ?? '') }))
  const log = (line = '') => { if (!options.json) console.log(line) }
  log(`Reading inbound.new (${options.inboundBase}) and Nightmail (${options.nightmailBase})…`)

  // ── What inbound.new has ──
  let source: { domains: Json[]; addresses: Json[]; endpoints: Json[]; mailboxes: Json[]; guard: number }
  try {
    const [domains, addresses, endpoints, mailboxes, guard]: [Json[], Json[], Json[], Json[], number] = options.sendingOnly
      ? [await inboundAll(inbound, '/domains'), [], [], [], 0]
      : await Promise.all([
          inboundAll(inbound, '/domains'), inboundAll(inbound, '/email-addresses'), inboundAll(inbound, '/endpoints'), inboundAll(inbound, '/mailboxes'),
          inbound('GET', '/guard?limit=1').then(page => Number(page.pagination?.total ?? (Array.isArray(page.data) ? page.data.length : 0))).catch(() => 0),
        ])
    source = { domains, addresses, endpoints, mailboxes, guard }
  } catch (error) { console.error(`Couldn't read inbound.new: ${(error as Error).message}`); return 1 }

  // ── What Nightmail has ──
  let have: { domains: Map<string, Json>; endpoints: Map<string, Json>; addresses: Map<string, Json>; routes: Map<string, Json>; rules: Set<string> }
  try {
    const [domains, endpoints, addresses, routes, rules] = options.sendingOnly
      ? [await nightmailAll(nightmail, '/v1/domains', 10), [], [], [], { config: { rules: [] } }] as const
      : await Promise.all([
          nightmailAll(nightmail, '/v1/domains', 10), nightmailAll(nightmail, '/v1/endpoints', 200), nightmailAll(nightmail, '/v1/inbound/addresses', 100),
          nightmailAll(nightmail, '/v1/routing/routes', 100), nightmail('GET', '/v1/rules'),
        ])
    have = {
      domains: new Map(domains.map(domain => [String(domain.name).toLowerCase(), domain])),
      endpoints: new Map(endpoints.map(endpoint => [String(endpoint.name), endpoint])),
      addresses: new Map(addresses.map(address => [String(address.address).toLowerCase(), address])),
      routes: new Map(routes.map(route => [String(route.match).toLowerCase(), route])),
      rules: new Set(((rules.config?.rules ?? []) as Json[]).map(rule => String(rule.key))),
    }
  } catch (error) {
    const hint = error instanceof ApiError && (error.status === 401 || error.status === 403) ? ' Use an unrestricted workspace API key with manage permission.' : ''
    console.error(`Couldn't read Nightmail: ${(error as Error).message.replace(/\.?$/, '.')}${hint}`)
    return 1
  }

  const steps: Step[] = [], notMigrated: string[] = [], manual: string[] = []
  const step = (item: Step) => { steps.push(item); return item }
  const secrets: { webhooks: Json; appPasswords: Json } = { webhooks: {}, appPasswords: {} }
  const wanted = (domain: string) => !options.domains.length || options.domains.includes(domain)
  // Each new secret is saved the moment it exists, so a run that stops halfway keeps the ones it made.
  // unsaved: secrets made but not saved (the write failed); the run stops making more and fails.
  let secretsSaved = false
  const unsaved: string[] = []
  async function keepSecret(kind: 'webhooks' | 'appPasswords', name: string, value: Json, recover: string) {
    secrets[kind][name] = value
    if (!options.secretsOut) return
    try {
      await writeSecretsFile(options.secretsOut, { ...previousSecrets, webhooks: { ...previousSecrets.webhooks, ...secrets.webhooks }, appPasswords: { ...previousSecrets.appPasswords, ...secrets.appPasswords } })
      secretsSaved = true
    } catch (error) {
      // With --show-secrets it is printed in full anyway (and stays in --json's secrets); otherwise it is gone.
      unsaved.push(options.showSecrets ? `${name}: printed in full in this run's output` : `${name}: ${recover}`)
      if (options.showSecrets) return
      delete secrets[kind][name]
      throw new ApiError(0, 'SECRET_NOT_SAVED', `Created, but its secret couldn't be saved to ${options.secretsOut} (${errnoOf(error)}) and isn't shown again. ${recover}`)
    }
  }

  // ── Domains: each receives at the same host inbound.new does ──
  const domains = new Map<string, string>() // inbound.new domain id → name
  for (const domain of source.domains) {
    const name = String(domain.domain).toLowerCase()
    if (isManaged(name)) { notMigrated.push(`${name}: inbound.new's managed *.${MANAGED_ROOT} addresses don't transfer. Move them to a domain you own.`); continue }
    if (!wanted(name)) continue
    domains.set(String(domain.id), name)
    if (!options.sendingOnly && domain.includeSubdomains) manual.push(`${name} receives on every subdomain in inbound.new: add each subdomain you need as a receiving host in Nightmail (Domains → ${name}, up to 20), each with its own MX record.`)
    const existing = have.domains.get(name)
    steps.push({ kind: 'domain', name, detail: options.sendingOnly ? 'sending only' : `receive at ${name}`, state: existing ? 'exists' : 'create', run: async () => {
      const created = existing ?? await nightmail('POST', '/v1/domains', { name }).catch(error => {
        // At most 10 domains may wait for proof of ownership at once: the rest are added once earlier ones are verified.
        if (error instanceof ApiError && error.code === 'DOMAIN_LIMIT_REACHED' && /not yet proven/i.test(error.message))
          throw new ApiError(error.status, 'WAITING', 'At most 10 domains can wait for verification at once. Publish the DNS records below for the domains already added, wait until they verify, then run this again.')
        throw error
      })
      have.domains.set(name, created)
      if (options.sendingOnly) return
      // confirm: inbound.new receives there today. Nothing moves until the domain's MX record points at Nightmail.
      await nightmail('POST', `/v1/domains/${encodeURIComponent(String(created.id))}/receiving-host`, { host: name, confirm: true })
    } })
  }
  const migrated = new Set(domains.values())

  // ── Endpoints: each one an address or catch-all uses becomes Nightmail destinations ──
  const destinations = new Map<string, Destination[]>(), usedNames = new Set<string>(), endpointSteps = new Map<string, Step>()
  // Endpoint names are unique across types: one of another type already there gets a -2 suffix beside it.
  const nameFor = (base: string, type: string) => {
    for (let n = 1; ; n++) {
      const name = n === 1 ? base : `${base.slice(0, 60)}-${n}`, existing = have.endpoints.get(name)
      if (!usedNames.has(name) && (!existing || existing.type === type)) { usedNames.add(name); return name }
    }
  }
  // One already there under the name counts only if it delivers where inbound.new does and can deliver (a forward still
  // waiting for its recipient can: mail is forwarded from the moment they allow it). Anything else is flagged, never reused.
  const blocked: Record<string, string> = { declined: 'its recipient declined or stopped forwards', expired: 'its confirmation link expired: resend it from Nightmail', paused: 'it is paused, so deliveries are held: resume it in Nightmail' }
  function endpointStep(kind: string, name: string, detail: string, delivers: (target: string) => boolean, run: Step['run']) {
    const existing = have.endpoints.get(name), item: Step = { kind, name, detail, state: existing ? 'exists' : 'create', run }
    if (existing) {
      const target = String(existing.target ?? ''), status = String(existing.status ?? 'ready')
      if (!delivers(target)) Object.assign(item, { state: 'failed', run: undefined, error: `It exists in Nightmail but delivers to ${target}, not where inbound.new does. Rename or remove it there, then run this again.` })
      else if (blocked[status]) Object.assign(item, { state: 'failed', run: undefined, error: `It exists in Nightmail, but ${blocked[status]}. Then run this again.` })
      else if (status === 'pending') item.detail += ' · waiting for the recipient to choose Allow'
    }
    endpointSteps.set(name, step(item))
  }
  // Nightmail stores a webhook URL as new URL(url).toString() (a bare origin gains a /) and shows its last four characters.
  const endsLike = (url: string) => {
    let stored = url.trim()
    try { stored = new URL(stored).toString() } catch { /* not a URL: matches nothing below */ }
    return (target: string) => stored.length >= 4 && target.endsWith(stored.slice(-4))
  }
  const endpointsById = new Map(source.endpoints.map(endpoint => [String(endpoint.id), endpoint]))
  function destinationsFor(endpoint: Json): Destination[] {
    const id = String(endpoint.id)
    if (destinations.has(id)) return destinations.get(id)!
    let config: unknown
    try { config = typeof endpoint.config === 'string' ? JSON.parse(endpoint.config) : endpoint.config ?? {} } catch { /* checked below */ }
    if (!isRecord(config)) {
      step({ kind: endpoint.type === 'email' || endpoint.type === 'email_group' ? 'forward' : 'webhook', name: slug(String(endpoint.name)), detail: 'inbound.new endpoint', state: 'failed', error: `Its settings on inbound.new aren't a JSON object, so it wasn't migrated: set it up in Nightmail by hand.` })
      destinations.set(id, [])
      return []
    }
    const out: Destination[] = []
    if (endpoint.type === 'webhook') {
      const url = String(config.url ?? ''), chat = chatEndpoint(url)
      if (chat) {
        const name = nameFor(slug(String(endpoint.name)), chat.kind)
        endpointStep(chat.kind, name, `${chatName(chat.kind)} incoming webhook`, endsLike(chat.url), async () => { await nightmail('POST', '/v1/endpoints', { type: chat.kind, name, url: chat.url }) })
        out.push({ ref: name, kind: chat.kind })
      } else {
        const name = nameFor(slug(String(endpoint.name)), 'webhook')
        const headers = Object.entries((config.headers ?? {}) as Record<string, unknown>).map(([header, value]) => ({ name: header, value: String(value) }))
        endpointStep('webhook', name, `${url} (30 s timeout${headers.length ? `, ${headers.length} custom header${headers.length > 1 ? 's' : ''}` : ''})`, endsLike(url), async () => {
          const hook = await nightmail('POST', '/v1/inbound/webhooks', { key: name, name: String(endpoint.name).slice(0, 120), url, format: 'inbound', eventTypes: [], timeoutSeconds: 30, ...(headers.length ? { headers } : {}) })
          await keepSecret('webhooks', name, { id: hook.id, url, secret: hook.secret, verificationToken: hook.verificationToken }, `Get a new one with POST /v1/inbound/webhooks/${hook.id}/rotate-secret.`)
          const show = (value: unknown) => options.showSecrets ? String(value) : mask(String(value))
          return `secret ${show(hook.secret)}, X-Webhook-Verification-Token ${show(hook.verificationToken)}`
        })
        out.push({ ref: `webhook:${name}`, kind: 'webhook' })
      }
    } else if (endpoint.type === 'email' || endpoint.type === 'email_group') {
      const recipients: string[] = endpoint.type === 'email' ? [String(config.forwardTo)] : ((endpoint.groupEmails ?? config.emails ?? []) as unknown[]).map(String)
      if (config.subjectPrefix || config.fromAddress || config.senderName) notMigrated.push(`${endpoint.name}: a forward's subject prefix and custom From don't transfer. Nightmail forwards from the receiving address, with the sender's name.`)
      recipients.forEach((address, index) => {
        const name = nameFor(recipients.length > 1 ? `${slug(String(endpoint.name)).slice(0, 58)}-${index + 1}` : slug(String(endpoint.name)), 'forward')
        endpointStep('forward', name, `to ${address}`, target => target.toLowerCase() === address.toLowerCase(), async () => {
          const created = await nightmail('POST', '/v1/endpoints', { type: 'forward', name, address, preverify: 'auto', createSender: true })
          return created.confirmation === 'emailed' ? `${address} must choose Allow in the email it was sent` : 'ready'
        })
        out.push({ ref: `forward:${name}`, kind: 'forward' })
      })
    }
    destinations.set(id, out)
    return out
  }
  function endpointOf(address: Json): Json | null {
    if (address.endpointId && endpointsById.has(String(address.endpointId))) return endpointsById.get(String(address.endpointId))!
    // An address on inbound.new's older webhooks: its routing lists only the URL.
    const routing = address.routing as Json | undefined
    if (address.webhookId && routing?.type === 'webhook' && routing.config?.url) return { id: `webhook:${address.webhookId}`, name: routing.name ?? 'webhook', type: 'webhook', config: { url: routing.config.url } }
    return null
  }

  // ── Inboxes: one persistent inbox per address, and per IMAP mailbox ──
  const inboxes = new Map<string, Inbox>()
  function inboxFor(address: string, name: string): Inbox {
    const key = address.toLowerCase()
    const known = inboxes.get(key)
    if (known) return known
    const inbox: Inbox = { name }
    inboxes.set(key, inbox)
    const item: Step = { kind: 'inbox', name: key, detail: 'persistent inbox', state: 'create', run: async () => {
      const at = key.lastIndexOf('@')
      try {
        inbox.id = String((await nightmail('POST', '/v1/inboxes', { type: 'persistent', domain: key.slice(at + 1), localPart: key.slice(0, at), name: name.slice(0, 200) })).id)
      } catch (error) {
        // An address made meanwhile, in the dashboard or by another run: use it if it's one mail can keep arriving at.
        if (!(error instanceof ApiError && error.code === 'ADDRESS_TAKEN')) throw error
        const page = await nightmail('GET', `/v1/inbound/addresses?q=${encodeURIComponent(key)}&limit=100`)
        const found = ((page.data ?? []) as Json[]).find(entry => String(entry.address).toLowerCase() === key)
        if (!found) throw error
        adopt(found)
        if (inbox.problem) throw new ApiError(409, 'ADDRESS_TAKEN', inbox.problem)
        return inbox.plain ? 'exists, a receiving address (no IMAP)' : 'exists'
      }
    } }
    /** What already holds the address: a persistent inbox is this step done; a permanent receiving address takes mail but has
     *  no IMAP or app passwords; a temporary inbox or address expires, so nothing is routed to it. */
    function adopt(existing: Json) {
      const temporary = existing.expiresAt !== null && existing.expiresAt !== undefined
      if (temporary) { inbox.problem = `${key} is already a temporary ${existing.kind === 'inbox' ? 'inbox' : 'address'} in Nightmail, expiring ${existing.expiresAt}. Delete it there, then run this again to make a persistent inbox.`; return }
      inbox.id = String(existing.id)
      if (existing.kind !== 'inbox') {
        inbox.plain = true
        manual.push(`${key} is already a receiving address in Nightmail, not a persistent inbox: mail is routed to it, but it has no IMAP access or app passwords. For those, delete the address in Nightmail and run this again.`)
      }
    }
    const existing = have.addresses.get(key)
    if (existing) {
      adopt(existing)
      if (inbox.problem) Object.assign(item, { state: 'failed', run: undefined, error: inbox.problem })
      else Object.assign(item, { state: 'exists', detail: inbox.plain ? 'receiving address (not a persistent inbox: no IMAP)' : item.detail })
    }
    steps.push(item)
    return inbox
  }

  // ── Routes: an address's inbox first, then its webhooks and forwards. Slack and Discord posts are rules. ──
  const later: Step[] = [], usedRuleKeys = new Set<string>()
  // Two addresses can slug to the same key (a.b@ and a-b@): the second gets a -2 suffix. One that exists is this rule from an earlier run.
  const ruleKeyFor = (base: string) => { for (let n = 1; ; n++) { const key = n === 1 ? base : `${base.slice(0, 60)}-${n}`; if (!usedRuleKeys.has(key)) { usedRuleKeys.add(key); return key } } }
  const waitFor = (inbox: Inbox | null, refs: string[] = []) => {
    if (inbox?.problem) throw new ApiError(0, 'BLOCKED', 'Its address needs attention first (see Inboxes).')
    if (inbox && !inbox.id) throw new ApiError(0, 'WAITING', 'Waiting for its inbox, which needs the domain receiving.')
    const stateOf = (ref: string) => endpointSteps.get(ref.slice(ref.indexOf(':') + 1))?.state ?? 'exists'
    const failed = refs.find(ref => stateOf(ref) === 'failed')
    if (failed) throw new ApiError(0, 'BLOCKED', `${failed} needs attention first.`)
    const pending = refs.find(ref => !['exists', 'created'].includes(stateOf(ref)))
    if (pending) throw new ApiError(0, 'WAITING', `Waiting for ${pending}.`)
  }
  function routeFor(match: string, inbox: Inbox | null, targets: Destination[]) {
    let refs = targets.filter(target => target.kind === 'webhook' || target.kind === 'forward').map(target => target.ref)
    if (refs.length) {
      const room = inbox ? 9 : 10
      if (refs.length > room) { notMigrated.push(`${match}: a route takes 10 destinations, so ${refs.length - room} forward(s) were left out. Send them from a rule instead.`); refs = refs.slice(0, room) }
      const existing = have.routes.get(match)
      // listRoutes returns destination IDs, while createRoute accepts named references.
      // Compare the whole set: an extra forward would send a copy elsewhere.
      const expected = new Set([
        ...(inbox ? [inbox.id] : []),
        ...refs.map(ref => have.endpoints.get(ref.slice(ref.indexOf(':') + 1))?.id),
      ])
      const off = !existing ? null
        : existing.enabled === false ? 'is disabled'
        : !Array.isArray(existing.to) ? `drops its mail (to: ${JSON.stringify(existing.to)})`
        : !existing.to.length ? 'delivers nowhere (to: [])'
        : [...expected].some(id => !id || !existing.to.includes(id)) || existing.to.some((id: string) => !expected.has(id))
          ? 'has different destinations' : null
      later.push({ kind: 'route', name: match, detail: `→ ${[...(inbox ? ['its inbox'] : []), ...refs].join(', ')}`, state: !existing ? 'create' : off ? 'failed' : 'exists',
        ...(off ? { error: `A route for ${match} exists in Nightmail but ${off}. Fix it under Mail routing, then run this again.` } : { run: async () => {
          waitFor(inbox, refs)
          await nightmail('POST', '/v1/routing/routes', { match, to: [...(inbox?.id ? [inbox.id] : []), ...refs], note: MIGRATED_BY })
        } }) })
    }
    for (const chat of targets.filter(target => target.kind === 'slack' || target.kind === 'discord')) {
      const kind = chat.kind as 'slack' | 'discord'
      if (!inbox) { manual.push(`${match} posts to ${chatName(kind)} on inbound.new. A rule runs on addresses, not a catch-all: attach a “Post to ${chatName(kind)}” rule (endpoint ${chat.ref}) to the addresses that need it.`); continue }
      const key = ruleKeyFor(slug(`${kind}-${match}`))
      later.push({ kind: 'rule', name: key, detail: `post ${match} to ${chatName(kind)} (${chat.ref})`, state: have.rules.has(key) ? 'exists' : 'create', run: async () => {
        waitFor(inbox, [chat.ref])
        await nightmail('POST', '/v1/rules/recipes', { recipe: kind, params: { channel: chat.ref }, addresses: [inbox.id], key })
      } })
    }
  }

  for (const address of source.addresses) {
    const value = String(address.address).toLowerCase(), host = domains.get(String(address.domainId)) ?? hostOf(value)
    if (!migrated.has(host)) continue
    if (address.isActive === false) { notMigrated.push(`${value}: inactive on inbound.new, so not migrated.`); continue }
    const endpoint = endpointOf(address)
    routeFor(value, inboxFor(value, value), endpoint ? destinationsFor(endpoint) : [])
  }
  for (const domain of source.domains) {
    const name = domains.get(String(domain.id))
    if (options.sendingOnly || !name || !domain.isCatchAllEnabled || !domain.catchAllEndpointId) continue
    const endpoint = endpointsById.get(String(domain.catchAllEndpointId))
    if (endpoint) routeFor(`*@${name}`, null, destinationsFor(endpoint))
  }

  // ── IMAP mailboxes ──
  const mailboxes: { login: string; address: string }[] = []
  for (const mailbox of source.mailboxes) {
    const login = String(mailbox.loginAddress ?? '').toLowerCase()
    const scopes = (mailbox.scopes ?? []) as Json[], addressScopes = scopes.filter(scope => scope.type === 'address' && scope.address).map(scope => String(scope.address).toLowerCase())
    const address = String(mailbox.sendingAddress ?? '').toLowerCase() || (addressScopes.length === 1 ? addressScopes[0]! : login)
    const host = hostOf(address)
    if (isManaged(host) || !wanted(host)) continue
    if (mailbox.type === 'smtp') { manual.push(`${login} is an SMTP-only login on inbound.new: create an SMTP login in Nightmail (API keys → Create key → SMTP login, username apikey) and update the app that sends with it.`); continue }
    if (!migrated.has(host)) { notMigrated.push(`${login}: its address ${address} isn't on a domain being migrated.`); continue }
    const others = scopes.filter(scope => scope.type === 'domain' || String(scope.address ?? '').toLowerCase() !== address)
    if (others.length) manual.push(`${login} also read ${others.map(scope => scope.type === 'domain' ? `*@${scope.domain}` : scope.address).join(', ')} on inbound.new. A Nightmail inbox receives one address: add a route to ${address}'s inbox for anything else it should get.`)
    const filters = await inbound('GET', `/mailboxes/${encodeURIComponent(String(mailbox.id))}/filters?limit=1`).then(page => Number(page.pagination?.total ?? 0)).catch(() => 0)
    if (filters) notMigrated.push(`${login}: ${filters} mailbox filter${filters > 1 ? 's' : ''} (folder moves and flags) don't transfer. Recreate them as Nightmail rules or as filters in your mail app.`)
    if (((mailbox.allowedIps ?? []) as unknown[]).length) notMigrated.push(`${login}: its IP allowlist doesn't transfer.`)
    const inbox = inboxFor(address, mailbox.name ? String(mailbox.name) : address)
    mailboxes.push({ login, address })
    if (!options.appPasswords) continue
    // inbound.new lists them as { imap, smtp, api } (a missing one is on).
    const protocols = (['imap', 'smtp'] as const).filter(protocol => (mailbox.protocols as Json | undefined)?.[protocol] !== false)
    const wantedProtocols = protocols.length ? protocols : ['imap', 'smtp']
    const notAnInbox = () => new ApiError(0, 'NOT_AN_INBOX', `${address} is a receiving address, not a persistent inbox, so it can't have app passwords (see Do by hand).`)
    if (inbox.plain) { later.push({ kind: 'app-password', name: address, detail: `${wantedProtocols.join(' + ')} password “${MIGRATED_BY}”`, state: 'failed', error: notAnInbox().message }); continue }
    later.push({ kind: 'app-password', name: address, detail: `${wantedProtocols.join(' + ')} password “${MIGRATED_BY}”`, state: 'create', run: async () => {
      waitFor(inbox)
      if (inbox.plain) throw notAnInbox() // made an address meanwhile (ADDRESS_TAKEN)
      const existing = ((await nightmail('GET', `/v1/app-passwords?inboxId=${encodeURIComponent(inbox.id!)}`)).data ?? []) as Json[]
      if (existing.some(item => item.name === MIGRATED_BY)) return 'exists'
      const created = await nightmail('POST', `/v1/inboxes/${encodeURIComponent(inbox.id!)}/app-passwords`, { name: MIGRATED_BY, protocols: wantedProtocols })
      await keepSecret('appPasswords', address, { id: created.id, username: address, password: created.password }, `Delete the app password “${MIGRATED_BY}” on ${address}'s inbox in Nightmail, then run this again.`)
      return `password ${options.showSecrets ? created.password : '•••• (in the secrets file)'}`
    } })
  }
  if (source.guard) manual.push(`${source.guard} Guard rule${source.guard > 1 ? 's' : ''} on inbound.new: recreate ${source.guard > 1 ? 'them' : 'it'} as Nightmail rules (Mail routing → Rules: block senders, allow senders, AI decisions).`)

  // Domains, then inboxes, endpoints, routes, rules and app passwords: each step finds what it names.
  const order = ['domain', 'inbox', 'webhook', 'forward', 'slack', 'discord', 'route', 'rule', 'app-password', 'dns']
  const plan = [...steps, ...later].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind))

  // New secrets are shown once: refuse to make any without somewhere to keep them.
  const makesSecrets = plan.some(step => step.state === 'create' && (step.kind === 'webhook' || step.kind === 'app-password'))
  if (options.apply && makesSecrets && !options.secretsOut && !options.showSecrets) {
    console.error('This run creates webhook secrets or app passwords, which are shown only once. Run it again with --secrets-out <file> (recommended) or --show-secrets.')
    return 2
  }

  // ── Apply ──
  if (options.apply) for (const step of plan) {
    // A domain that exists still gets its receiving host (choosing it again changes nothing); anything else that exists is left alone.
    // A step flagged while planning has nothing to run.
    if (!step.run || step.state === 'exists' && step.kind !== 'domain') continue
    // Once a secret couldn't be saved, make no more of them.
    if (unsaved.length && step.state === 'create' && (step.kind === 'webhook' || step.kind === 'app-password')) { step.state = 'failed'; step.error = `Not created: an earlier secret couldn't be saved to ${options.secretsOut}.`; continue }
    try {
      const note = await step.run()
      if (step.state === 'create') step.state = note?.startsWith('exists') ? 'exists' : 'created'
      if (note && note !== 'exists') step.detail += ` · ${note.replace(/^exists, /, '')}`
    } catch (error) {
      // SECRET_NOT_SAVED: the thing was made (a run again finds it); only its secret is gone, and the run fails below.
      step.state = error instanceof ApiError && error.code === 'SECRET_NOT_SAVED' ? 'created' : error instanceof ApiError && WAITING.has(error.code) ? 'waiting' : 'failed'
      step.error = (error as Error).message
    }
  }

  // ── DNS records, then imapsync for each mailbox ──
  const dns: Json[] = []
  if (options.apply || options.sendingOnly) for (const name of migrated) {
    const id = have.domains.get(name)?.id
    if (!id) {
      if (!options.apply) manual.push(`${name}: DNS targets are assigned when the domain is added. Review them before publishing.`)
      continue
    }
    let current: Json
    try { current = options.apply ? await nightmail('GET', `/v1/domains/${encodeURIComponent(String(id))}`) : have.domains.get(name)! } catch (error) {
      plan.push({ kind: 'dns', name, detail: 'DNS records to publish', state: 'failed', error: `Couldn't read them: ${(error as Error).message.replace(/\.?$/, '.')} See them in Nightmail (Domains → ${name}), or run this again.` })
      continue
    }
    for (const record of (current.dns ?? []) as Json[]) if (record.purpose !== 'links' && !(options.sendingOnly && record.purpose === 'receiving')) dns.push({ domain: name, type: record.type, name: record.name, value: record.value, priority: record.priority, purpose: record.purpose, status: record.status })
  }
  const imapsync = mailboxes.map(({ login, address }) => [
    'imapsync',
    `  --host1 ${INBOUND_IMAP} --port1 993 --ssl1 --user1 ${shellQuote(login)} --passfile1 ./inbound.pass`,
    `  --host2 imap.${hostedDomain} --port2 993 --ssl2 --user2 ${shellQuote(address)} --passfile2 ./nightmail.pass`,
    // Nightmail takes 300 APPENDs a minute per inbox: 4 a second stays under it. --useuid makes a second run copy only what's new.
    `  --automap --syncinternaldates --useuid --maxmessagespersecond 4 --exclude '^Scopes'`,
  ].join(' \\\n'))
  const unfinished = plan.filter(step => step.state === 'failed' || step.state === 'waiting')
  const exitCode = unfinished.length || unsaved.length ? 1 : 0
  // Said on stderr, --json or not: these secrets are gone and each needs a new one.
  if (unsaved.length) console.error(`\n${unsaved.length} new secret${unsaved.length > 1 ? 's' : ''} couldn't be saved to ${options.secretsOut}${options.showSecrets ? '. Store them now from the output' : " and won't be shown again"}:\n${unsaved.map(line => `  ! ${line}`).join('\n')}\n`)

  if (options.json) {
    console.log(JSON.stringify({
      mode: options.apply ? 'apply' : 'dry-run',
      steps: plan.map(({ run: _run, ...step }) => step),
      dns, notMigrated, manual, imapsync,
      secretsFile: secretsSaved ? options.secretsOut : null, unsavedSecrets: unsaved,
      ...(options.showSecrets ? { secrets } : {}),
    }, null, 2))
    return exitCode
  }

  const mark: Record<State, string> = { create: '+ create ', created: '✓ created', exists: '= exists ', waiting: '… waiting', failed: '✗ failed ' }
  const titles: Record<string, string> = { domain: 'Domains', inbox: 'Inboxes', webhook: 'Webhooks (format: inbound)', forward: 'Forwards', slack: 'Slack', discord: 'Discord', route: 'Routes', rule: 'Rules', 'app-password': 'App passwords', dns: 'DNS records' }
  log(options.apply ? '\ninbound.new → Nightmail: applied\n' : '\ninbound.new → Nightmail: plan (a dry run; nothing was created. Run again with --apply.)\n')
  for (const kind of order) {
    const group = plan.filter(step => step.kind === kind)
    if (!group.length) continue
    log(titles[kind])
    // A long group (a domain's many addresses) shows its first steps, its errors once each, and a count of the rest.
    let lastError: string | undefined
    group.forEach((item, index) => {
      if (group.length > 12 && index >= 8) return
      log(`  ${mark[item.state]}  ${item.name}  ${item.detail}`)
      if (item.error && item.error !== lastError) log(`               ${item.error}`)
      lastError = item.error
    })
    if (group.length > 12) {
      const rest = group.slice(8), counts = (Object.keys(mark) as State[]).map(state => [state, rest.filter(item => item.state === state).length] as const).filter(([, count]) => count)
      log(`  … and ${rest.length} more: ${counts.map(([state, count]) => `${count} ${mark[state].replace(/^\S+\s*/, '').trim()}`).join(', ')} (--json lists every one)`)
    }
    log()
  }
  if (!plan.length) log('Nothing to migrate.\n')
  if (notMigrated.length) { log('Not migrated'); for (const line of notMigrated) log(`  ! ${line}`); log() }
  if (manual.length) { log('Do by hand'); for (const line of manual) log(`  - ${line}`); log() }
  if (dns.length) {
    log(options.sendingOnly ? 'DNS records to publish (sending only; receiving MX omitted)' : 'DNS records to publish (keep inbound.new\'s records until you switch)')
    for (const record of dns) log(`  ${record.status === 'verified' ? '✓' : '·'} ${String(record.type).padEnd(5)} ${record.name}  ${record.priority === undefined ? '' : `${record.priority} `}${record.value}  (${record.purpose})`)
    log()
  }
  if (secretsSaved) log(`${unsaved.length ? `The new secrets saved before the failure are in` : 'New secrets are in'} ${options.secretsOut} (mode 0600). Put each webhook's secret in your app, then delete the file.\n`)
  else if (!options.secretsOut && (Object.keys(secrets.webhooks).length || Object.keys(secrets.appPasswords).length)) log('New secrets are printed above. Store them now: they are not shown again.\n')
  if (imapsync.length) {
    log('Copy each mailbox (every folder, with dates and flags) once its inbox exists and has an app password:')
    for (const command of imapsync) log(`\n${command}`)
    log(`\ninbound.pass holds the inbound.new mailbox password, nightmail.pass the Nightmail app password${options.appPasswords ? '' : ' (create one on the inbox\'s page, or run again with --create-app-passwords)'}.\n`)
  }
  if (unfinished.length) log(`${unfinished.length} step${unfinished.length > 1 ? 's' : ''} didn't finish. Those waiting on DNS finish when you publish the records above and run this again.\n`)
  return exitCode
}