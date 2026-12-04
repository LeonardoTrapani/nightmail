// `nightmail migrate-inbound`: copies an inbound.new setup (domains, addresses, catch-alls, webhooks, forwards, Slack and
// Discord endpoints, IMAP mailboxes) into a Nightmail workspace. A dry run by default; --apply creates what's missing and
// skips what exists, so it can run again after DNS is published. It never deletes anything, on either side, and never
// changes DNS. It talks to both APIs with fetch alone (no dependencies) and never prints or logs either API key.
import { chmod, readFile, writeFile } from 'node:fs/promises'
import { envNames, hostedDomain, publicOrigin, sdkPackage } from './brand.js'

const INBOUND_ORIGIN = 'https://inbound.new'
const INBOUND_IMAP = 'imap.inboundemail.com'
const MANAGED_ROOT = 'inbnd.dev'
const MIGRATED_BY = 'Migrated from inbound.new'

export const migrateInboundUsage = `Usage: INBOUND_API_KEY=… NIGHTMAIL_API_KEY=… npx ${sdkPackage} migrate-inbound [options]

Copies domains, addresses, catch-alls, webhooks, forwards, Slack/Discord endpoints and IMAP mailboxes from
inbound.new to Nightmail. Nothing is created without --apply, nothing is ever deleted, and DNS is never changed.

  --apply                  Create what's missing in Nightmail (default: a dry run that only prints the plan)
  --secrets-out <file>     Save new webhook secrets and app passwords to this file (mode 0600)
  --show-secrets           Print new secrets in full instead of masked
  --create-app-passwords   Also create an IMAP/SMTP app password for each migrated mailbox
  --domain <name>          Only migrate this domain (repeatable)
  --json                   Print the plan and results as JSON
  --inbound-base <url>     inbound.new origin (default ${INBOUND_ORIGIN})
  --nightmail-base <url>   Nightmail origin (default ${publicOrigin}, or NIGHTMAIL_API_URL)

NIGHTMAIL_API_KEY must be an unrestricted workspace key with manage permission (API keys → Create key).`

type Json = Record<string, any>
type Options = { apply: boolean; json: boolean; showSecrets: boolean; appPasswords: boolean; secretsOut?: string; domains: string[]; inboundBase: string; nightmailBase: string }
type State = 'create' | 'created' | 'exists' | 'waiting' | 'failed'
type Step = { kind: string; name: string; detail: string; state: State; error?: string; run?: () => Promise<string | void> }
type Destination = { ref: string; kind: 'webhook' | 'forward' | 'slack' | 'discord' }
type Inbox = { id?: string; name: string }

class ApiError extends Error { constructor(readonly status: number, readonly code: string, message: string) { super(message) } }
class UsageError extends Error {}

function parseOptions(argv: string[]): Options {
  const options: Options = { apply: false, json: false, showSecrets: false, appPasswords: false, domains: [], inboundBase: INBOUND_ORIGIN, nightmailBase: envNames('API_URL').map(key => process.env[key]).find(Boolean) ?? publicOrigin }
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!
    const next = () => { const value = argv[++i]; if (!value || value.startsWith('--')) throw new UsageError(`${flag} needs a value.`); return value }
    if (flag === '--apply') options.apply = true
    else if (flag === '--dry-run') options.apply = false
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
  return options
}

/** A JSON API client. The key goes only in the Authorization header, never into a message. */
function client(origin: string, key: string, errorOf: (body: Json, status: number) => { code: string; message: string }) {
  return async function call(method: string, path: string, body?: unknown): Promise<Json> {
    for (let attempt = 0; ; attempt++) {
      const response = await fetch(origin + path, { method, headers: { authorization: `Bearer ${key}`, accept: 'application/json', ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, body: body === undefined ? undefined : JSON.stringify(body) })
      const text = await response.text()
      let parsed: Json | null = null
      try { parsed = JSON.parse(text) as Json } catch { /* not JSON */ }
      if (response.status === 429 && attempt < 3) { await new Promise(resolve => setTimeout(resolve, Math.min(30, Number(response.headers.get('retry-after')) || 2 ** attempt) * 1000)); continue }
      if (!response.ok) { const { code, message } = errorOf(parsed ?? {}, response.status); throw new ApiError(response.status, code, `${method} ${path.split('?')[0]}: ${response.status} ${code}${message ? `: ${message}` : ''}`) }
      return parsed ?? {}
    }
  }
}
type Call = ReturnType<typeof client>

/** inbound.new pages: limit (at most 100) and offset, until pagination.hasMore is false. */
async function inboundAll(call: Call, path: string): Promise<Json[]> {
  const all: Json[] = []
  for (let offset = 0; ; offset += 100) {
    const page = await call('GET', `${path}?limit=100&offset=${offset}`)
    const data: Json[] = Array.isArray(page.data) ? page.data : []
    all.push(...data)
    if (!page.pagination?.hasMore || !data.length) return all
  }
}
/** Nightmail pages: cursor, until nextCursor is null. */
async function nightmailAll(call: Call, path: string, limit: number): Promise<Json[]> {
  const all: Json[] = []
  for (let cursor: string | null = null; ;) {
    const page: Json = await call('GET', `${path}?limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`)
    all.push(...(Array.isArray(page.data) ? page.data : []))
    cursor = typeof page.nextCursor === 'string' ? page.nextCursor : null
    if (!cursor) return all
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

export async function migrateInbound(argv: string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) { console.log(migrateInboundUsage); return 0 }
  let options: Options
  try { options = parseOptions(argv) } catch (error) { console.error(`${(error as Error).message}\n\n${migrateInboundUsage}`); return 2 }
  const inboundKey = process.env.INBOUND_API_KEY, nightmailKey = envNames('API_KEY').map(key => process.env[key]).find(Boolean)
  if (!inboundKey || !nightmailKey) { console.error(`Set INBOUND_API_KEY and NIGHTMAIL_API_KEY.\n\n${migrateInboundUsage}`); return 2 }
  const inbound = client(`${options.inboundBase}/api/e2`, inboundKey, body => ({ code: String(body.code ?? body.error ?? 'ERROR'), message: String(body.message ?? '') }))
  const nightmail = client(options.nightmailBase, nightmailKey, (body, status) => ({ code: String(body.error?.code ?? status), message: String(body.error?.message ?? '') }))
  const log = (line = '') => { if (!options.json) console.log(line) }
  log(`Reading inbound.new (${options.inboundBase}) and Nightmail (${options.nightmailBase})…`)

  // ── What inbound.new has ──
  let source: { domains: Json[]; addresses: Json[]; endpoints: Json[]; mailboxes: Json[]; guard: number }
  try {
    const [domains, addresses, endpoints, mailboxes, guard] = await Promise.all([
      inboundAll(inbound, '/domains'), inboundAll(inbound, '/email-addresses'), inboundAll(inbound, '/endpoints'), inboundAll(inbound, '/mailboxes'),
      inbound('GET', '/guard?limit=1').then(page => Number(page.pagination?.total ?? (Array.isArray(page.data) ? page.data.length : 0))).catch(() => 0),
    ])
    source = { domains, addresses, endpoints, mailboxes, guard }
  } catch (error) { console.error(`Couldn't read inbound.new: ${(error as Error).message}`); return 1 }

  // ── What Nightmail has ──
  let have: { domains: Map<string, Json>; endpoints: Map<string, Json>; addresses: Map<string, string>; routes: Set<string>; rules: Set<string> }
  try {
    const [domains, endpoints, addresses, routes, rules] = await Promise.all([
      nightmailAll(nightmail, '/v1/domains', 10), nightmailAll(nightmail, '/v1/endpoints', 200), nightmailAll(nightmail, '/v1/inbound/addresses', 100),
      nightmailAll(nightmail, '/v1/routing/routes', 100), nightmail('GET', '/v1/rules'),
    ])
    have = {
      domains: new Map(domains.map(domain => [String(domain.name).toLowerCase(), domain])),
      endpoints: new Map(endpoints.map(endpoint => [String(endpoint.name), endpoint])),
      addresses: new Map(addresses.map(address => [String(address.address).toLowerCase(), String(address.id)])),
      routes: new Set(routes.map(route => String(route.match).toLowerCase())),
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
  async function saveSecrets() {
    if (!options.secretsOut) return
    const previous: Json = await readFile(options.secretsOut, 'utf8').then(text => JSON.parse(text) as Json).catch(() => ({}))
    const merged = { webhooks: { ...previous.webhooks, ...secrets.webhooks }, appPasswords: { ...previous.appPasswords, ...secrets.appPasswords } }
    await writeFile(options.secretsOut, `${JSON.stringify(merged, null, 2)}\n`, { mode: 0o600 })
    await chmod(options.secretsOut, 0o600)
  }

  // ── Domains: each receives at the same host inbound.new does ──
  const domains = new Map<string, string>() // inbound.new domain id → name
  for (const domain of source.domains) {
    const name = String(domain.domain).toLowerCase()
    if (isManaged(name)) { notMigrated.push(`${name}: inbound.new's managed *.${MANAGED_ROOT} addresses don't transfer. Move them to a domain you own.`); continue }
    if (!wanted(name)) continue
    domains.set(String(domain.id), name)
    if (domain.includeSubdomains) manual.push(`${name} receives on every subdomain in inbound.new: add each subdomain you need as a receiving host in Nightmail (Domains → ${name}, up to 20), each with its own MX record.`)
    const existing = have.domains.get(name)
    steps.push({ kind: 'domain', name, detail: `receive at ${name}`, state: existing ? 'exists' : 'create', run: async () => {
      const created = existing ?? await nightmail('POST', '/v1/domains', { name })
      have.domains.set(name, created)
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
  const endpointsById = new Map(source.endpoints.map(endpoint => [String(endpoint.id), endpoint]))
  function destinationsFor(endpoint: Json): Destination[] {
    const id = String(endpoint.id)
    if (destinations.has(id)) return destinations.get(id)!
    const config: Json = typeof endpoint.config === 'string' ? JSON.parse(endpoint.config) : endpoint.config ?? {}
    const out: Destination[] = []
    if (endpoint.type === 'webhook') {
      const url = String(config.url ?? ''), chat = chatEndpoint(url)
      if (chat) {
        const name = nameFor(slug(String(endpoint.name)), chat.kind)
        endpointSteps.set(name, step({ kind: chat.kind, name, detail: `${chatName(chat.kind)} incoming webhook`, state: have.endpoints.has(name) ? 'exists' : 'create', run: async () => { await nightmail('POST', '/v1/endpoints', { type: chat.kind, name, url: chat.url }) } }))
        out.push({ ref: name, kind: chat.kind })
      } else {
        const name = nameFor(slug(String(endpoint.name)), 'webhook')
        const headers = Object.entries((config.headers ?? {}) as Record<string, unknown>).map(([header, value]) => ({ name: header, value: String(value) }))
        endpointSteps.set(name, step({ kind: 'webhook', name, detail: `${url} (30 s timeout${headers.length ? `, ${headers.length} custom header${headers.length > 1 ? 's' : ''}` : ''})`, state: have.endpoints.has(name) ? 'exists' : 'create', run: async () => {
          const hook = await nightmail('POST', '/v1/inbound/webhooks', { key: name, name: String(endpoint.name).slice(0, 120), url, format: 'inbound', eventTypes: [], timeoutSeconds: 30, ...(headers.length ? { headers } : {}) })
          secrets.webhooks[name] = { id: hook.id, url, secret: hook.secret, verificationToken: hook.verificationToken }
          await saveSecrets()
          const show = (value: unknown) => options.showSecrets ? String(value) : mask(String(value))
          return `secret ${show(hook.secret)}, X-Webhook-Verification-Token ${show(hook.verificationToken)}`
        } }))
        out.push({ ref: `webhook:${name}`, kind: 'webhook' })
      }
    } else if (endpoint.type === 'email' || endpoint.type === 'email_group') {
      const recipients: string[] = endpoint.type === 'email' ? [String(config.forwardTo)] : ((endpoint.groupEmails ?? config.emails ?? []) as unknown[]).map(String)
      if (config.subjectPrefix || config.fromAddress || config.senderName) notMigrated.push(`${endpoint.name}: a forward's subject prefix and custom From don't transfer. Nightmail forwards from the receiving address, with the sender's name.`)
      recipients.forEach((address, index) => {
        const name = nameFor(recipients.length > 1 ? `${slug(String(endpoint.name)).slice(0, 58)}-${index + 1}` : slug(String(endpoint.name)), 'forward')
        endpointSteps.set(name, step({ kind: 'forward', name, detail: `to ${address}`, state: have.endpoints.has(name) ? 'exists' : 'create', run: async () => {
          const created = await nightmail('POST', '/v1/endpoints', { type: 'forward', name, address, preverify: 'auto', createSender: true })
          return created.confirmation === 'emailed' ? `${address} must choose Allow in the email it was sent` : 'ready'
        } }))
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
    const inbox: Inbox = { id: have.addresses.get(key), name }
    inboxes.set(key, inbox)
    steps.push({ kind: 'inbox', name: key, detail: 'persistent inbox', state: inbox.id ? 'exists' : 'create', run: async () => {
      const at = key.lastIndexOf('@')
      try {
        inbox.id = String((await nightmail('POST', '/v1/inboxes', { type: 'persistent', domain: key.slice(at + 1), localPart: key.slice(0, at), name: name.slice(0, 200) })).id)
      } catch (error) {
        // An address made meanwhile, in the dashboard or by another run: use it.
        if (!(error instanceof ApiError && error.code === 'ADDRESS_TAKEN')) throw error
        const page = await nightmail('GET', `/v1/inbound/addresses?q=${encodeURIComponent(key)}&limit=100`)
        const found = ((page.data ?? []) as Json[]).find(item => String(item.address).toLowerCase() === key)
        if (!found) throw error
        inbox.id = String(found.id)
        return 'exists'
      }
    } })
    return inbox
  }

  // ── Routes: an address's inbox first, then its webhooks and forwards. Slack and Discord posts are rules. ──
  const later: Step[] = [], usedRuleKeys = new Set<string>()
  // Two addresses can slug to the same key (a.b@ and a-b@): the second gets a -2 suffix. One that exists is this rule from an earlier run.
  const ruleKeyFor = (base: string) => { for (let n = 1; ; n++) { const key = n === 1 ? base : `${base.slice(0, 60)}-${n}`; if (!usedRuleKeys.has(key)) { usedRuleKeys.add(key); return key } } }
  const waitFor = (inbox: Inbox | null, refs: string[] = []) => {
    if (inbox && !inbox.id) throw new ApiError(0, 'WAITING', 'Waiting for its inbox, which needs the domain receiving.')
    const pending = refs.find(ref => !['exists', 'created'].includes(endpointSteps.get(ref.slice(ref.indexOf(':') + 1))?.state ?? 'exists'))
    if (pending) throw new ApiError(0, 'WAITING', `Waiting for ${pending}.`)
  }
  function routeFor(match: string, inbox: Inbox | null, targets: Destination[]) {
    let refs = targets.filter(target => target.kind === 'webhook' || target.kind === 'forward').map(target => target.ref)
    if (refs.length) {
      const room = inbox ? 9 : 10
      if (refs.length > room) { notMigrated.push(`${match}: a route takes 10 destinations, so ${refs.length - room} forward(s) were left out. Send them from a rule instead.`); refs = refs.slice(0, room) }
      later.push({ kind: 'route', name: match, detail: `→ ${[...(inbox ? ['its inbox'] : []), ...refs].join(', ')}`, state: have.routes.has(match) ? 'exists' : 'create', run: async () => {
        waitFor(inbox, refs)
        await nightmail('POST', '/v1/routing/routes', { match, to: [...(inbox?.id ? [inbox.id] : []), ...refs], note: MIGRATED_BY })
      } })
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
    if (!name || !domain.isCatchAllEnabled || !domain.catchAllEndpointId) continue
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
    later.push({ kind: 'app-password', name: address, detail: `${wantedProtocols.join(' + ')} password “${MIGRATED_BY}”`, state: 'create', run: async () => {
      waitFor(inbox)
      const existing = ((await nightmail('GET', `/v1/app-passwords?inboxId=${encodeURIComponent(inbox.id!)}`)).data ?? []) as Json[]
      if (existing.some(item => item.name === MIGRATED_BY)) return 'exists'
      const created = await nightmail('POST', `/v1/inboxes/${encodeURIComponent(inbox.id!)}/app-passwords`, { name: MIGRATED_BY, protocols: wantedProtocols })
      secrets.appPasswords[address] = { id: created.id, username: address, password: created.password }
      await saveSecrets()
      return `password ${options.showSecrets ? created.password : '•••• (in the secrets file)'}`
    } })
  }
  if (source.guard) manual.push(`${source.guard} Guard rule${source.guard > 1 ? 's' : ''} on inbound.new: recreate ${source.guard > 1 ? 'them' : 'it'} as Nightmail rules (Mail routing → Rules: block senders, allow senders, AI decisions).`)

  // Domains, then inboxes, endpoints, routes, rules and app passwords: each step finds what it names.
  const order = ['domain', 'inbox', 'webhook', 'forward', 'slack', 'discord', 'route', 'rule', 'app-password']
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
    if (step.state === 'exists' && step.kind !== 'domain') continue
    try {
      const note = await step.run!()
      if (step.state === 'create') step.state = note === 'exists' ? 'exists' : 'created'
      if (note && note !== 'exists') step.detail += ` · ${note}`
    } catch (error) {
      step.state = error instanceof ApiError && WAITING.has(error.code) ? 'waiting' : 'failed'
      step.error = (error as Error).message
    }
  }

  // ── DNS records, then imapsync for each mailbox ──
  const dns: Json[] = []
  if (options.apply) for (const name of migrated) {
    const id = have.domains.get(name)?.id
    if (!id) continue
    const current = await nightmail('GET', `/v1/domains/${encodeURIComponent(String(id))}`).catch(() => null)
    for (const record of (current?.dns ?? []) as Json[]) if (record.purpose !== 'links') dns.push({ domain: name, type: record.type, name: record.name, value: record.value, priority: record.priority, purpose: record.purpose, status: record.status })
  }
  const imapsync = mailboxes.map(({ login, address }) => [
    'imapsync',
    `  --host1 ${INBOUND_IMAP} --port1 993 --ssl1 --user1 ${shellQuote(login)} --passfile1 ./inbound.pass`,
    `  --host2 imap.${hostedDomain} --port2 993 --ssl2 --user2 ${shellQuote(address)} --passfile2 ./nightmail.pass`,
    // Nightmail takes 300 APPENDs a minute per inbox: 4 a second stays under it. --useuid makes a second run copy only what's new.
    `  --automap --syncinternaldates --useuid --maxmessagespersecond 4 --exclude '^Scopes'`,
  ].join(' \\\n'))
  const unfinished = plan.filter(step => step.state === 'failed' || step.state === 'waiting')

  if (options.json) {
    console.log(JSON.stringify({
      mode: options.apply ? 'apply' : 'dry-run',
      steps: plan.map(({ run: _run, ...step }) => step),
      dns, notMigrated, manual, imapsync,
      secretsFile: options.apply && options.secretsOut && (Object.keys(secrets.webhooks).length || Object.keys(secrets.appPasswords).length) ? options.secretsOut : null,
      ...(options.showSecrets ? { secrets } : {}),
    }, null, 2))
    return unfinished.length ? 1 : 0
  }

  const mark: Record<State, string> = { create: '+ create ', created: '✓ created', exists: '= exists ', waiting: '… waiting', failed: '✗ failed ' }
  const titles: Record<string, string> = { domain: 'Domains', inbox: 'Inboxes', webhook: 'Webhooks (format: inbound)', forward: 'Forwards', slack: 'Slack', discord: 'Discord', route: 'Routes', rule: 'Rules', 'app-password': 'App passwords' }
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
    log('DNS records to publish (keep inbound.new\'s records until you switch)')
    for (const record of dns) log(`  ${record.status === 'verified' ? '✓' : '·'} ${String(record.type).padEnd(5)} ${record.name}  ${record.priority === undefined ? '' : `${record.priority} `}${record.value}  (${record.purpose})`)
    log()
  }
  if (Object.keys(secrets.webhooks).length || Object.keys(secrets.appPasswords).length) log(options.secretsOut ? `New secrets are in ${options.secretsOut} (mode 0600). Put each webhook's secret in your app, then delete the file.\n` : 'New secrets are printed above. Store them now: they are not shown again.\n')
  if (imapsync.length) {
    log('Copy each mailbox (every folder, with dates and flags) once its inbox exists and has an app password:')
    for (const command of imapsync) log(`\n${command}`)
    log(`\ninbound.pass holds the inbound.new mailbox password, nightmail.pass the Nightmail app password${options.appPasswords ? '' : ' (create one on the inbox\'s page, or run again with --create-app-passwords)'}.\n`)
  }
  if (unfinished.length) log(`${unfinished.length} step${unfinished.length > 1 ? 's' : ''} didn't finish. Those waiting on DNS finish when you publish the records above and run this again.\n`)
  return unfinished.length ? 1 : 0
}