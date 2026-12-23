import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react'
import { Link } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { ArrowUpRight, Check, Send } from 'lucide-react'
import { Button, ButtonLink, CopyButton, ErrorText, Kbd, SecretCode, Tabs } from '../../components/ui'
import { PrivateAddress } from '../../components/PrivateAddress'
import { useApiDef, useApiMutation, useApiQuery, usePublicOrigin, useSession, useWorkspaceAccess } from '../../data/context'
import { request } from '../../data/live'
import { queries } from '../../data/queries'
import { invalidate, resourceOf } from '../../data/invalidation'
import { usePrefetchRoute } from '../../data/prefetch'
import { pendingEmailStatuses, type ApiKeyInput, type Domain } from '../../data/types'
import { label } from '../../lib/format'
import { analytics } from '../../lib/analytics'
import { AgentPromptPanel, MaskedText, agentPrompt, useAgentSetup } from '../docs/agent-setup'
import { sendLanguages, sendSnippets, useSettlingEmail } from '../docs/first-send'
import { useTestSend } from '../docs/test-send'
import { useDomain } from '../settings/domain-records'
import { BUILTIN_CAPS, BUILTIN_UNSUPPORTED, builtinLimitsText } from '../../../../api/src/domains/builtin-limits'
import { useStepKeys } from './keys'
import '../docs/developer.css'

type Tab = 'agent' | 'hand'
const tabs: { value: Tab; label: string }[] = [{ value: 'agent', label: 'Set up with your agent' }, { value: 'hand', label: 'By hand' }]
/** How long a copy waits for the domain's name before the prompt goes without it (a workspace whose Hosted mail is still
 *  being written, the first fraction of a second after sign-up). */
const DOMAIN_WAIT_MS = 8000

// Overview opens after Get started: its code and first reads load while the screen is up. A test sent here changes them,
// so they are read again then (returned: call it after the send, and again once it is delivered).
function useWarmOverview() {
  const prefetch = usePrefetchRoute('active'), client = useQueryClient()
  useEffect(() => { const timer = setTimeout(() => void prefetch('/overview'), 500); return () => clearTimeout(timer) }, []) // eslint-disable-line react-hooks/exhaustive-deps
  return () => {
    void client.invalidateQueries({ queryKey: ['identity'], exact: true }).catch(() => {})
    void client.invalidateQueries({ predicate: query => query.queryKey[0] === 'nightmail' && ['overview', 'overview-setup', 'logs', 'emails', 'sender-score', 'sending-limit'].includes(resourceOf(query.queryKey)) })
      .then(() => prefetch('/overview')).catch(() => {})
  }
}

/**
 * Get started: the whole screen at once, as if the account were already set up (a new workspace's sending is ready about
 * 5 s after sign-up, and nothing here needs to wait for it). It leads with the first email, one press that sends it to
 * your own address (pressed early, it goes out by itself once sending is ready), whose line then says it was delivered,
 * asks for a reply and says when the reply comes in. Then setting up with your coding agent: the prompt, whose copy gives
 * the agent its own key, and its live status; By hand is an API key and a send example that runs as it is. Until the first
 * email is sent it holds the screen's one filled button; then the agent's Copy (or By hand's Create API key) takes it.
 * Skip to the dashboard follows right under them. `domainId` is the domain the first sends go from: Hosted's built-in domain
 * (null for the moment its Hosted mail is still being written) or a domain of your own just verified. `onFinish` ends onboarding: the dashboard
 * opens, or the page a link goes to.
 */
export function GetStarted({ domainId, onFinish }: { domainId: string | null; onFinish: () => void }) {
  const identity = useSession()?.identity
  const origin = usePublicOrigin()
  const builtin = identity?.connection?.builtinDomain
  const domain = useDomain(domainId ?? '', 0, Boolean(domainId))
  const { canAdminister } = useWorkspaceAccess()
  const setup = useAgentSetup(Boolean(identity) && canAdminister)
  const rewarm = useWarmOverview()
  const [tab, setTab] = useState<Tab>('agent')
  // Which side the shown panel comes in from: none on the first paint, then the side of the tab it belongs to.
  const [enter, setEnter] = useState<'left' | 'right' | null>(null)
  // Once something here is done (a prompt copied, a key made, a test sent), Skip reads as going on to the dashboard.
  const [acted, setActed] = useState(false)
  // The first email leads until it has gone (or failed): then the setup below it takes the filled button. Without an
  // address of your own to send it to there is no first email, and the setup leads from the start.
  const [sentFirst, setSentFirst] = useState(false)
  const firstDone = sentFirst || !identity?.email
  const shown = useRef(false)
  useEffect(() => { if (!shown.current) { shown.current = true; analytics().track('onboarding', 'start/shown') } }, [])
  // Skip sits right under the setup and glides when the setup's height changes (a tab, Show prompt).
  const start = useRef<HTMLDivElement>(null), actions = useRef<HTMLDivElement>(null)
  useGlideAfter(start, actions)
  useStepKeys(acted ? { enter: onFinish } : { escape: onFinish })

  // Hosted sends from its built-in domain, which /v1/me describes before the domain itself is read.
  const onBuiltin = !domainId || builtin?.id === domainId
  const name = onBuiltin ? builtin?.name ?? null : domain.data?.name ?? null
  // Members only (the built-in domain's scope until 25 Dec 2026, and what an installation falls back to) until /v1/me's own
  // scope is read: the prompt states the limits.
  const scope = builtin?.scope ?? 'members', perDay = builtin?.perDay ?? BUILTIN_CAPS[scope].perDay

  // The prompt names the domain: as read, else as /v1/me describes the built-in one. A copy carries a fresh setup token
  // (useAgentSetup) and, in the moment before the built-in domain exists, waits for its name.
  const promptDomain: Domain | undefined = domain.data ?? (onBuiltin && builtin?.id ? { id: builtin.id, name: builtin.name, builtIn: true, status: 'verified', regionId: '', records: [], mailFromStatus: 'not_configured', createdAt: '',
    limits: { scope, perDay, perMinute: builtin.perMinute ?? BUILTIN_CAPS[scope].perMinute, unsupported: [...BUILTIN_UNSUPPORTED], summary: builtinLimitsText(scope) } } as Domain : undefined)
  const latest = useRef(promptDomain), waiters = useRef<(() => void)[]>([])
  latest.current = promptDomain
  useEffect(() => { if (promptDomain) { waiters.current.forEach(done => done()); waiters.current = [] } }, [promptDomain])
  const promptFor = (setupToken: string | null | undefined) => agentPrompt({ origin: origin ?? window.location.origin, domain: latest.current, email: identity?.email ?? null, multiTenant: identity?.multiTenant === true, setupToken })
  const copyPrompt = async () => {
    setActed(true)
    if (!latest.current) await new Promise<void>(done => { waiters.current.push(done); setTimeout(done, DOMAIN_WAIT_MS) })
    return setup ? setup.copy(promptFor)() : promptFor(undefined)
  }
  const preview = promptFor(setup ? null : undefined)

  function pick(next: string) {
    if (next === tab) return
    setEnter(tabs.findIndex(item => item.value === next) > tabs.findIndex(item => item.value === tab) ? 'right' : 'left')
    setTab(next as Tab)
  }
  const panel = (value: Tab) => ({ role: 'tabpanel', 'aria-label': tabs.find(item => item.value === value)!.label, 'data-active': tab === value || undefined, 'data-enter': tab === value && enter ? enter : undefined, inert: tab !== value })

  // The test email goes once the domain truly sends: the built-in one as soon as its setup ends, a domain of your own now.
  const testDomain = onBuiltin ? builtin?.id ? { id: builtin.id, name: builtin.name } : null : domain.data ?? null
  const sends = domain.data?.status === 'verified'

  return <div className="onboarding onboarding--narrow onb-get-started">
    <div className="onboarding-intro">
      <h1 className="onboarding-title">Get started</h1>
    </div>
    <FirstEmail domain={testDomain} sends={sends} recheck={() => void domain.refetch()} onLeave={onFinish} onSent={() => { setActed(true); rewarm() }} onSettled={rewarm} onDone={() => setSentFirst(true)} />
    <div ref={start} className="onb-start">
      <Tabs label="How to start" value={tab} onValueChange={pick} items={tabs} />
      {/* One panel at a time, each as tall as it is; Skip, right under them, glides to its new place (useGlideAfter). */}
      <div className="onb-panels">
        <section className="onb-panel onb-panel--agent" {...panel('agent')}>
          <AgentPromptPanel value={copyPrompt} preview={preview} setup={setup} variant={firstDone ? 'primary' : 'secondary'} collapsed />
        </section>
        <section className="onb-panel" {...panel('hand')}>
          <ByHand from={name} lead={firstDone} onCreated={() => setActed(true)} />
        </section>
      </div>
    </div>
    <div ref={actions} className="onboarding-actions">
      <Button onClick={onFinish} data-analytics={acted ? 'onboarding/finish' : 'onboarding/skip'}>
        <span className="onboarding-slot onb-finish-label"><span data-active={!acted || undefined} aria-hidden={acted || undefined}>Skip to dashboard</span><span data-active={acted || undefined} aria-hidden={!acted || undefined}>Go to dashboard</span></span><Kbd aria-hidden="true"><span className="onboarding-slot onb-finish-label"><span data-active={!acted || undefined}>Esc</span><span data-active={acted || undefined}>↵</span></span></Kbd>
      </Button>
    </div>
  </div>
}

/**
 * `follower` (Skip) sits right under `watched` (the setup). When the setup's height changes, Skip is moved there by layout
 * and, in the same frame, drawn back where it was and glided to its new place, so a tab switch or Show prompt never makes
 * it jump. Stuck to the foot of a phone's screen (sticky), it didn't move and stays put; with reduced motion it just moves.
 */
function useGlideAfter(watched: RefObject<HTMLElement | null>, follower: RefObject<HTMLElement | null>) {
  useLayoutEffect(() => {
    const node = watched.current, bar = follower.current
    if (!node || !bar || typeof ResizeObserver === 'undefined') return
    let last = node.getBoundingClientRect().height
    const observer = new ResizeObserver(() => {
      const height = node.getBoundingClientRect().height, delta = height - last
      last = height
      if (Math.abs(delta) < 1 || matchMedia('(prefers-reduced-motion: reduce)').matches) return
      const scroller = bar.closest('.page-surface')
      if (scroller && Math.abs(bar.getBoundingClientRect().bottom - scroller.getBoundingClientRect().bottom) < 2) return
      bar.animate([{ transform: `translateY(${-delta}px)` }, { transform: 'none' }], { duration: 300, easing: 'cubic-bezier(0.23, 1, 0.32, 1)' })
    })
    observer.observe(node)
    return () => observer.disconnect()
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
}

/** A received message as GET /v1/inbound/messages lists it, and as GET /v1/inbound/messages/{id} reads it whole (only the
 *  whole read carries its threading headers). */
type Listed = { id: string; from: { address: string }; receivedAt: string }
type Received = Listed & { inReplyTo: string | null; references: string[] }
/**
 * Whether a received message answers the first email: it comes from the address the email went to, and its In-Reply-To
 * or References names the email's Message-ID. That Message-ID is the one the provider gave the email, `<providerId>@…`
 * (the rule the API itself threads replies by), so the check compares the part before the @ with the email's providerId.
 * A newsletter, another person's email or a new message from the same address is never taken for the reply; a reply
 * the check can't match (another address of yours) only leaves the line at Delivered.
 */
const answers = (message: Received, to: string, providerId: string) => message.from.address.toLowerCase() === to.toLowerCase()
  && [message.inReplyTo, ...(message.references ?? [])].some(ref => !!ref && ref.trim().replace(/^<|>$/g, '').split('@')[0] === providerId)

/**
 * The reply to the first email, once it comes in: from delivery, for REPLY_WATCH_MS, the newest received mail is listed
 * every 3 s; a message from the address the email went to, received after it was sent, is read whole once, and taken when
 * it `answers` the email. Anything else is never read twice and never shown as the reply. Null until then.
 */
function useReply(sent: { id: string; at: number } | null, delivered: boolean, to: string | null) {
  const email = useApiDef(queries.email(sent?.id ?? ''), { enabled: !!sent }), providerId = email.data?.providerId ?? null
  const checked = useRef(new Set<string>())
  const watching = delivered && !!sent && !!to && !!providerId && Date.now() - sent.at < REPLY_WATCH_MS
  const found = useApiQuery(['first-email-reply', sent?.id ?? ''], async (_api, signal) => {
    const list = await request<{ data: Listed[] }>('/v1/inbound/messages?direction=inbound&limit=10', { signal })
    for (const item of list.data) {
      if (checked.current.has(item.id) || item.from.address.toLowerCase() !== to!.toLowerCase() || Date.parse(item.receivedAt) < sent!.at - 60_000) continue
      const message = await request<Received>(`/v1/inbound/messages/${encodeURIComponent(item.id)}`, { signal })
      if (answers(message, to!, providerId!)) return message
      checked.current.add(item.id)
    }
    return null
  }, { enabled: watching, interval: data => data || !sent || Date.now() - sent.at >= REPLY_WATCH_MS ? false : 3000 })
  return found.data ?? null
}

/** One state of a slot (an .onboarding-slot cell): shown, or laid out but hidden from sight and from screen readers. */
const slot = (on: boolean) => ({ 'data-active': on || undefined, 'aria-hidden': on ? undefined : true })

type TestPhase = { phase: 'idle' | 'waiting' | 'sending' } | { phase: 'sent'; id: string; at: number } | { phase: 'failed'; error: unknown }
/** How long a first email pressed before the domain sends waits for it here; past that it is sent anyway, and the API holds
 *  it until the domain is ready or says plainly why not. */
const TEST_WAIT_MS = 25_000
/** How long, after the first email is delivered, its line watches for the reply (the newest received mail, read every 3 s). */
const REPLY_WATCH_MS = 10 * 60_000

/**
 * The first email, to your own address, from the domain that sends: one press. Pressed before the domain sends, it is
 * accepted at once (the button shows it sending) and goes out by itself when the domain's setup ends. Its line names the
 * address, then how it went: queued, delivered (and to reply to it), the reply once it comes in (useReply), or why it
 * failed, with Try again. Every line sits in one
 * cell, laid out whole from the start, so nothing below moves as it changes.
 */
function FirstEmail({ domain, sends, recheck, onLeave, onSent, onSettled, onDone }: { domain: { id: string; name: string } | null; sends: boolean; recheck: () => void; onLeave: () => void; onSent: () => void; onSettled: () => void; onDone: () => void }) {
  const to = useSession()?.identity?.email ?? null
  const [state, setState] = useState<TestPhase>({ phase: 'idle' })
  const test = useTestSend(domain)
  const fire = () => {
    setState({ phase: 'sending' })
    test.mutate(undefined, { onSuccess: data => { setState({ phase: 'sent', id: data.id, at: Date.now() }); onSent(); onDone() }, onError: error => { setState({ phase: 'failed', error }); onDone() } })
  }
  // Waiting: the domain is read again each second, and the email goes the moment it sends (or after TEST_WAIT_MS, to the
  // API's own hold).
  const waiting = state.phase === 'waiting'
  useEffect(() => {
    if (!waiting) return
    if (domain && sends) { fire(); return }
    const poll = setInterval(recheck, 1000), giveUp = domain ? setTimeout(fire, TEST_WAIT_MS) : undefined
    return () => { clearInterval(poll); clearTimeout(giveUp) }
  }, [waiting, sends, domain?.id]) // eslint-disable-line react-hooks/exhaustive-deps
  const sent = state.phase === 'sent' ? state : null
  const status = useSettlingEmail(sent?.id, onSettled)
  const delivered = status === 'delivered'
  const reply = useReply(sent, delivered, to)
  if (!to) return null
  const busy = waiting || state.phase === 'sending'
  const press = () => { if (!busy && !sent) setState({ phase: 'waiting' }) }
  const line = state.phase === 'failed' ? 'failed' : busy ? 'busy' : !sent ? 'idle' : reply ? 'replied' : delivered ? 'delivered' : status && !pendingEmailStatuses.includes(status) ? 'other' : 'queued'
  const at = (key: string) => slot(line === key)
  return <section className="onb-first" aria-label="Your first email">
    <Button variant={sent ? undefined : 'primary'} loading={busy} disabled={!!sent} data-done={sent ? true : undefined} onClick={press} data-analytics="onboarding/start/test">
      <span className="onboarding-slot onb-first__label">
        <span {...slot(!sent)}><Send size={14} aria-hidden />Send your first email</span>
        <span {...slot(!!sent)}><Check size={14} aria-hidden />Sent</span>
      </span>
    </Button>
    <span className="muted onboarding-slot onb-first__line" role="status">
      <span {...at('idle')}>To <PrivateAddress value={to} /></span>
      <span {...at('busy')}>Sending…</span>
      <span {...at('queued')}>On its way to your inbox.</span>
      <span {...at('delivered')}>Delivered. Reply to it from your inbox.</span>
      <span {...at('replied')} className="onb-first__done"><Check size={14} aria-hidden />Your reply came in. {reply ? <Link to={`/logs/${encodeURIComponent(reply.id)}`} onClick={onLeave}>Open it</Link> : <span>Open it</span>}</span>
      <span {...at('other')}>{label(status && line === 'other' ? status : 'rendering_failed')}. {sent ? <Link to={`/logs/${encodeURIComponent(sent.id)}`} onClick={onLeave}>View in Logs</Link> : <span>View in Logs</span>}</span>
      <span {...at('failed')}>{state.phase === 'failed' && <><span className="onboarding-error"><ErrorText error={state.error} /></span> <button type="button" className="onb-retry" onClick={() => setState({ phase: 'waiting' })}>Try again</button></>}</span>
    </span>
  </section>
}

// By hand: a key that sends (shown once, here), then the first send with it from the domain, and the docs.
function ByHand({ from, lead, onCreated }: { from: string | null; lead: boolean; onCreated: () => void }) {
  const identity = useSession()?.identity, origin = usePublicOrigin()
  const create = useApiMutation((api, input: ApiKeyInput) => api.keys.create(input), undefined, false, invalidate.apiKeys)
  const [language, setLanguage] = useState('curl')
  const secret = create.data?.secret ?? null
  const ready = Boolean(origin && from)
  // Laid out with stand-ins until the domain is known, so the example keeps its height.
  const snippets = sendSnippets({ origin: origin ?? 'https://example.com', apiKey: secret, from: `hello@${from ?? 'example.com'}`, to: identity?.email ?? 'you@example.com' })
  return <>
    <div className="onb-key">
      <div className="onboarding-slot onb-key__slot">
        <span data-active={!secret || undefined} aria-hidden={secret ? true : undefined}>
          <Button variant={lead ? 'primary' : undefined} loading={create.isPending} tabIndex={secret ? -1 : undefined} data-analytics="onboarding/start/key" onClick={() => create.mutate({ name: 'First API key', permissions: ['send'], domains: [] }, { onSuccess: onCreated })}>Create API key</Button>
        </span>
        <span className="ui-secret onb-key__secret" data-active={secret ? true : undefined} aria-hidden={secret ? undefined : true}>
          <SecretCode>{secret ?? ''}</SecretCode>{secret && <CopyButton value={secret} label="Copy API key" />}
        </span>
      </div>
      {/* Laid out from the start, so the key arriving moves nothing under it. */}
      <p className="muted onb-panel__line" data-hidden={create.error || secret ? undefined : true} aria-hidden={create.error || secret ? undefined : true}>{create.error ? <span className="onboarding-error"><ErrorText error={create.error} /></span> : 'Shown once: copy it now.'}</p>
    </div>
    <div className="onb-send">
      <div className="developer-client-bar">
        <Tabs label="Example language" value={language} onValueChange={setLanguage} items={sendLanguages} />
        <span data-pending={!ready || undefined} inert={!ready} className="onb-send__copy"><CopyButton key={language} value={snippets[language as 'curl' | 'sdk']} label={`Copy ${language === 'curl' ? 'cURL' : 'TypeScript'} example`} look="compact" variant="ghost" size="sm" className="developer-copy-icon" /></span>
      </div>
      <div className="developer-client-panels developer-client-panels--fit" data-pending={!ready || undefined} data-sensitive={secret ? true : undefined}>{sendLanguages.map(item => <pre key={item.value} className="developer-code developer-client-panel" tabIndex={item.value === language ? 0 : -1} aria-label={`${item.label} example`} data-active={item.value === language || undefined} inert={item.value !== language}><code><MaskedText text={snippets[item.value as 'curl' | 'sdk']} /></code></pre>)}</div>
    </div>
    <ButtonLink variant="ghost" className="onb-docs" href="/docs#quickstart" target="_blank" rel="noopener" data-analytics="onboarding/start/docs">Read the docs<ArrowUpRight size={16} aria-hidden /></ButtonLink>
  </>
}
