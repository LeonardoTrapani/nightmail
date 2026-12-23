import { useEffect, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useIsFetching, useQuery, useQueryClient } from '@tanstack/react-query'
import { useGuardedMutation } from '../../lib/single-flight'
import { ArrowLeft, ArrowRight, Check, ChevronRight, Send, X } from 'lucide-react'
import { Alert, Button, ErrorState, ErrorText, Field, Input, useToast } from '../../components/ui'
import { LiveStatus } from '../../components/motion'
import { BootLoader } from '../../components/BootLoader'
import { ThemeToggle } from '../../components/ThemeToggle'
import { AccountSwitcher } from '../../components/AccountSwitcher'
import { AgentWaiting } from '../../components/AgentWaiting'
import { AwsLogo } from '../../components/AwsLogo'
import { SupportHost, SupportLauncher, useSupportChat } from '../../components/SupportChat'
import { useApiMutation, useApiQuery, useSession, useWorkspaceAccess } from '../../data/context'
import { connectionApi, retryableConnectionErrors, useConnectionCache } from '../../data/connections'
import { finishedStep, readDomainStep, readRegionalDomain, setDomainStep, setRegionalDomain, startStep, storedStage, useDomainStep, type OnboardingStage } from '../../data/onboarding'
import { useSaveFocus } from '../../data/focus'
import { clearLandingFocus, readLandingFocus } from '../../data/landing-focus'
import { GetStarted } from './get-started'
import { analytics } from '../../lib/analytics'
import { ConnectAwsHead, ConnectAwsRegional, PendingDomain, domainHint, waitingForStack } from './aws'
import { DnsWaitNote, DomainRecords, useDnsSetup, useDomain } from '../settings/domain-records'
import { queries } from '../../data/queries'
import { usePrefetchQueries } from '../../data/prefetch'
import { domainPattern, normalizeDomain } from '../../lib/domain'
import { ApiError, errorText, type ConnectionKind, type ConnectionState, type ProviderConnection } from '../../data/types'
import './onboarding.css'
import { NightmailWordmark } from '../../components/NightmailLogo'
import { productName } from '../../../../api/src/brand'
import { invalidate, resourceOf } from '../../data/invalidation'
import { rise } from './rise'

const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
// Bring-your-own verification is resumable; keep retrying while AWS confirms the feedback subscription.
async function retrying<T>(run: () => Promise<T>) {
  for (let attempt = 1; ; attempt++) {
    try { return await run() }
    catch (error) {
      if (attempt >= 20 || !(error instanceof ApiError && retryableConnectionErrors.has(error.code))) throw error
      await wait(3000)
    }
  }
}
const code = (error: unknown) => error instanceof ApiError ? error.code : undefined

// The connection cache keeps only a short summary on the identity; a fresh /v1/me brings back the rest (the daily
// limit, standing, domain counts) that Overview reads.
// A poll leaves a read in flight to finish: cancelling it each tick starved the session whenever /v1/me took longer than
// the tick (it never answered, so a new workspace stayed "starting").
const HOSTED_SETUP_POLL = { initialMs: 1_500, maxMs: 5_000, factor: 1.5, maxAttempts: 24 } as const
const BUILTIN_DOMAIN_POLL = { initialMs: 1_500, maxMs: 5_000, factor: 1.5, maxAttempts: 40 } as const
function useBackedOffPoll(active: boolean, onTick: () => void, { initialMs, maxMs, factor, maxAttempts }: { initialMs: number; maxMs: number; factor: number; maxAttempts: number }) {
  const tickRef = useRef(onTick)
  tickRef.current = onTick
  useEffect(() => {
    if (!active) return
    let stopped = false, attempts = 0, delay = initialMs
    let timer: ReturnType<typeof setTimeout> | undefined
    const schedule = (ms: number) => {
      if (stopped || attempts >= maxAttempts) return
      clearTimeout(timer)
      timer = setTimeout(() => {
        if (stopped || attempts >= maxAttempts || document.visibilityState !== 'visible') return
        attempts += 1
        tickRef.current()
        delay = Math.min(maxMs, Math.round(delay * factor))
        schedule(delay)
      }, ms)
    }
    const onVisibility = () => {
      if (document.visibilityState === 'visible') schedule(delay)
      else clearTimeout(timer)
    }
    if (document.visibilityState === 'visible') schedule(delay)
    document.addEventListener('visibilitychange', onVisibility)
    return () => { stopped = true; clearTimeout(timer); document.removeEventListener('visibilitychange', onVisibility) }
  }, [active, initialMs, maxMs, factor, maxAttempts])
}

function useRefreshIdentity() {
  const client = useQueryClient()
  return (poll = false) => { void client.invalidateQueries({ queryKey: ['identity'], exact: true }, { cancelRefetch: !poll }).catch(() => {}) }
}

// A ready connection opens the add-domain step, then lifts the gate.
function useConnectionMutation<T>(write: (input: T) => Promise<ProviderConnection | null>) {
  const client = useQueryClient()
  const sync = useConnectionCache()
  const refreshIdentity = useRefreshIdentity()
  const workspaceId = useSession()?.identity?.workspaceId
  return useGuardedMutation({
    gcTime: 0,
    mutationFn: write,
    onSuccess: connection => {
      // Hosted's steps already ran while it was provisioned: they keep the one this browser is on.
      if (connection?.state === 'ready' && workspaceId && !(connection.kind === 'shared' && readDomainStep(workspaceId) !== null)) setDomainStep(workspaceId, '')
      sync(connection)
      if (connection?.state !== 'ready') return
      refreshIdentity()
      // Regions, discovery and limits now come from the new connection.
      void client.invalidateQueries({ predicate: query => query.queryKey[0] === 'nightmail' && resourceOf(query.queryKey) !== 'connection' }).catch(() => {})
    },
  })
}

// Full-page shell for /onboarding: no dashboard navigation or dashboard data. Help is a button in its bar,
// beside the product-news line, and in the workspace menu; it opens the support chat docked above it (a sheet on a phone),
// as in the dashboard.
export function OnboardingPage({ stage }: { stage: NonNullable<OnboardingStage> }) {
  const session = useSession()
  const access = useWorkspaceAccess()
  const support = useSupportChat({ hosted: access.multiTenant, staff: Boolean(session?.identity?.operator) })
  useEffect(() => { document.title = `Get started · ${productName.toLowerCase()}` }, [])
  return <div className={support.mode ? 'onboarding-shell onboarding-shell--support' : 'onboarding-shell'}>
    <a className="skip-link" href="#main-content">Skip to content</a>
    <header className="onboarding-header">
      <span className="wordmark"><NightmailWordmark title={productName.toLowerCase()} /></span>
      <div className="onboarding-header-actions">
        <div className="onboarding-workspace"><AccountSwitcher help={support.mode ? () => support.setOpen(true) : null} /></div>
        {support.mode && <SupportLauncher chat={support} />}
        <ThemeToggle />
      </div>
    </header>
    <main id="main-content" className="page-surface onboarding-surface" tabIndex={-1}>
      {session?.notice && <div className="page-notice onboarding-notice"><Alert tone="danger" title="Invitation not accepted" onDismiss={session.dismissNotice}>{session.notice}</Alert></div>}
      <OnboardingSteps stage={stage} />
    </main>
    <p className="onboarding-news">We’ll email you product news and service status. Unsubscribe any time.</p>
    <AgentWaiting />
    {support.mode && <SupportHost chat={support} />}
  </div>
}

// Each step stands on its own heading: no step indicator. A step with somewhere to go back to has a Back link at its top.
type View = 'loading' | 'choose' | 'connect' | 'domain' | 'imported' | 'records' | 'start' | 'error'
// Connected stays on screen this long before Add domain takes over.
const CONNECTED_HOLD_MS = 1400
type AwsPhase = 'idle' | 'connecting' | 'connected' | 'done'
/** BYO's Connect step: it opens once the flow is BYO, turns Connected when the connection (or the step) is ready, and
 *  closes if the flow leaves BYO before then. Connected moves on to done after CONNECTED_HOLD_MS (a timer, not here). */
function nextAwsPhase(phase: AwsPhase, { byo, sending, awsReady }: { byo: boolean; sending: boolean; awsReady: boolean }): AwsPhase {
  if (phase === 'idle') return sending && byo ? awsReady ? 'connected' : 'connecting' : 'idle'
  if (phase === 'connecting') return sending && !byo ? 'idle' : awsReady ? 'connected' : 'connecting'
  return phase
}
/** Which step onboarding shows, first match wins. Each step is its own screen; `View` groups them for the step's fade. */
type Step = 'boot' | 'start' | 'records' | 'connect' | 'hosted-error' | 'connection-error' | 'hosted' | 'choose' | 'regional' | 'imported' | 'domain'
const stepView: Record<Step, View> = { boot: 'loading', start: 'start', records: 'records', connect: 'connect', 'hosted-error': 'error', 'connection-error': 'error', hosted: 'start', choose: 'choose', regional: 'loading', imported: 'imported', domain: 'domain' }
function resolveOnboardingView(at: { step: { step: string; domainId?: string } | null; awsPhase: AwsPhase; autoHostedFailed: boolean; connectionFailed: boolean; hostedReady: boolean
  waitingForSetup: boolean; readingConnection: boolean; choosing: boolean; regional: boolean; imported: boolean }): Step {
  // Finished while still provisioning: the dashboard opens once it's ready.
  if (at.step === null) return 'boot'
  if (at.step.step === 'start') return 'start'
  if (at.step.step === 'domain' && at.step.domainId) return 'records'
  if (at.awsPhase === 'connecting' || at.awsPhase === 'connected') return 'connect'
  if (at.autoHostedFailed) return 'hosted-error'
  if (at.connectionFailed) return 'connection-error'
  if (at.hostedReady) return 'hosted'
  if (at.waitingForSetup || at.readingConnection) return 'boot'
  if (at.choosing) return 'choose'
  if (at.regional) return 'regional'
  if (at.imported) return 'imported'
  return 'domain'
}

// One component owns every step, so the domain form keeps its input from the choice through a ready connection.
function OnboardingSteps({ stage }: { stage: NonNullable<OnboardingStage> }) {
  const client = useQueryClient()
  const toast = useToast()
  const identity = useSession()?.identity
  const workspaceId = identity?.workspaceId ?? ''
  const sending = stage.step === 'sending'
  // Hosted mail is the only way to send unless an operator offers this workspace its own AWS account.
  const offerByo = identity?.byo === true
  const choosingDomain = stage.step === 'domain' && !stage.domainId
  const sync = useConnectionCache()
  const refreshIdentity = useRefreshIdentity()
  // The chosen option shows its next step at once, while the connection request finishes.
  const [picked, setPicked] = useState<ConnectionKind | null>(null)
  // A connection being deleted (Back, or Hosted instead) is ignored until the delete lands.
  const [dropped, setDropped] = useState<string | null>(null)
  // BYO: connecting, then a short Connected moment, then Add domain.
  const [storedAwsPhase, setAwsPhase] = useState<AwsPhase>('idle')
  // Imported domains can be skipped to add another one.
  const [addAnother, setAddAnother] = useState(false)
  const [draft, setDraft] = useState('')
  const [queued, setQueued] = useState(false)
  // A domain added while a connected AWS account sets up its region opens its records once it exists.
  const [regionalDomain, setPendingDomain] = useState(() => workspaceId ? readRegionalDomain(workspaceId) : null)
  const chooseRegional = (name: string | null) => { setRegionalDomain(workspaceId, name); setPendingDomain(name) }
  // Polls every 3 s while a BYO setup waits on AWS (only while the page is visible) and on focus.
  const connection = useQuery({
    queryKey: ['nightmail', 'connection'],
    queryFn: ({ signal }) => connectionApi.get(signal),
    // Hosted's domain step needs nothing from it (the session has the built-in domain); a connected AWS account's does.
    enabled: sending || (choosingDomain && identity?.connection?.kind === 'byo'),
    // /v1/me already says there is no connection yet, so the choice shows without another request.
    initialData: sending && identity?.connection === null ? null : undefined,
    refetchInterval: query => query.state.status === 'error' ? false : sending && picked !== 'shared' && query.state.data?.kind === 'byo' && query.state.data.state !== 'ready' ? 3000 : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: query => sending && query.state.data?.kind === 'byo' ? 'always' : false,
  })
  const shared = useConnectionMutation(() => connectionApi.create({ kind: 'shared' }))
  const byo = useConnectionMutation(() => connectionApi.create({ kind: 'byo' }))
  const current = connection.data && connection.data.id !== dropped ? connection.data : null
  // Ready from a poll (auto-verify), another tab or an admin: continue to Add domain.
  useEffect(() => {
    if (!sending || current?.state !== 'ready' || (picked === 'shared' && current.kind === 'byo')) return
    if (!(current.kind === 'shared' && readDomainStep(workspaceId) !== null)) setDomainStep(workspaceId, '')
    sync(current)
    refreshIdentity()
  }, [current?.state, current?.id]) // eslint-disable-line react-hooks/exhaustive-deps
  function choose(kind: ConnectionKind) {
    shared.reset(); byo.reset()
    setPicked(kind)
    if (kind === 'shared') shared.mutate(undefined, { onError: () => setPicked(null) })
    else byo.mutate(undefined, { onError: () => setPicked(null) })
  }
  // Deletes the pending BYO connection without waiting for it, so leaving is instant.
  function leaveAws(next: ConnectionKind | null) {
    const pending = current
    setDropped(pending?.id ?? null)
    setAwsPhase('idle')
    shared.reset(); byo.reset()
    setPicked(next)
    if (pending?.state === 'provisioning' || pending?.state === 'failed') toast(`If you made the ${productName} stack, delete it in AWS.`, 'info')
    void client.cancelQueries({ queryKey: ['nightmail', 'connection'] })
    void (async () => {
      try { if (pending) await connectionApi.remove() }
      catch (error) { if (!(error instanceof ApiError && error.status === 404)) { toast(errorText(error), 'error'); setDropped(null); setPicked(pending ? 'byo' : null); return } }
      sync(null)
      if (next === 'shared') shared.mutate(undefined, { onError: () => setPicked(null) })
    })()
  }
  // A workspace made seconds ago whose sign-up is still writing its Hosted mail (GET /v1/me's hostedSetup): the session is
  // read again until it is there, rather than starting Hosted mail here as well.
  const starting = identity?.hostedSetup === 'starting'
  useBackedOffPoll(starting, () => refreshIdentity(true), HOSTED_SETUP_POLL)
  // Without a choice to make, a workspace with no connection starts Hosted mail at once, as choosing it would.
  const autoHosted = sending && !offerByo && !picked && !starting && connection.data === null
  useEffect(() => { if (autoHosted && !shared.error) choose('shared') }, [autoHosted, shared.error]) // eslint-disable-line react-hooks/exhaustive-deps
  const flow: ConnectionKind | null = sending ? picked ?? current?.kind ?? (offerByo ? null : 'shared') : identity?.connection?.kind ?? null
  // Moved on while rendering (React's way for state that follows what it is given), and used at once, so no pass renders
  // the step it is leaving.
  const awsPhase = nextAwsPhase(storedAwsPhase, { byo: flow === 'byo', sending, awsReady: stage.step !== 'sending' || current?.state === 'ready' })
  if (awsPhase !== storedAwsPhase) setAwsPhase(awsPhase)
  useEffect(() => {
    if (awsPhase !== 'connected') return
    const timer = setTimeout(() => setAwsPhase('done'), CONNECTED_HOLD_MS)
    return () => clearTimeout(timer)
  }, [awsPhase])
  const connectionState: ConnectionState | 'creating' = awsPhase === 'connected' ? 'ready' : current?.kind === 'byo' ? current.state : 'creating'
  const imported = connection.data?.importedDomains ?? 0
  // Hosted: the built-in domain comes with the connection, so DNS can wait. A connection just made carries no summary of it
  // until the session is read again (useConnectionCache), so the step waits for that read rather than showing the form first.
  const builtin = identity?.connection?.builtinDomain
  const readingIdentity = useIsFetching({ queryKey: ['identity'], exact: true }) > 0
  // Hosted with nothing to choose opens Get started from the first frame, as if its account were set up: its connection and
  // built-in domain finish meanwhile (a test email pressed early waits for them). The steps follow what this browser stored,
  // as they will once the gate lets them (data/onboarding.ts).
  const hosted = flow === 'shared'
  const stored = useDomainStep(workspaceId)
  const step = sending && hosted ? stored === null ? { step: 'domain' as const, domainId: '' } : storedStage(stored) : stage
  const builtinReady = Boolean(builtin?.id) && builtin?.sending === 'ready'
  // No built-in domain to send from (an installation without them, or one that stopped sending): Add domain instead.
  const noBuiltin = !sending && !starting && !readingIdentity && (builtin == null || builtin.sending === 'off' || builtin.sending === 'closed')
  // A built-in domain still being set up reports pending: the session is read again until it sends.
  useBackedOffPoll(hosted && !sending && builtin?.sending === 'pending', () => refreshIdentity(true), BUILTIN_DOMAIN_POLL)
  // Get started's agent prompt reads the built-in domain: read it now, so the prompt is ready at once.
  const prefetch = usePrefetchQueries()
  useEffect(() => { if (builtinReady && builtin?.id) void prefetch([queries.domain(builtin.id)]) }, [builtinReady, builtin?.id]) // eslint-disable-line react-hooks/exhaustive-deps
  // Overview opens next: bring the identity's daily limit and counts up to date first.
  const finish = () => { analytics().track('onboarding', 'finished'); setDomainStep(workspaceId, finishedStep); refreshIdentity() }
  // A focus a landing link brought (data/landing-focus.ts) is saved for a workspace without one as onboarding opens: Overview
  // tailors its first card to it. A focus the workspace already has wins.
  const saveFocus = useSaveFocus()
  const landed = useRef(false)
  useLayoutEffect(() => {
    if (landed.current) return
    landed.current = true
    const landing = identity?.focus == null ? readLandingFocus() : null
    clearLandingFocus()
    if (landing) saveFocus([landing.focus], landing)
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
  // After a domain of your own verifies: Get started on it.
  const next = (domainId: string) => setDomainStep(workspaceId, startStep(domainId))
  // Reached from imported domains, the form goes back there.
  const domainForm = () => <AddDomain draft={draft} onDraftChange={setDraft} queued={queued} onQueuedChange={setQueued}
    ready={stage.step === 'domain'} onBack={addAnother ? () => setAddAnother(false) : undefined}
    onAdded={id => setDomainStep(workspaceId, id)} onFinish={finish} />
  const shown = resolveOnboardingView({
    step, awsPhase, autoHostedFailed: autoHosted && Boolean(shared.error), connectionFailed: sending && !picked && Boolean(connection.error), hostedReady: hosted && !noBuiltin,
    waitingForSetup: starting && !picked && (sending || (choosingDomain && !builtin?.id)),
    readingConnection: (sending && !picked && connection.isPending) || (choosingDomain && flow === 'byo' && connection.isPending),
    choosing: sending && !flow, regional: choosingDomain && flow === 'byo' && Boolean(regionalDomain), imported: choosingDomain && flow === 'byo' && imported > 0 && !addAnother,
  })
  const view = stepView[shown]
  const leave = () => leaveAws(offerByo ? null : 'shared')
  const content: ReactNode = (() => {
    switch (shown) {
      case 'boot': return <BootLoader inline />
      case 'start': return <GetStarted domainId={(step?.step === 'start' ? step.domainId : '') || builtin?.id || null} onFinish={finish} />
      case 'records': { const domainId = step?.step === 'domain' ? step.domainId : ''; return <DomainSetup domainId={domainId} onContinue={() => next(domainId)} onMissing={() => setDomainStep(workspaceId, '')} /> }
      case 'connect': return current?.templateVersion === 'v5'
        ? <ConnectAwsRegional connection={current} onBack={leave} onHosted={() => leaveAws('shared')} onChosen={chooseRegional} />
        : <ConnectAwsStep state={connectionState} connection={current} onBack={leave} onHosted={() => leaveAws('shared')} />
      case 'hosted-error': return <HostedError error={shared.error} onRetry={() => shared.reset()} />
      case 'connection-error': return <ErrorState error={connection.error} onRetry={() => void connection.refetch()} />
      case 'hosted': return <GetStarted domainId={builtin?.id ?? null} onFinish={finish} />
      case 'choose': return <ChooseSending onChoose={choose} error={shared.error ?? byo.error} />
      case 'regional': return <PendingDomain name={regionalDomain!} onFound={id => { chooseRegional(null); setDomainStep(workspaceId, id ?? '') }} />
      case 'imported': return <ImportedDomains count={imported} onContinue={next} onAddAnother={() => setAddAnother(true)} fallback={domainForm()} />
      case 'domain': return domainForm()
    }
  })()
  // A step fades in; the first paint and the loader stay still.
  const [frame, setFrame] = useState<{ view: View; previous: View | null }>({ view, previous: null })
  if (frame.view !== view) setFrame({ view, previous: frame.view })
  const previous = frame.view === view ? frame.previous : frame.view
  // Get started is there at once, whatever came before it.
  const motion = previous === null || view === 'loading' || view === 'start' ? undefined : 'fade'
  useEffect(() => { if (previous !== null) document.getElementById('main-content')?.scrollTo({ top: 0 }) }, [view]) // eslint-disable-line react-hooks/exhaustive-deps
  // Get started is Hosted's first step: stored, so the gate keeps it open after a test email (data/onboarding.ts).
  useEffect(() => { if (view === 'start' && stored === null) setDomainStep(workspaceId, '') }, [view, stored]) // eslint-disable-line react-hooks/exhaustive-deps
  return <div key={view} className="onboarding-step" data-motion={motion}>{content}</div>
}

/** A step's way back: a quiet text link above its heading. */
function Back({ onBack }: { onBack: () => void }) {
  return <button type="button" className="onboarding-back" onClick={onBack}><ArrowLeft size={14} aria-hidden />Back</button>
}

function connectionError(error: unknown) {
  if (code(error) === 'AWS_NOT_CONFIGURED') return 'Hosted mail isn’t available on this installation.'
  if (code(error) === 'BYO_NOT_CONFIGURED') return 'Sending through your own AWS account isn’t available on this installation.'
  if (code(error) === 'CONNECTION_EXISTS') return 'Another setup is already started. Reload to continue it.'
  return errorText(error)
}

// Each option is its name and the one fact that decides between them; the setup itself shows on the next step.
function ChooseSending({ onChoose, error }: { onChoose: (kind: ConnectionKind) => void; error: unknown }) {
  // Fixed copy, so the choice never re-wraps when a request lands; the exact steps are in Settings → Billing, under Daily limit.
  return <div className="onboarding onboarding--choice">
    <div className="onboarding-intro onboarding-intro--center onb-rise" style={rise(0)}>
      <h1 className="onboarding-title">Where should your email send from?</h1>
    </div>
    <div className="onboarding-options">
      <button type="button" className="onboarding-option onb-rise" style={rise(1)} data-analytics="onboarding/sending/hosted" onClick={() => onChoose('shared')}>
        <span className="onboarding-option-icon" aria-hidden="true"><Send size={18} /></span>
        <span className="onboarding-option-title">Hosted mail</span>
        <span className="onboarding-option-value"><strong>Unlimited in good standing</strong><span className="onboarding-option-go">Continue<ArrowRight size={16} aria-hidden /></span></span>
      </button>
      <button type="button" className="onboarding-option onb-rise" style={rise(2)} data-analytics="onboarding/sending/byo" onClick={() => onChoose('byo')}>
        <span className="onboarding-option-icon onboarding-option-icon--aws" aria-hidden="true"><AwsLogo /></span>
        <span className="onboarding-option-title">Your AWS account</span>
        <span className="onboarding-option-value"><strong>You pay AWS directly</strong><span className="onboarding-option-go">Continue<ArrowRight size={16} aria-hidden /></span></span>
      </button>
    </div>
    {error ? <ChooseError error={error} /> : null}
  </div>
}

// Starting Hosted mail by itself failed: the reason, and the same request again.
function HostedError({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  return <div className="onboarding onboarding--narrow">
    <Alert tone="danger" title="Couldn’t set up sending">{connectionError(error)}{error instanceof ApiError && <span className="ui-error-reference">{error.reference}</span>}<div className="ui-error-state__retry"><Button onClick={onRetry}>Try again</Button></div></Alert>
  </div>
}

// Below the cards, so on a phone it is scrolled into view when a choice fails.
function ChooseError({ error }: { error: unknown }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => { ref.current?.scrollIntoView({ block: 'nearest' }) }, [error])
  return <div ref={ref}><Alert tone="danger">{connectionError(error)}{error instanceof ApiError && <span className="ui-error-reference">{error.reference}</span>}</Alert></div>
}

function verifyError(error: unknown, region: string) {
  switch (code(error)) {
    case 'AWS_ACCESS_DENIED': return `${productName} can’t use the role yet. Wait for the stack to show CREATE_COMPLETE in ${region}, then try again.`
    case 'EXTERNAL_ID_REQUIRED': return 'The role is missing this setup’s external ID. Delete the stack in AWS, then open the link again.'
    case 'AWS_ACCOUNT_IN_USE': return 'This AWS account is already connected to another workspace.'
    case 'AWS_ACCOUNT_MISMATCH': return 'This setup is tied to a different AWS account. Start over to use this one.'
    default: return errorText(error)
  }
}

// One line per state: the live status names what is happening; the buttons above and below are what to do about it.
const connectStates: { key: ConnectionState | 'creating'; title: string }[] = [
  { key: 'creating', title: 'Preparing your AWS link…' },
  { key: 'awaiting_role', title: waitingForStack },
  { key: 'provisioning', title: 'Creating sending resources…' },
  { key: 'ready', title: 'Connected' },
  { key: 'failed', title: 'Setup didn’t finish' },
]

// BYO step 2: one task. Open AWS, watch the live status, leave any time.
function ConnectAwsStep({ state, connection, onBack, onHosted }: { state: ConnectionState | 'creating'; connection: ProviderConnection | null; onBack: () => void; onHosted: () => void }) {
  const [trouble, setTrouble] = useState(false)
  const link = connection?.quickCreateUrl
  const connected = state === 'ready'
  const active = connectStates.find(item => item.key === state) ?? connectStates[0]
  return <div className="onboarding onboarding--narrow">
    <ConnectAwsHead link={link} connected={connected} onBack={onBack} onHosted={onHosted} />
    {/* Every status is laid out in one cell, so moving from Waiting to Connected never changes the height. */}
    <div className="onboarding-connect-status onb-rise" style={rise(2)} data-state={state}>
      <span className="onboarding-connect-mark" aria-hidden="true"><span className="onboarding-connect-dot" /><Check size={14} strokeWidth={3} /><X size={14} strokeWidth={3} /></span>
      <div className="onboarding-slot">
        {connectStates.map(item => <p key={item.key} data-active={item.key === state || undefined} aria-hidden={item.key !== state || undefined}><strong>{item.key === 'ready' && connection?.awsAccountId ? `Account ${connection.awsAccountId} connected` : item.title}</strong></p>)}
      </div>
      <span className="sr-only" role="status">{active.title}</span>
    </div>
    <div className="onboarding-trouble onb-rise" style={rise(3)} inert={connected}>
      <button type="button" className="onboarding-disclosure" aria-expanded={trouble} aria-controls="onboarding-aws-trouble" onClick={() => setTrouble(open => !open)}><ChevronRight size={14} aria-hidden />Stuck? Enter account ID</button>
      {trouble && !connected && <div id="onboarding-aws-trouble" className="onboarding-trouble-body"><VerifyAccount connection={connection} /></div>}
    </div>
  </div>
}

// Fallback until auto-verify is everywhere: verify the role by its AWS account ID.
function VerifyAccount({ connection }: { connection: ProviderConnection | null }) {
  const [account, setAccount] = useState('')
  const [accountError, setAccountError] = useState('')
  const verify = useConnectionMutation((id: string) => retrying(() => connectionApi.verify(id)))
  async function submit(event: FormEvent) {
    event.preventDefault()
    const id = account.replace(/[\s-]/g, '')
    if (!/^\d{12}$/.test(id)) { setAccountError('Enter the 12-digit AWS account ID.'); return }
    setAccountError('')
    try { await verify.mutateAsync(id) } catch { /* Shown inline. */ }
  }
  return <form className="onboarding-inline-form" data-analytics="onboarding/byo/verify" onSubmit={submit} noValidate>
    <div className="onboarding-field">
      <Field label="AWS account ID" htmlFor="onboarding-aws-account" error={accountError || (verify.error ? verifyError(verify.error, connection?.region ?? 'your region') : undefined)}>
        <Input id="onboarding-aws-account" inputMode="numeric" autoComplete="off" autoFocus value={account} onChange={event => setAccount(event.target.value)} placeholder="123456789012" maxLength={14} disabled={verify.isPending} />
      </Field>
    </div>
    <Button type="submit" loading={verify.isPending} disabled={!connection} data-analytics="onboarding/byo/verify">Verify</Button>
  </form>
}

// BYO with verified domains already in SES: they're done; continue, or add another.
function ImportedDomains({ count, onContinue, onAddAnother, fallback }: { count: number; onContinue: (id: string) => void; onAddAnother: () => void; fallback: ReactNode }) {
  const domains = useApiQuery(['domains', 'onboarding-imported'], (api, signal) => api.domains.list({ page: 1, pageSize: 10, refresh: false }, signal))
  if (domains.isPending) return <BootLoader inline />
  const verified = (domains.data?.items ?? []).filter(domain => domain.status === 'verified')
  if (domains.error || verified.length === 0) return fallback
  const shown = Math.max(count, verified.length)
  return <div className="onboarding onboarding--narrow">
    <div className="onboarding-intro onb-rise" style={rise(0)}>
      <h1 className="onboarding-title">{shown === 1 ? 'Your domain is ready' : `Your ${shown} domains are ready`}</h1>
    </div>
    <ul className="onboarding-imported onb-rise" style={rise(1)}>
      {verified.map(domain => <li key={domain.id}><code>{domain.name}</code><LiveStatus state="verified" plain /></li>)}
    </ul>
    <div className="onboarding-connect-actions onb-rise" style={rise(2)}>
      <Button variant="primary" data-analytics="onboarding/domains/continue" onClick={() => onContinue(verified[0].id)}>Continue<ArrowRight size={16} aria-hidden /></Button>
      <Button variant="ghost" data-analytics="onboarding/domains/add-another" onClick={onAddAnother}>Add another domain</Button>
    </div>
  </div>
}

type AddDomainProps = { draft: string; onDraftChange: (value: string) => void; queued: boolean; onQueuedChange: (queued: boolean) => void; ready: boolean; onAdded: (id: string) => void; onFinish: () => void; onBack?: () => void }
// Before the connection is ready, a valid domain waits and is added as soon as it is.
function AddDomain({ draft, onDraftChange, queued, onQueuedChange, ready, onAdded, onFinish, onBack }: AddDomainProps) {
  const client = useQueryClient()
  const create = useApiMutation((api, name: string) => api.domains.create({ regionId: '', name }), undefined, true, invalidate.domains)
  const [invalid, setInvalid] = useState('')
  // A pasted URL or address still works: https://www.acme.com/pricing becomes acme.com.
  const value = normalizeDomain(draft)
  async function add() {
    if (!domainPattern.test(value)) { setInvalid(domainHint); return }
    setInvalid('')
    if (value !== draft) onDraftChange(value)
    if (!ready) { onQueuedChange(true); return }
    try {
      const domain = await create.mutateAsync(value)
      client.setQueryData(['nightmail', 'domain', domain.id], domain)
      onAdded(domain.id)
    } catch { /* Shown inline. */ }
  }
  useEffect(() => { if (ready && queued) { onQueuedChange(false); void add() } }, [ready, queued]) // eslint-disable-line react-hooks/exhaustive-deps
  // A domain queued while sending is set up keeps the button busy until it is added.
  return <div className="onboarding onboarding--narrow">
    <div className="onboarding-intro onb-rise" style={rise(0)}>
      {onBack && <Back onBack={onBack} />}
      <h1 className="onboarding-title">Add your domain</h1>
    </div>
    <form className="onboarding-inline-form onb-rise" style={rise(2)} data-analytics="onboarding/domain/add" onSubmit={event => { event.preventDefault(); void add() }} noValidate>
      <div className="onboarding-field">
        <Field label="Domain" htmlFor="onboarding-domain" error={invalid || (create.error ? <ErrorText error={create.error} /> : undefined)}>
          <Input id="onboarding-domain" autoFocus autoComplete="off" autoCapitalize="none" spellCheck={false} value={draft} onChange={event => { setInvalid(''); onDraftChange(event.target.value); onQueuedChange(false) }} placeholder="acme.com" disabled={create.isPending} />
        </Field>
      </div>
      <Button type="submit" variant="primary" loading={create.isPending || queued} data-analytics="onboarding/domain/add">Add domain<ArrowRight size={16} aria-hidden /></Button>
    </form>
    <div className="onb-rise onboarding-reserve" style={rise(3)} data-hidden={!ready || undefined} inert={!ready}><button type="button" className="onboarding-skip" disabled={create.isPending} data-analytics="onboarding/domain/skip" onClick={onFinish}>Skip for now</button></div>
  </div>
}

function DomainSetup({ domainId, onContinue, onMissing }: { domainId: string; onContinue: () => void; onMissing: () => void }) {
  const domain = useDomain(domainId)
  const verified = domain.data?.status === 'verified'
  const missing = domain.error instanceof ApiError && domain.error.status === 404
  useEffect(() => { if (missing) onMissing() }, [missing]) // eslint-disable-line react-hooks/exhaustive-deps
  // Verified: show it, then carry on to the agent setup.
  useEffect(() => { if (!verified) return; const timer = setTimeout(onContinue, 2500); return () => clearTimeout(timer) }, [verified]) // eslint-disable-line react-hooks/exhaustive-deps
  // Resolved before the records show, so the one-click button never lands above visible records.
  const dns = useDnsSetup(domain.data)
  if (domain.isPending || missing || (!domain.error && dns.pending)) return <BootLoader inline />
  if (domain.error) return <ErrorState error={domain.error} onRetry={() => void domain.refetch()} />
  const current = domain.data
  const issue = !verified && current.status === 'issue'
  // The title's status says where verification is; a verified domain runs Continue's timer down and moves on by itself.
  return <div className="onboarding onboarding--wide">
    <div className="onboarding-intro onb-rise" style={rise(0)}>
      <h1 className="onboarding-title onboarding-domain-title"><span>{current.name}</span><LiveStatus state={verified ? 'verified' : issue ? 'failed' : 'pending'} /></h1>
      {issue && <Alert tone="danger">Verification stopped. Fix the records below, then press Check now on the domain’s page.</Alert>}
      <span className="sr-only" role="status">{verified ? `${current.name} is verified. Continuing to the last step.` : ''}</span>
    </div>
    <div className="onb-rise" style={rise(1)}><DomainRecords domain={current} guided setup={dns.setup} /></div>
    <div className="onb-rise" style={rise(2)}><DnsWaitNote domain={current} /></div>
    <div className="onboarding-actions">
      <Button variant="primary" className="onboarding-continue" data-timer={verified || undefined} data-analytics="onboarding/verify/continue" onClick={onContinue}>Continue<ArrowRight size={16} aria-hidden /></Button>
    </div>
  </div>
}
