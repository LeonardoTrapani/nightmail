import { type CSSProperties } from 'react'
import { Link } from 'react-router'
import { ArrowUpRight } from 'lucide-react'
import { useApiDef, useWorkspaceAccess } from '../../data/context'
import { queries } from '../../data/queries'
import type { Domain, SenderScore } from '../../data/types'
import { number, shortDateTime } from '../../lib/format'
import { openScoreAbout } from '../../lib/score-about'
import { standingTitle, standingTone, stepAtLeast, type RaisedStep } from '../../lib/standing'
import { useTween } from '../../components/motion'
import { ScoreAbout, scoreMove, scoreTone, untilGraded } from './about'
import { productName } from '../../../../api/src/brand'
export { factorFormats } from './about'
import './score.css'
export { StandingCard } from './standing'

// The sender score, from GET /v1/sender-score: one 64px card on every page (the sidebar's; Overview shows it too where
// the sidebar isn't on screen), which keeps one height in every state, so nothing shifts when it loads. It opens the
// explainer (./about.tsx): the breakdown, the trend, the limit the score sets and how it is graded.
export function useSenderScore() { return useApiDef(queries.senderScore(), { interval: 60_000 }) }
const whole = (value: number) => Math.round(value)

export function SidebarScore() {
  const { data: report, isError } = useSenderScore()
  const shown = useTween(!report ? undefined : report.state === 'graded' ? report.score ?? 0 : 0)
  // A failed read keeps the card with a dash, instead of an empty box; the explainer it opens has the error and Retry.
  if (!report && isError) return <button type="button" onClick={() => openScoreAbout()} className="score-card" aria-label="Sender score unavailable. About the sender score"><span className="score-card__head"><span className="score-card__label">Sender score</span></span><span className="score-card__row"><span className="score-card__figure"><b>—</b></span></span></button>
  if (!report) return <div className="score-card" data-loading aria-hidden="true" />
  const graded = report.state === 'graded'
  // From Warn up the dot takes the standing's tone and the card goes to Overview's standing card; otherwise the dot and the
  // grade take the score's health and the card opens the explainer.
  const raised = stepAtLeast(report.standing?.step, 'warn') ? report.standing!.step as RaisedStep : null
  // Before the first grade there is no score to show, never a 0 that reads as a bad grade: a sentence says when it comes,
  // and the bar fills with the evaluation's emails.
  const pending = graded ? null : untilGraded(report)
  const label = (graded ? `Sender score ${whole(report.score!)}, grade ${report.grade}.` : `Sender score. ${pending}`) + (raised ? ` ${standingTitle[raised]}` : ' About the sender score')
  const note = graded ? scoreMove(report, true) : null
  // The bar and the figure follow the tweened score as it moves; the tone is the final score's.
  const tone = graded ? scoreTone(report.score!) : 'neutral'
  const share = graded ? shown : Math.min(100, report.emails.firstEmails / Math.max(1, report.needed) * 100)
  const props = { className: 'score-card', 'data-scored': graded || undefined, style: { '--score': share } as CSSProperties, 'aria-label': label }
  const inner = <>
    <span className="score-card__head">
      <span className="score-card__label">Sender score</span>
      {(graded || raised) && <span className="score-card__status" aria-hidden="true">
        <span className={`score-card__dot ui-tone--${raised ? standingTone(raised) : tone}`} />
        {graded && <span className={`score-card__grade ui-tone--${tone}`}>{report.grade}</span>}
      </span>}
    </span>
    {graded ? <span className="score-card__row">
      <span className="score-card__figure"><b>{whole(shown)}</b></span>
      {note && <span className="score-card__note">{note}</span>}
    </span> : <span className="score-card__pending">{pending}</span>}
    <span className={`score-card__bar ui-tone--${tone}`} aria-hidden="true"><i /></span>
  </>
  return raised ? <Link to="/overview#standing" {...props}>{inner}</Link>
    : <button type="button" onClick={() => openScoreAbout()} {...props}>{inner}</button>
}
/** The explainer, mounted once by the shell: the same cached score as every other view of it. */
export function ScoreAboutHost() {
  const score = useSenderScore()
  return <ScoreAbout report={score.data} error={score.error} onRetry={() => void score.refetch()} />
}

// Overview's notes under the daily limit, each only while it applies: an adjustment of the limit itself, and a
// standing below Warn worth knowing (a notice, a marketing release). From Warn up the standing card says it.
export function limitNotes(report: SenderScore | undefined): { text: string; tone?: 'warning' }[] {
  const limit = report?.limit, standing = report?.standing
  const notes: { text: string; tone?: 'warning' }[] = []
  if (limit?.override) notes.push({ text: limit.override.expiresAt ? `Override until ${shortDateTime(limit.override.expiresAt)} UTC` : 'Override with no expiry' })
  if (limit?.restore) notes.push({ text: `${number(limit.restore.daily)} a day after a resume, until ${shortDateTime(limit.restore.until)} UTC` })
  if (limit?.strikeCapUntil) notes.push({ text: `Capped at 50% until ${shortDateTime(limit.strikeCapUntil)} UTC` })
  if (standing && !stepAtLeast(standing.step, 'warn')) {
    if (standing.step === 'notice') notes.push({ text: standing.reasons[0]?.message ?? `${productName} noticed a first problem.`, tone: 'warning' })
    if (standing.marketingRelease) notes.push({ text: `Marketing at ${standing.marketingRelease.percent}% until ${shortDateTime(standing.marketingRelease.until)} UTC` })
  }
  return notes
}

// The step worth most points, as a place to go: a measured factor's lost points in the re-weighted raw score.
function bestStep(report: SenderScore | undefined, domains: Domain[]) {
  if (report?.state !== 'graded') return null
  const measured = report.factors.filter(f => f.source === 'measured'), weight = measured.reduce((sum, f) => sum + f.weight, 0)
  const worst = [...measured].sort((a, b) => (b.weight - b.points!) - (a.weight - a.points!))[0]
  if (!worst || !weight) return null
  const gain = (worst.weight - worst.points!) / weight * 100
  if (gain < 1) return null
  const weak = domains.find(d => d.status === 'verified' && !(d.dmarc && ['quarantine', 'reject'].includes(d.dmarc.status))) ?? domains[0]
  const target = worst.key === 'auth' && weak ? { text: `Add DMARC to ${weak.name}`, to: `/domains/${weak.id}` }
    : worst.key === 'auth' ? { text: 'Authenticate your domains', to: '/domains' }
    // Logs opens filtered to what the step is about, so following it is one click.
    : worst.key === 'content' ? { text: 'Review rejected messages', to: '/logs?view=sent&status=rejected' }
    : worst.key === 'hygiene' ? { text: 'Clean suppressed addresses from lists', to: '/audience' }
    : { text: `Review ${worst.label.toLowerCase()} in Logs`, to: worst.key === 'complaints' ? '/logs?view=sent&status=complained' : worst.key === 'bounces' ? '/logs?view=sent&status=bounced' : '/logs?view=sent&stream=marketing' }
  return { key: 'score', ...target }
}
export type NextItem = { key: string; text: string; to: string }
// Domains, webhooks and invitations come from Overview's one setup read, shared with the setup steps. Once a domain
// receives, the receiving domains' address counts say whether the first address is still to make.
export function useNextSteps(report: SenderScore | undefined): { items: NextItem[]; ready: boolean } {
  const { canAdminister } = useWorkspaceAccess()
  const setup = useApiDef(queries.overviewSetup(), { enabled: canAdminister })
  const list = setup.data?.domains ?? []
  const receiving = list.find(d => d.receiving === 'verified')
  const inbound = useApiDef(queries.inboundDomains(), { enabled: canAdminister && !!receiving })
  if (!canAdminister) return { items: [], ready: true }
  const ready = !setup.isPending && !(receiving && inbound.isPending && !inbound.error)
  const items: NextItem[] = []
  const step = bestStep(report, list); if (step) items.push(step)
  const candidate = list.find(d => d.status === 'verified')
  if (candidate && !receiving) items.push({ key: 'receive', text: `Receive replies on ${candidate.name}`, to: `/domains/${candidate.id}` })
  else if (receiving && inbound.data && !inbound.data.some(domain => domain.addressCount > 0)) items.push({ key: 'address', text: `Create an address on ${(inbound.data.find(domain => domain.status === 'active') ?? receiving).name}`, to: '/receiving' })
  if (!setup.data?.progress?.agent) items.push({ key: 'agent', text: 'Connect your agent', to: '/api-keys?connect=1' })
  if (setup.data?.webhooks?.total === 0) items.push({ key: 'webhook', text: 'Get bounce events by webhook', to: '/settings/webhooks/new' })
  const pending = setup.data?.invitations?.pending ?? 0
  if (pending) items.push({ key: 'invite', text: pending === 1 ? 'Share your pending invitation link' : `Share ${number(pending)} pending invitation links`, to: '/settings#members' })
  return { items: items.slice(0, 3), ready }
}
export function NextSteps({ items }: { items: NextItem[] }) {
  if (!items.length) return null
  return <nav className="next-steps" aria-label="Next"><ul>{items.map((item, i) => <li key={item.key} style={{ '--i': i } as CSSProperties}><Link to={item.to}><span>{item.text}</span><ArrowUpRight size={14} aria-hidden="true" /></Link></li>)}</ul></nav>
}
