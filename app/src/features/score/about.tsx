import { useEffect, useRef, type CSSProperties } from 'react'
import { Button, Dialog, Disclosure, ErrorState, Meter, MetricRow, SkeletonText, type Tone } from '../../components/ui'
import type { SenderScore, SenderScoreFactor } from '../../data/types'
import { closeScoreAbout, useScoreAbout } from '../../lib/score-about'
import { number } from '../../lib/format'
import { GOOD_STANDING, GRADE_BANDS } from '../../../../api/src/standing-model'
import { useSession } from '../../data/context'
import { sendsFromBuiltin } from '../settings/builtin-domain'
import { limitStory } from './limits'

const percent = (digits: number) => (value: number) => `${Number((value * 100).toFixed(digits))}%`
// Engagement is the marketing unsubscribe rate.
export const factorFormats: Record<SenderScoreFactor['key'], (value: number) => string> = { complaints: percent(2), content: percent(1), bounces: percent(1), hygiene: percent(1), auth: value => `${Math.round(value * 100)}%`, engagement: percent(2) }
/** A score's health, the whole score's or a part's, on the grades' lines: B and up good, C and D worth a look, F failing. */
export const scoreTone = (score: number): Tone => score >= gradeMin('B') ? 'success' : score >= gradeMin('D') ? 'warning' : 'danger'
function gradeMin(grade: string) { return GRADE_BANDS.find(band => band.grade === grade)!.min }
// The grades from F up, each with the score it starts at and the one the next starts at.
const scale = [...GRADE_BANDS].reverse().map((band, i, list) => ({ ...band, max: list[i + 1]?.min ?? 100 }))
const grades = `${GRADE_BANDS.map((band, i) => band.min ? `${band.grade} from ${band.min}` : `${band.grade} below ${GRADE_BANDS[i - 1].min}`).join(', ')}.`
// A time in the viewer's own time zone, with the day when it isn't today.
function clock(value: string) {
  const at = new Date(value), today = new Date().toDateString() === at.toDateString()
  return new Intl.DateTimeFormat('en-US', { ...(today ? {} : { month: 'short', day: 'numeric' }), hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(at)
}
/**
 * Before the first grade, one plain sentence: it comes after the evaluation's emails (the API's `needed`, never a number
 * of our own), how many are left, and once they are sent, when their delivery results will have set it.
 */
export function untilGraded(report: SenderScore, now = Date.now()) {
  const left = report.needed - report.emails.firstEmails
  if (left > 0) return `Your grade appears after ${number(report.needed)} emails. ${number(left)} to go.`
  if (!report.gradedBy || Date.parse(report.gradedBy) <= now) return 'Your grade appears within minutes, once results are in.'
  return `Your grade appears by ${clock(report.gradedBy)}, once results are in.`
}

/** The score's move over its history (up to 14 days), as "+3 in 14 days" ("+3 in 14d" short); null before a grade or its first day. */
export function scoreMove(report: SenderScore, short = false) {
  if (report.state !== 'graded' || !report.history.length) return null
  const moved = Math.round(report.score! - report.history[0].score)
  return `${moved > 0 ? '+' : moved < 0 ? '−' : '±'}${Math.abs(moved)} in 14${short ? 'd' : ' days'}`
}

/** The score on the grades' scale: one segment a grade, F to A+, each filled as far as the score has come through it. */
function GradeScale({ score, grade }: { score: number; grade: SenderScore['grade'] }) {
  return <div className={`score-about__scale ui-tone--${scoreTone(score)}`} role="meter" aria-label="Sender score on the grade scale" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(score)} aria-valuetext={`${Math.round(score)} of 100, grade ${grade}`}>
    {scale.map(band => <div key={band.grade} className="score-about__band" data-current={band.grade === grade || undefined}>
      <span className="score-about__band-track" style={{ '--share': `${Math.min(1, Math.max(0, (score - band.min) / (band.max - band.min))) * 100}%` } as CSSProperties}><i /></span>
      <span className="score-about__band-label" aria-hidden="true"><b>{band.grade}</b>{band.min}</span>
    </div>)}
  </div>
}

// What the sender score is and where each part stands: one dialog for the whole app, opened from the score card
// (lib/score-about.ts). The score out of 100 with its grade, what it is and (Hosted) the limit it sets come first, then
// the score on the grades' scale, then the six parts, one line each: its score as a meter coloured by its health, what
// was measured and its score out of 100. Then how it is graded, with what each part measures.
export function ScoreAbout({ report, error, onRetry }: { report: SenderScore | undefined; error: unknown; onRetry: () => void }) {
  const { open, focus } = useScoreAbout()
  const list = useRef<HTMLUListElement>(null)
  // Opened for one part: that part is in view and marked.
  useEffect(() => { if (open && focus) requestAnimationFrame(() => list.current?.querySelector(`[data-key="${focus}"]`)?.scrollIntoView({ block: 'nearest' })) }, [open, focus])
  const graded = report?.state === 'graded'
  const move = report && scoreMove(report)
  // Hosted: the limit now and what raises it, in the daily limit dialog's words (./limits.tsx). Sending from the built-in
  // domain, its cap is the one that applies (it is lower than the evaluation's). Its first sentence is the fact; the rest,
  // and what raises it, follow under the summary.
  const builtin = useSession()?.identity?.connection?.builtinDomain
  const story = report?.limit ? limitStory(report, sendsFromBuiltin(builtin) ? builtin : null) : null
  const [fact, ...rest] = story ? story.now.split(/(?<=\.) /) : []
  const limitLine = story && [...rest, story.next?.kind === 'raise' ? story.next.text : null].filter(Boolean).join(' ')
  const summary = graded ? `How well your mail lands, from ${number(report.emails.last30Days)} real emails in the last 30 days.${report.limit ? ' It sets your daily sending limit.' : ''}` : report ? untilGraded(report) : ''
  return <Dialog open={open} onOpenChange={next => { if (!next) closeScoreAbout() }} className="score-about" title="Sender score"
    footer={<><span className="ui-dialog__footer-start score-about__updated">{report && `Updates hourly · last ${clock(report.computedAt)}`}</span><Button variant="primary" onClick={closeScoreAbout}>Done</Button></>}>
    {!report ? error ? <ErrorState error={error} onRetry={onRetry} /> : <div className="score-about__hero"><SkeletonText width="60%" /></div> : <>
      <div className="score-about__hero">
        <div className="score-about__figure">
          <span className="score-about__number"><b>{graded ? Math.round(report.score!) : '—'}</b><span className="score-about__of">/100</span></span>
          {move && <span className="score-about__move">{move}</span>}
        </div>
        <div className="score-about__facts">
          {graded ? <span className={`score-about__grade ui-tone--${scoreTone(report.score!)}`}><i aria-hidden="true" /><span>Grade <strong>{report.grade}</strong></span><span className="score-about__to">{report.next ? `${Math.ceil(report.next.at - report.score!)} points to ${report.next.grade}` : 'Top grade'}</span></span>
            : <span className="score-about__grade ui-tone--neutral"><i aria-hidden="true" />Not graded yet</span>}
          {fact && <span className="score-about__fact">{fact.replace(/\.$/, '')}</span>}
        </div>
        <p className="score-about__summary">{summary}</p>
      </div>
      {limitLine && <p className="score-about__limit">{limitLine}</p>}
      {graded ? <GradeScale score={report.score!} grade={report.grade} />
        : <span className="score-about__progress" role="meter" aria-label="Real emails before the first grade" aria-valuemin={0} aria-valuemax={report.needed} aria-valuenow={report.emails.firstEmails} style={{ '--share': `${Math.min(100, report.emails.firstEmails / Math.max(1, report.needed) * 100)}%` } as CSSProperties}><i /></span>}
      <ul ref={list} className="score-about__factors" aria-label="The six parts">{report.factors.map(factor => { const measured = graded && factor.source === 'measured'; return <li key={factor.key} data-key={factor.key} data-focus={focus === factor.key || undefined}>
        <MetricRow label={factor.label}
          spark={measured ? <Meter value={factor.score!} max={100} tone={scoreTone(factor.score!)} label={`${factor.label}: ${Math.round(factor.score!)} of 100`} /> : <Meter value={0} />}
          value={measured ? factorFormats[factor.key](factor.value!) : <span className="score-about__none">{graded ? 'No data' : '—'}</span>}
          unit={<span className="score-about__part-score">{measured ? <>{Math.round(factor.score!)}<span className="score-about__out-of">/100</span></> : <span className="score-about__out-of">—</span>}</span>} />
      </li> })}</ul>
      <Disclosure className="score-about__section" title="How it’s graded">
        <dl className="score-about__bases">{report.factors.map(factor => <div key={factor.key}><dt>{factor.label}</dt><dd>{factor.basis}</dd></div>)}</dl>
        <ul>
          <li>Parts with no data are left out and the rest count more.</li>
          <li>Recent days count most (30-day half-life). It updates hourly.</li>
          <li>Your first {number(report.needed)} real emails set it once their results are in.{report.limit ? ` ${GOOD_STANDING} and up has no daily limit.` : ''}</li>
          <li>Counts every email you send except simulated sends. Mail only to <code>…@simulator.amazonses.com</code> uses your daily limit but not the score.</li>
          <li>{grades}</li>
        </ul>
      </Disclosure>
    </>}
  </Dialog>
}
