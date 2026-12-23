import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Button, Checkbox, Dialog, MutationError, useToast } from '../../components/ui'
import { useApi, useWorkspaceAccess } from '../../data/context'
import type { SenderScore, SenderStanding } from '../../data/types'
import { shortDateTimeZoned } from '../../lib/format'
import { releaseLabel, standingDid, standingFallback, standingTitle, standingTone, stepAtLeast, type RaisedStep } from '../../lib/standing'
import { productName } from '../../../../api/src/brand'
import { resourceOf } from '../../data/invalidation'

// Overview's standing card, from Warn up: what happened (each reason, with its numbers), what Nightmail did, and the fix
// checklist. Owners and admins release a restrict or a bounce-only pause here once the API offers it; members read it.
export function StandingCard({ report }: { report: SenderScore }) {
  const { canAdminister } = useWorkspaceAccess()
  const [releasing, setReleasing] = useState(false)
  const standing = report.standing
  if (!standing || !stepAtLeast(standing.step, 'warn')) return null
  const step = standing.step as RaisedStep, offer = standing.selfService
  // From Restrict up the banner above every page says what happened (the first reason) and what was done: the card
  // adds only what the banner doesn't, then how to fix it.
  const bannered = step !== 'warn'
  const reasons = bannered ? standing.reasons.slice(1) : standing.reasons
  const did = bannered ? didExtra(standing).trim() : `${standingDid[step]}${didExtra(standing)}`
  return <section id="standing" className={`standing-card ui-tone--${standingTone(step)}`} aria-labelledby="standing-title" data-step={step}>
    <div className="standing-card__head"><span className="standing-card__dot" aria-hidden="true" /><h2 id="standing-title">{standingTitle[step]}</h2></div>
    {(reasons.length > 0 || !bannered) && <div className="standing-card__part"><h3>{bannered ? 'Also' : 'What happened'}</h3>
      {reasons.length ? <ul>{reasons.map(reason => <li key={reason.code}>{reason.message}</li>)}</ul> : <p>{standingFallback[step]}</p>}
    </div>}
    {did && <div className="standing-card__part"><h3>What {productName} did</h3><p>{did}</p></div>}
    <div className="standing-card__part"><h3>How to fix it</h3>
      <ol className="standing-checklist">
        <li>Remove contacts that bounced or complained. <Link to="/audience">Audience</Link></li>
        <li>Mail only subscribed contacts; stop mailing bought or old lists.</li>
        {step === 'warn' && <li>This clears by itself after 24 hours under 80% of the line.</li>}
      </ol>
    </div>
    {/* The release is for owners and admins; members see why it isn't open yet, and nothing once it is. */}
    {(step !== 'warn' || offer.available) && !(offer.available && offer.action && !canAdminister) && <div className="standing-card__action">
      {offer.available && offer.action ? <Button variant="primary" onClick={() => setReleasing(true)}>{releaseLabel[offer.action]}</Button>
        : <p className="muted">{offer.reason ?? 'This needs a review.'}{offer.availableAt ? ` Available from ${shortDateTimeZoned(offer.availableAt)}.` : ''}</p>}
    </div>}
    <Link className="standing-card__docs" to="/docs#sending-limits">How limits work</Link>
    {offer.action && canAdminister && <ReleaseDialog open={releasing} onOpenChange={setReleasing} action={offer.action} />}
  </section>
}
function didExtra(standing: SenderStanding) {
  const parts = []
  if (standing.marketingRelease) parts.push(`Marketing is released at ${standing.marketingRelease.percent}% of its allowance until ${shortDateTimeZoned(standing.marketingRelease.until)}.`)
  if (standing.strikes > 0 && standing.step === 'pause') parts.push(`${standing.strikes === 1 ? 'This is the first pause' : `This is pause ${standing.strikes}`} in 90 days.`)
  return parts.length ? ` ${parts.join(' ')}` : ''
}

const releaseCopy = {
  release_marketing: { title: 'Release marketing?', description: 'Marketing resumes at 50% for 48 hours, once per 14 days.', done: 'Marketing released' },
  resume_sending: { title: 'Resume sending?', description: 'Sending resumes at 50% for 48 hours (marketing after 24), once per 30 days.', done: 'Sending resumed' },
} as const
// Both checklist items are required; the API re-checks the last 24 hours before it releases anything.
function ReleaseDialog({ open, onOpenChange, action }: { open: boolean; onOpenChange: (open: boolean) => void; action: keyof typeof releaseCopy }) {
  const api = useApi(), client = useQueryClient(), toast = useToast()
  const [removed, setRemoved] = useState(false), [confirmed, setConfirmed] = useState(false)
  const release = useMutation({
    mutationFn: () => api.senderScore.release({ checklist: { bouncedRemoved: true, listSourceConfirmed: true } }),
    onSuccess: report => {
      // The response is the new score and standing: show it now, then reread the session's summary (the banner).
      client.setQueryData(['nightmail', 'sender-score'], report)
      void client.invalidateQueries({ queryKey: ['identity'] })
      void client.invalidateQueries({ predicate: query => query.queryKey[0] === 'nightmail' && ['sending-limit', 'campaigns'].includes(resourceOf(query.queryKey)) })
      toast(releaseCopy[action].done, 'success')
      onOpenChange(false)
    },
  })
  const { reset } = release
  useEffect(() => { if (open) { setRemoved(false); setConfirmed(false); reset() } }, [open, reset])
  const copy = releaseCopy[action]
  return <Dialog open={open} onOpenChange={next => { if (!release.isPending) onOpenChange(next) }} title={copy.title} description={copy.description}
    footer={<><Button disabled={release.isPending} onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" disabled={!removed || !confirmed} loading={release.isPending} onClick={() => release.mutate()}>{releaseLabel[action]}</Button></>}>
    <div className="standing-release">
      <Checkbox checked={removed} onCheckedChange={setRemoved} label="Contacts that bounced or complained are removed." />
      <Checkbox checked={confirmed} onCheckedChange={setConfirmed} label="Every contact subscribed; no bought or old lists." />
      <MutationError error={release.error} />
    </div>
  </Dialog>
}
