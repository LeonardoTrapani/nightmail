import { useLocation } from 'react-router'
import { OctagonAlert, TriangleAlert } from 'lucide-react'
import { useApiDef, useSession } from '../data/context'
import { queries } from '../data/queries'
import { standingDid, standingFallback, standingTone } from '../lib/standing'
import { Banner, ButtonLink, Skeleton } from './ui'

// Restrict and pause put a banner on every dashboard page. The step comes with the session (GET /v1/me), so the banner
// is in place on the shell's first paint; what happened (the first reason, from GET /v1/sender-score) fills a line
// whose height is already reserved, so nothing below it moves when it arrives.
export function StandingBanner() {
  const identity = useSession()?.identity
  const step = identity?.multiTenant ? identity.connection?.standing?.step : undefined
  const shown = step === 'restrict' || step === 'pause'
  const score = useApiDef(queries.senderScore(), { enabled: shown })
  const { pathname } = useLocation()
  if (!shown) return null
  const reason = score.data?.standing?.reasons[0]?.message
  const what = score.data ? reason ?? standingFallback[step] : score.isError ? standingFallback[step] : null
  // On Overview the hash change scrolls to the card; elsewhere the link opens Overview there.
  return <Banner tone={standingTone(step)} icon={step === 'pause' ? OctagonAlert : TriangleAlert} role={step === 'pause' ? 'alert' : 'status'} data-step={step}
    title={what ?? <Skeleton width="62%" height={12} />} fullTitle={what ?? undefined} body={standingDid[step]}
    action={<ButtonLink size="sm" to="/overview#standing" replace={pathname === '/overview'}>Fix checklist</ButtonLink>} />
}
