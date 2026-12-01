import { useQuery } from '@tanstack/react-query'
import { DataTable, EmptyState, ErrorState, StatusBadge, type Column } from '../../components/ui'
import { operatorApi, type HealthMxHost, type OperatorHealth } from '../../data/operator'
import { ago, label, number, shortDateTime } from '../../lib/format'
import { HealthFacts, healthColumnDefs } from './skeletons'
import { columnDef } from '../../lib/columns'

// Operator → Health (and a self-hosted installation's Health page): is anything falling behind right now? It reads the
// rollup the minute tick wrote (api/src/operator/health/routes.ts) and asks again every half minute; nothing here measures anything.
// The alerts that are open come first, then every queue, job type, running campaign, route, error code and the
// database as last measured. IDs and counts only.
type Row = { id: string; area: string; what: string; now: string; detail: string; state: 'critical' | 'warning' | 'ok' }
const span = (seconds: number) => seconds < 90 ? `${Math.round(seconds)} s` : seconds < 5_400 ? `${Math.round(seconds / 60)} min` : `${Math.round(seconds / 360) / 10} h`
const took = (ms: number) => ms < 1_000 ? `${Math.round(ms)} ms` : span(ms / 1000)
const perSecond = (rate: number) => `${rate >= 10 ? Math.round(rate) : Math.round(rate * 10) / 10}/s`
const size = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(bytes < 10 * 1024 ** 3 ? 1 : 0)} GB`
const measuredAgo = (at: string) => { const text = ago(at); return !text || text === '0m' ? 'Just now' : `${text} ago` }
const errorKind = { code: 'Failed requests', sqlstate: 'Database', error: 'Log lines' } as const
// Budgets are counts, except the ones in bytes.
const amount = (name: string, value: number) => name.endsWith('_bytes') ? (value >= 1024 ** 3 ? size(value) : `${Math.round(value / 1024 ** 2)} MB`) : number(value)

// Our own inbound mail server: each host as it reports itself, as the load balancer sees it, its last minutes and its budgets.
// Its alerts are keyed by slot, so a host's rows take the tone of its own alerts.
function mxRows(host: HealthMxHost, open: Map<string, string>, state: (is: boolean, ...keys: string[]) => Row['state']): Row[] {
  const s = host.slot, mine = (...kinds: string[]) => [...open.keys()].filter(key => kinds.some(kind => key === `${kind}:${s}` || key.startsWith(`${kind}:${s}:`)))
  const self = mine('mx-host-unknown', 'mx-not-ready', 'mx-clock', 'mx-certificate'), traffic = mine('mx-illegal-5xx', 'mx-service-refusals', 'mx-reason-surge', 'mx-not-scanned', 'mx-staged-unconfirmed')
  const w = host.window, flight = host.inFlight
  return [
    { id: `mx:${s}:self`, area: 'Own MX', what: `Slot ${s}`, now: host.state === 'unknown' ? 'Unknown' : host.state === 'ready' ? 'Ready' : `Not ready${host.reasons.length ? `: ${host.reasons.join(', ')}` : ''}`,
      detail: [host.ageSeconds === null ? 'no usable record time' : `record ${span(host.ageSeconds)} ago`, host.uptimeSeconds !== null && `up ${span(host.uptimeSeconds)}`, host.clockErrorMs !== null && `clock uncertainty ±${number(Math.abs(host.clockErrorMs))} ms`,
        host.certDays !== null && `certificate ${host.certDays} d`, host.probe.state && `probe ${label(host.probe.state).toLowerCase()}${host.probe.ageSeconds !== null ? ` ${span(host.probe.ageSeconds)} ago` : ''}`,
        host.probe.ms !== null && `probe took ${took(host.probe.ms)}`, host.configVersion !== null && `config v${host.configVersion}`, host.configAgeSeconds !== null && `config ${span(host.configAgeSeconds)} old`].filter(Boolean).join(' · '), state: state(host.state !== 'ready' || self.length > 0, ...self) },
    { id: `mx:${s}:target`, area: 'Own MX', what: `Slot ${s} load balancer`, now: label(host.target.state),
      detail: [host.target.reason, host.target.ageSeconds === null ? 'no usable sample time' : `sampled ${span(host.target.ageSeconds)} ago`].filter(Boolean).join(' · '),
      state: host.target.state === 'healthy' ? 'ok' : 'warning' },
    ...(w ? [{ id: `mx:${s}:window`, area: 'Own MX', what: `Slot ${s} last 10 min`, now: `${number(w.sessions)} sessions, ${number(w.messages)} messages`,
      detail: [w.complete !== true && 'incomplete minute counts', `${number(w.deferred)} deferred`, w.illegal > 0 && `${number(w.illegal)} illegal 5xx`, w.notScanned === null ? 'scan counts unknown' : w.notScanned > 0 && `${number(w.notScanned)} checks undecided`, w.stagedUnconfirmed === null ? 'storage count unknown' : w.stagedUnconfirmed > 0 && `${number(w.stagedUnconfirmed)} stored unconfirmed`,
        w.top[0] && `mostly ${w.top[0].reply}`].filter(Boolean).join(' · '), state: state(w.complete !== true || traffic.length > 0, ...traffic) }] : []),
    ...(flight ? [{ id: `mx:${s}:budgets`, area: 'Own MX', what: `Slot ${s} budgets`, now: `${number(flight.sessions)} sessions, ${number(flight.data)} bodies, ${number(flight.checks)} checks, ${number(flight.commits)} commits in flight`,
      detail: host.budgets.filter(b => b.used !== null).map(b => `${label(b.name).toLowerCase()} ${amount(b.name, b.used!)}${b.limit !== null ? ` of ${amount(b.name, b.limit)}` : ''}`).join(' · '), state: 'ok' as const }] : []),
  ]
}
const mxLever: Record<string, string> = { drain: 'Drain requested', network: 'Network cap requested', domain: 'Domain deferral requested', claims: 'New own-MX claims paused' }

function rows(health: OperatorHealth): Row[] {
  const open = new Map(health.alerts.map(alert => [alert.key, alert.severity]))
  // A measured row is as severe as its alert: a queue behind is "Behind" in the alert's own tone.
  const state = (is: boolean, ...keys: string[]): Row['state'] => !is ? 'ok' : keys.some(key => open.get(key) === 'critical') ? 'critical' : 'warning'
  // A row whose only sign of trouble is an open alert about it (an error code, the database).
  const alerted = (...keys: string[]): Row['state'] => state(keys.some(key => open.has(key)), ...keys)
  const measured: Row[] = [
    // A wake queue holds hints to look at the jobs, not work: it is shown and never behind. The Jobs rows say what waits.
    ...health.queues.map(q => ({ id: `queue:${q.name}`, area: 'Queue', what: q.name, now: q.depth ? `${number(q.depth)} ${q.wake ? 'wake hints' : 'waiting'}` : 'Empty',
      detail: q.depth ? `oldest ${span(q.oldestSeconds)}${q.wake ? ' · not work waiting, see Jobs' : ''}` : '', state: state(q.behind, `queue-behind:${q.name}`) })),
    ...(health.jobs ?? []).map(job => ({ id: `jobs:${job.type}`, area: 'Jobs', what: job.type, now: job.pending ? `${number(job.pending)} due, oldest ${span(job.oldestSeconds)}` : 'None due',
      // What failed in the last hour is what the alert counts; what is kept (30 days) is history, shown and never alerted on.
      detail: [job.failedLastHour ? `${number(job.failedLastHour)} failed in the last hour` : '', job.failed ? `${number(job.failed)} failed in 30 days` : '', job.error].filter(Boolean).join(' · '), state: state(job.behind, `jobs-behind:${job.type}`, `jobs-failed:${job.type}`) })),
    ...(health.campaigns ?? []).map(c => ({ id: `campaign:${c.id}`, area: 'Campaign', what: c.id,
      now: c.waiting ? label(c.waiting.toLowerCase()) : c.state !== 'sending' ? label(c.state) : c.rate === null ? 'Sending' : `${perSecond(c.rate)}${c.account ? ` of ${perSecond(c.account)}` : ''}`,
      detail: [`${number(c.released)} of ${number(c.total)}`, c.etaSeconds !== null && `${span(c.etaSeconds)} left`, c.bounceRate !== null && c.settled ? `${(c.bounceRate * 100).toFixed(1)}% bounced` : false].filter(Boolean).join(' · '),
      state: state(c.behind, `campaign-slow:${c.id}`, `campaign-bounces:${c.id}`) })),
    ...(health.routes ?? []).map(route => ({ id: `route:${route.route}`, area: 'Route', what: route.route, now: `p95 ${took(route.p95Ms)}`,
      detail: [`${number(route.count)} in 15 min`, `slowest ${took(route.slowestMs)}`, route.errors > 0 && `${number(route.errors)} failed`].filter(Boolean).join(' · '), state: state(route.behind) })),
    ...(health.errors ?? []).map(error => ({ id: `error:${error.kind}:${error.code}`, area: 'Error', what: error.code, now: `${number(error.count)} in 15 min`, detail: errorKind[error.kind],
      state: error.kind === 'sqlstate' ? alerted(`database-errors:${error.code}`) : error.kind === 'error' ? alerted(`errors:${error.code}`, ...(error.code.startsWith('DISPATCHER_') ? ['dispatcher-failing'] : [])) : alerted('server-errors') })),
    ...(health.database ? [
      { id: 'database:transactions', area: 'Database', what: 'Transactions', now: health.database.longTransactions ? `${number(health.database.longTransactions)} open over a minute` : 'None open over a minute',
        detail: health.database.longTransactions ? `oldest ${span(health.database.oldestTransactionSeconds)}` : '', state: alerted('database-transaction') },
      { id: 'database:queries', area: 'Database', what: 'Queries', now: `${number(health.database.slowQueries)} over 30 s`, detail: `${number(health.database.lockWaits)} waiting on a lock`, state: alerted('database-slow-queries', 'database-lock-waits') },
    ] : []),
    // Own MX: each lever in force until its expiry, and each slot's last pull of their rules, a warning when stale.
    ...(health.mxControls?.levers ?? []).map(lever => ({ id: `mx-lever:${lever.id}`, area: 'Own MX', what: `${mxLever[lever.kind] ?? label(lever.kind)}${lever.slot ? ` ${lever.slot}` : ''}`,
      now: `Until ${shortDateTime(lever.expiresAt)} UTC`, detail: label(lever.code), state: 'warning' as const })),
    ...(health.mxControls === null ? [{ id: 'mx-unknown', area: 'Own MX', what: 'Slot status', now: 'Unknown', detail: 'Could not read the current rules', state: 'warning' as const }] : []),
    ...(health.mxControls?.slots ?? []).map(slot => ({ id: `mx-slot:${slot.slot}`, area: 'Own MX', what: `Slot ${slot.slot}`,
      now: slot.version === null ? 'No confirmed rules' : `Rules v${slot.version}${slot.version !== health.mxControls?.version ? ` of v${health.mxControls?.version}` : ''}`,
      detail: [slot.ageSeconds !== null ? `applied ${span(slot.ageSeconds)} ago` : 'apply time unknown', slot.reason && label(slot.reason),
        slot.stopping ? 'stopping' : slot.drained ? 'drained' : slot.stale ? 'readiness unknown' : slot.ready ? 'ready' : 'not ready'].filter(Boolean).join(' · '),
      state: state(slot.stale || !slot.ready || slot.stopping || slot.drained || !!slot.reason || slot.version !== health.mxControls?.version) })),
    // Dev only: names under the lab suffix are claimable by any workspace (NIGHTMAIL_DEV_CLAIM_SUFFIX).
    ...(health.devClaimSuffix ? [{ id: 'setting:devClaims', area: 'Setting', what: 'NIGHTMAIL_DEV_CLAIM_SUFFIX', now: 'On (dev only)', detail: `Any workspace may claim names under ${health.devClaimSuffix}`, state: 'ok' as const }] : []),
    ...(health.mx?.hosts ?? []).flatMap(host => mxRows(host, open, state)),
    // A setting that was set but not valid (OPTIONAL_FEATURE_DISABLED), or valid but not supported by this build yet
    // (RECEIVING_MX_IGNORED): the Worker treats that feature as off. Names only.
    ...(health.settings ?? []).map(item => ({ id: `setting:${item.feature}:${item.reason}`, area: 'Setting', what: item.settings.join(', '), now: item.reason === 'unsupported' ? 'Ignored: valid, but not supported by this build yet' : 'Turned off: not a valid value', detail: label(item.feature), state: 'warning' as const })),
  ]
  const order = { critical: 0, warning: 1, ok: 2 }
  return [
    // Critical first; within a severity the API's order, oldest first.
    ...health.alerts.map(alert => ({ id: `alert:${alert.key}`, area: 'Alert', what: alert.label, now: alert.words, detail: `since ${shortDateTime(alert.since)} UTC`, state: alert.severity })).sort((a, b) => order[a.state] - order[b.state]),
    ...measured.map((row, index) => ({ row, index })).sort((a, b) => order[a.row.state] - order[b.row.state] || a.index - b.index).map(item => item.row),
  ]
}
const columns: Column<Row>[] = [
  { ...columnDef(healthColumnDefs, 'area'), render: row => <span className="muted">{row.area}</span> },
  { ...columnDef(healthColumnDefs, 'what'), render: row => <span className={row.area === 'Alert' ? 'op-cell' : 'op-cell op-health-what'} title={row.what}>{row.what}</span> },
  { ...columnDef(healthColumnDefs, 'state'), render: row => row.state === 'ok' ? <span className="muted">OK</span> : <StatusBadge status={row.area === 'Alert' || row.area === 'Own MX' ? label(row.state) : 'Behind'} tone={row.state === 'critical' ? 'danger' : 'warning'} /> },
  { ...columnDef(healthColumnDefs, 'now'), render: row => <span className="op-cell" title={row.now}>{row.now}</span> },
  { ...columnDef(healthColumnDefs, 'detail'), render: row => row.detail ? <span className="op-cell muted" title={row.detail}>{row.detail}</span> : <span className="muted">—</span>, cardRender: row => row.detail || null },
]

export function HealthView() {
  const query = useQuery({ queryKey: ['operator', 'health'], queryFn: ({ signal }) => operatorApi.health(signal), staleTime: 10_000,
    refetchInterval: current => current.state.status === 'error' ? false : 30_000, refetchIntervalInBackground: false })
  const health = query.data, d = health?.database
  if (query.isError && !health) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />
  return <>
    <HealthFacts values={health ? {
      Measured: health.generatedAt ? <span className={health.stale ? 'op-health-stale' : undefined}>{measuredAgo(health.generatedAt)}</span> : <span className="op-health-stale">Never</span>,
      'Open alerts': number(health.alerts.length),
      'Feedback lag': health.feedbackLagSeconds === null ? '—' : span(health.feedbackLagSeconds),
      'Jobs due': health.jobs ? number(health.jobs.reduce((sum, job) => sum + job.pending, 0)) : '—',
      Connections: d ? `${number(d.connections)} of ${number(d.maxConnections)}` : '—',
      Database: d ? `${size(d.sizeBytes)}${d.diskBytes ? ` of ${size(d.diskBytes)}` : ''}` : '—',
    } : undefined} />
    {query.isError && health && <ErrorState error={query.error} onRetry={() => void query.refetch()} />}
    <DataTable loading={query.isPending} skeletonRows={8} rows={health ? rows(query.isError && health.mxControls !== undefined ? { ...health, mxControls: null } : health) : []} rowKey={row => row.id} columns={columns}
      empty={<EmptyState title={health?.generatedAt ? 'Nothing to show' : 'Nothing measured yet'} description={health?.generatedAt ? undefined : 'The first figures arrive within a minute of the job runner starting.'} />} />
  </>
}
