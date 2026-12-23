import { useEffect, useRef } from 'react'
import { useLocation } from 'react-router'
import { useApiQuery, useSession } from '../data/context'
import { request } from '../data/live'
import { relativeTime } from '../lib/format'
import { ButtonLink } from './ui'

type Waiting = { data: { userCode: string; clientName: string | null; createdAt: string; expiresAt: string; promptCopiedAt: string }[] }

const ACTIVE_INTERVAL = 15_000
const IDLE_INTERVAL = 300_000
const FOCUS_REFETCH_DEBOUNCE = 2_000

const minutesLeft = (at: string) => Math.max(1, Math.round((Date.parse(at) - Date.now()) / 60_000))

/**
 * An agent waiting for this person's approval (api/src/agent/setup.ts GET /v1/agent/device/waiting): one that held a
 * setup token they copied here, spent by the time it was used, and asked with a device code instead. Production agents
 * waited out their fifteen minutes while the person, in the dashboard, never saw the link the agent showed somewhere
 * else. Over the page, never in its flow, so nothing moves when it appears; one button opens /connect, where approving
 * is as it always is. Owners and admins only, who can approve.
 */
export function AgentWaiting({ connectOpen = false }: { connectOpen?: boolean } = {}) {
  const identity = useSession()?.identity
  const { pathname } = useLocation()
  const admin = identity?.role === 'owner' || identity?.role === 'admin'
  const enabled = admin && pathname !== '/connect'
  const setupActive = connectOpen || pathname === '/docs/agent-setup' || pathname === '/onboarding'
  // useApiQuery already pauses polling while document.hidden (refetchIntervalInBackground: false); keep idle polling
  // slow and poll every 15s only while setup is active or an agent is waiting, plus refetch on window focus.
  const waiting = useApiQuery(['agent-device-waiting', identity?.workspaceId ?? ''], (_api, signal) => request<Waiting>('/v1/agent/device/waiting', { signal }),
    { enabled, interval: data => setupActive || (data?.data.length ?? 0) > 0 ? ACTIVE_INTERVAL : IDLE_INTERVAL })
  const live = useRef({ refetch: waiting.refetch, isFetching: waiting.isFetching, dataUpdatedAt: waiting.dataUpdatedAt })
  live.current = { refetch: waiting.refetch, isFetching: waiting.isFetching, dataUpdatedAt: waiting.dataUpdatedAt }
  useEffect(() => {
    if (!enabled) return
    const check = () => {
      if (document.hidden || live.current.isFetching || !live.current.dataUpdatedAt) return
      if (Date.now() - live.current.dataUpdatedAt < FOCUS_REFETCH_DEBOUNCE) return
      void live.current.refetch()
    }
    window.addEventListener('focus', check)
    document.addEventListener('visibilitychange', check)
    return () => {
      window.removeEventListener('focus', check)
      document.removeEventListener('visibilitychange', check)
    }
  }, [enabled])
  const agent = waiting.data?.data[0]
  if (!enabled || !agent || Date.parse(agent.expiresAt) <= Date.now()) return null
  return <aside className="agent-waiting" aria-label="Agent waiting for approval">
    <div className="agent-waiting__text" role="status">
      {/* When they copied that prompt: a request long after their last copy, or with no agent started, looks wrong. */}
      <p className="agent-waiting__what">An agent with the prompt you copied {relativeTime(agent.promptCopiedAt)} is waiting for your approval</p>
      {/* Its name is its own claim, never checked: said as such, after the code to compare with the agent's. */}
      <p className="agent-waiting__when">Code {agent.userCode} · {minutesLeft(agent.expiresAt)} min left{agent.clientName ? <> · calls itself <bdi>{agent.clientName}</bdi></> : null}</p>
    </div>
    <ButtonLink variant="primary" size="sm" className="agent-waiting__review" to={`/connect?code=${agent.userCode}`} data-analytics="agent-waiting/review">Review</ButtonLink>
  </aside>
}
