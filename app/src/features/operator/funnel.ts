// No imports: the acceptance suite loads this on its own. The shapes are data/operator.ts's.
type Count = { n: number; atLeast: boolean }
type Funnel = { visitors?: { visited: Count; clickedSignIn: Count; signedUp: number; since: string | null } | null } & { [step in 'signedUp' | 'domainAdded' | 'domainVerified' | 'builtinReady' | 'keyCreated' | 'firstSend']?: number }

// What a step of Glass's funnel shows: its count, its share (of the visitors for a way in, of the sign-ups for what
// they did) and since
// when, or null for a figure that isn't there ("—"): no hour of the period rolled up yet, or an API whose answer has no
// such period (a rollback; an earlier build's funnel was flat).
export type FunnelStep = { count: Count; share: number | null; since: string | null }
export function funnelStep(funnel: Funnel | undefined, key: string): FunnelStep | null {
  const visitor = key === 'visited' || key === 'clickedSignIn', v = funnel?.visitors
  if (!visitor) {
    const n = funnel?.[key as 'signedUp'], whole = funnel?.signedUp
    if (typeof n !== 'number' || typeof whole !== 'number') return null
    return { count: { n, atLeast: false }, share: key === 'signedUp' ? signedUpShare(v) : whole ? n / whole : null, since: null }
  }
  if (!v) return null
  // No share of a lower bound, nor of fewer visitors than pressed the button (a view before midnight and the press after
  // it, a view that never arrived): it would not be true, whatever it was rounded to.
  const { visited, clickedSignIn: clicked } = v, sound = visited.n > 0 && !visited.atLeast && !clicked.atLeast && clicked.n <= visited.n
  return { count: v[key], share: key === 'visited' || !sound ? null : clicked.n / visited.n, since: v.since }
}
// Of the visitors of the same hours (the count itself is live), and only where those are the period's: not with days of it
// before analytics, no hour yet, a lower bound, or more sign-ups than visitors.
function signedUpShare(v: Funnel['visitors']) {
  if (!v || v.since || v.visited.atLeast) return null
  return v.visited.n > 0 && v.signedUp <= v.visited.n ? v.signedUp / v.visited.n : null
}
/** Today's visitors, as the Visitors group shows them: none counted yet is no figure there either. */
export const visitorsToday = (g: { signups: { funnel: { today?: Funnel } }; visitors: { visitors: Count } }): Count | null => {
  const today = g.signups.funnel.today
  return today && !today.visitors ? null : g.visitors.visitors
}
