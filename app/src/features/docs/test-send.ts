import { useGuardedMutation } from '../../lib/single-flight'
import { request } from '../../data/live'
import type { Domain } from '../../data/types'

// Sends a first email from hello@<domain> to the signed-in user's own address. The server picks the
// recipient and content (POST /v1/domains/{id}/test-send); the dashboard only names the domain.
// Apart from first-send.tsx so Overview's first-run strip (loaded with the route skeletons) carries none of the docs.
/** The test send itself, for TestSend and Overview's first-send card. `domain` may still be loading. `ms` is the send's
 *  round trip through the API, measured in this browser. */
export function useTestSend(domain: Pick<Domain, 'id'> | null | undefined, onSent?: (id: string, ms: number) => void) {
  return useGuardedMutation({ target: domain?.id ?? '', mutationFn: async () => {
    const started = performance.now()
    const sent = await request<{ id: string; status: string; simulated?: boolean }>(`/v1/domains/${encodeURIComponent(domain!.id)}/test-send`, { method: 'POST', idempotencyKey: crypto.randomUUID() })
    return { ...sent, ms: performance.now() - started }
  }, onSuccess: data => onSent?.(data.id, data.ms) })
}
