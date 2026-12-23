/**
 * How to check that a webhook delivery came from Nightmail, in words and as code. Shared by the dashboard's Docs guide
 * (/docs/webhook-signatures) and the API's /docs.md and /llms.txt, so it has no runtime imports and ships to browsers.
 */
export const webhookSignatureGuide = {
  id: 'webhook-signatures',
  title: 'Verify webhook signatures',
  summary: 'Standard Webhooks headers, signing secret and verification example.',
  text: 'Every webhook delivery (email events and inbound webhooks alike) carries Webhook-Id, Webhook-Timestamp (Unix seconds) and Webhook-Signature headers in the Standard Webhooks format (full reference: /docs/webhook-signatures.md). Compute HMAC-SHA256 over "{Webhook-Id}.{Webhook-Timestamp}.{raw body}" with the 32 base64-decoded bytes after whsec_, and compare in constant time to each v1, signature in Webhook-Signature. Reject non-numeric timestamps or timestamps more than five minutes from now, and deduplicate on Webhook-Id. Retryable failures (408, 429, 5xx or network error) back off from 15 s to 12 h (±25% jitter, honoring Retry-After): 10 attempts for email events; inbound defaults to 10 (nightmail) or 4 (inbound). Email-event secrets can be revealed (revealWebhookSecret) or rotated (rotateWebhookSecret); inbound secrets are shown once and rotate-only (rotateInboundWebhookSecret). MCP approvals cannot reveal secrets and rotate only inbound webhooks they created; temporary agent tokens can do neither. Every reveal and rotation is audited.',
  language: 'js',
  code: `import { createHmac, timingSafeEqual } from 'node:crypto'

export function verifyNightmailWebhook(secret, headers, body) {
  const id = headers['webhook-id'], ts = headers['webhook-timestamp']
  if (!id || !ts || !/^\d+$/.test(ts) || !secret.startsWith('whsec_')) return false
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false
  const key = Buffer.from(secret.slice('whsec_'.length), 'base64')
  if (key.length !== 32) return false
  const expected = createHmac('sha256', key).update(\`\${id}.\${ts}.\${body}\`).digest()
  return String(headers['webhook-signature'] ?? '').split(/\s+/).some(part => {
    const [version, signature = ''] = part.split(',')
    const given = Buffer.from(signature, 'base64')
    return version === 'v1' && given.length === expected.length && timingSafeEqual(given, expected)
  })
}`,
};
