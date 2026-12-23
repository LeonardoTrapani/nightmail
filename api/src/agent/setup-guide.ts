import { apiKeyEnv, productName, publicOrigin, secretPrefixes } from '../brand.js'
/**
 * How a coding agent gets its own API key (src/agent/setup.ts): the setup token in a prompt a person copied, or a device
 * code a person approves. Shared by the dashboard's Docs guide (/docs/agent-setup) and the API's /docs.md and /llms.txt,
 * so it has no runtime imports and ships to browsers.
 */
export const agentSetupGuide = {
  id: 'agent-setup',
  title: 'Give a coding agent its own key',
  summary: 'Request a workspace API key via prompt token or device code.',
  text: `A coding agent gets its own lasting API key in two ways (full reference: /docs/agent-setup.md). Setup token (preferred): an owner or admin copies the agent prompt from onboarding, Docs or Connect your agent; it carries a one-time token (${secretPrefixes.agentSetup}…, 15 min) that the agent exchanges at POST /v1/agent/setup. Copying again replaces an unused token. An expired or replaced token returns 410 with a device code in error.details[0]. Device code (RFC 8628): POST /v1/agent/device returns device_code, user_code and verification_uri_complete. Show the link on its own line; the person opens ${productName}’s /connect page, signs in, checks the code, chooses the workspace and approves while the agent polls POST /v1/agent/device/token every interval seconds (default 5 s). 400 AUTHORIZATION_PENDING keeps waiting, SLOW_DOWN adds 5 s to interval (max 120 s), ACCESS_DENIED stops, and EXPIRED_TOKEN renews once in error.details[0]. Either flow issues one key named "<client_name>, set up <date>" with read, send and manage on all domains (emails, domains, inboxes, receiving, webhooks, audience and campaigns). It cannot create API keys, agent tokens, inbox connection keys, inbox keys or mail-client (IMAP/SMTP) passwords, and cannot reach members or billing. Shown once; store as ${apiKeyEnv}. Repeating a spent token or code returns 409 naming the existing key (error.details). A revoked key returns 401 KEY_REVOKED. Revoke under API keys.`,
  language: 'sh',
  code: `# With the setup token in the prompt:
curl -sS -X POST ${publicOrigin}/v1/agent/setup -H 'Content-Type: application/json' \\
  -d '{"token":"${secretPrefixes.agentSetup}…","client_name":"My agent"}'

# Without one: start the device flow and show the person verification_uri_complete and user_code ...
curl -sS -X POST ${publicOrigin}/v1/agent/device -H 'Content-Type: application/json' -d '{"client_name":"My agent"}'
# ... then poll every interval seconds until it returns the key.
curl -sS -X POST ${publicOrigin}/v1/agent/device/token -H 'Content-Type: application/json' \\
  -d '{"device_code":"${secretPrefixes.deviceCode}…"}'`,
};
