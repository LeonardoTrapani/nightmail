import { productName } from '../brand.js';

/**
 * What a built-in domain (builtin-domain.ts) may send, in words and numbers, without runtime imports so the dashboard
 * and the docs say the same as the API: refusals, GET /v1/domains/{id} limits, the agent prompt and the Docs guide.
 */
/** Recipient caps by NIGHTMAIL_BUILTIN_SEND_SCOPE (SEND_LIMITS.builtin). */
export const BUILTIN_CAPS = { anyone: { perDay: 100, perMinute: 10 }, members: { perDay: 10, perMinute: 3 } } as const;
export type BuiltinScope = keyof typeof BUILTIN_CAPS;
/** The request fields a send from a built-in domain can't use, in the order a refusal lists them. */
export const BUILTIN_UNSUPPORTED = ['from', 'replyTo', 'headers', 'attachments', 'template', 'scheduledAt', 'kind', 'campaign'] as const;
export type BuiltinUnsupported = typeof BUILTIN_UNSUPPORTED[number];
/** Each field's words in a refusal: "it uses custom headers and attachments". */
export const BUILTIN_UNSUPPORTED_WORDS: Record<BuiltinUnsupported, string> = { from: 'a subdomain of it as From', replyTo: 'a Reply-To elsewhere', headers: 'custom headers',
  attachments: 'attachments', template: 'a stored template', scheduledAt: 'scheduling', kind: 'kind: marketing', campaign: 'a campaign' };
const count = (n: number) => n.toLocaleString('en-US');
/** The limits in one sentence. */
export function builtinLimitsText(scope: BuiltinScope = 'anyone') {
  const caps = BUILTIN_CAPS[scope];
  if (scope === 'members') return `For now, built-in domains send only to your workspace members’ own sign-in addresses, up to ${count(caps.perDay)} a day (${count(caps.perMinute)} a minute), and only plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns. Add your own domain to email anyone and to use them.`;
  return `Built-in domains send plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns, up to ${count(caps.perDay)} recipients a day (${count(caps.perMinute)} a minute). Add your own domain to use them.`;
}
/** Where a domain of your own starts: a refusal's next step. */
export const ADD_OWN_DOMAIN = 'add your own domain: POST /v1/domains with {"name":"yourdomain.com"} (or Domains → Add domain in the dashboard), publish the DNS records it returns, then send from an address at it once it verifies';
/** The Docs guide (dashboard /docs/built-in-domain) and the API's /docs.md and /llms.txt. */
export const builtinDomainGuide = {
  id: 'built-in-domain',
  title: 'Send from the built-in domain',
  summary: 'Limits, allowed recipients and refusals on the Hosted starter domain.',
  text: `Every Hosted workspace starts with a subdomain such as acme-k7.nightmail.email (full reference: /docs/built-in-domain.md): Domains lists it as Built-in, and connection.builtinDomain in GET /v1/me and limits in GET /v1/domains/{id} describe it. It needs no DNS and sends at once. ${builtinLimitsText('members')} (limits.scope says who yours sends to.) `
    + 'A send to anyone else is refused with 422 BUILTIN_DOMAIN_RECIPIENT (not retryable), naming those recipients in error.details[0].notMembers with sendsTo ("workspaceMembers") and nextStep (createDomain, POST /v1/domains). A send from a subdomain of it, forwarding, or using any blocked field is refused once with 422 BUILTIN_DOMAIN_UNSUPPORTED naming each item in error.details[0].unsupported; past a cap it returns 429 BUILTIN_DOMAIN_LIMIT with resetAt. '
    + `It receives at every address (unmatched mail goes to hello@). Replies (POST /v1/inbound/threads/{threadId}/reply) follow the same rules and caps; where connection.builtinDomain.repliesToSenders is true, one reply may go to the authenticated, non-automated sender of the inbound message alone, within daily workspace, per-recipient and support allowances (never to another built-in domain or ${productName} platform domain except support); otherwise error.details[0].reply names the failed condition. Once a domain of the workspace’s own verifies (even if later lost), the built-in domain stops sending and keeps receiving; sends from it get 409 OWN_DOMAIN_VERIFIED with error.details[0].suggestedFrom and verifiedDomains. ${productName} may revoke one for abuse.`,
};

/**
 * The built-in domains' parent receives at its own name only these role addresses (RFC 2142 abuse@ and postmaster@, and
 * the DMARC and SMTP TLS reports its DNS asks for), and only for the platform workspace (NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE),
 * through a receiving host for the parent under that workspace's own built-in domain (scripts/builtin-domain.ts apex).
 * Its routes say which inbox each goes to. Mail to any other address at the parent is dropped when it arrives
 * (mailbox-receipts.ts). Null parent: off (built-in domains off, or no platform workspace).
 */
export const BUILTIN_APEX_LOCALS = ['abuse', 'postmaster', 'dmarc', 'tls-reports'] as const;
export const builtinApex = (config: { multiTenant: boolean; builtinDomain?: string; platformDomainWorkspace?: string }) => ({
  parent: config.multiTenant && config.builtinDomain && config.platformDomainWorkspace ? config.builtinDomain : null,
  workspace: config.multiTenant && config.builtinDomain ? config.platformDomainWorkspace ?? null : null,
  locals: [...BUILTIN_APEX_LOCALS] as string[],
});
