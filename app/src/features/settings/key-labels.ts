// Plain words for what a credential can do, shared by API keys, Create key, Settings → Account and the rules page.
import type { Agent, ApiKey, AppPasswordProtocol, ApprovalTie, MailPermission } from '../../data/types'
import { shortDateTimeZoned } from '../../lib/format'

// No serial comma, like the rest of the dashboard: "Read, reply and organize".
const list = new Intl.ListFormat('en-GB', { type: 'conjunction' })
const capitalize = (value: string) => value.replace(/^./, c => c.toUpperCase())

/**
 * Plain words for read/send/manage permission sets. Manage is only "Full access" for credentials that can also
 * administer keys, inbound and settings: unrestricted API keys and agents. Domain-restricted keys and agent tokens
 * can't, so they name the permissions instead.
 */
export function accessLabel(permissions: string[], admin: boolean) {
  if (permissions.includes('manage')) return admin ? 'Full access' : 'Read, send and manage'
  const known = permissions.filter(permission => permission === 'read' || permission === 'send')
  if (known.length === 1) return known[0] === 'send' ? 'Send only' : 'Read only'
  return capitalize(list.format(known.length ? known : permissions))
}
export const domainScope = (domains: string[]) => domains.length ? domains.join(', ') : 'All domains'
/** Whether a key signs in to SMTP with the username apikey (an SMTP login), as api/src/protocol/relay.ts sendOnlyKey
 *  decides: a workspace key that only sends, for any domains, and isn't a sender's; or a key for addresses that only
 *  sends from them. Whether it still works (revoked, expired) is its state. */
export const smtpLogin = (key: Pick<ApiKey, 'permissions' | 'senderId' | 'access'>) => key.access.type === 'workspace'
  ? !key.senderId && key.permissions.includes('send') && !key.permissions.some(p => p === 'read' || p === 'manage')
  : key.access.type === 'addresses' && key.access.mail.includes('send') && !key.access.mail.some(p => p !== 'send')
const mailWords: Record<MailPermission, string> = { create: 'create inboxes', read: 'read', send: 'reply', modify: 'organize' }
/** What a key limited to mail may do there: "Read", "Read and reply", "Read, reply and organize". */
export const mailLabel = (mail: MailPermission[]) => capitalize(list.format((['create', 'read', 'send', 'modify'] as const).filter(p => mail.includes(p)).map(p => mailWords[p])))
export const protocolLabel = (protocols: AppPasswordProtocol[]) => list.format((['imap', 'smtp'] as const).filter(p => protocols.includes(p)).map(p => p.toUpperCase()))
/** What an agent's sign-in was approved for. */
export const agentAccess = (permissions: string[]) => permissions.includes('manage') ? 'Full access' : permissions.includes('send') ? 'Read and send' : 'Read only'
/** A client that identifies itself with an OAuth metadata URL names its product, not that URL: the known ones by their
 *  product's name, any other `https://` client by its hostname. A client that names itself (or an opaque client ID) stays
 *  as it is. The full client ID stays in key details and on the connection's name. */
function clientName(raw: string) {
  if (!/^https:\/\//i.test(raw)) return raw
  let url: URL
  try { url = new URL(raw) } catch { return raw }
  const host = url.hostname.toLowerCase().replace(/^www\./, '')
  const known = (domain: string) => host === domain || host.endsWith(`.${domain}`)
  if (known('claude.ai')) return /claude-code/i.test(url.pathname) ? 'Claude Code' : 'Claude'
  if (known('opencode.ai')) return 'OpenCode'
  if (known('chatgpt.com') || known('openai.com')) return 'ChatGPT'
  if (known('cursor.com') || known('cursor.sh')) return 'Cursor'
  return host
}
/** A connected agent's client, and the label of its entry (`?profile=` on its MCP URL), so a personal and a work entry of
 *  one client are easy to tell apart. The label is display only. */
export const connectionTitle = (agent: Pick<Agent, 'name' | 'clientId' | 'profile'>) => `${clientName(agent.name || agent.clientId)}${agent.profile ? ` · ${agent.profile}` : ''}`

/** A key or webhook tied to MCP approvals: whether all of them are active, and until the earliest end. */
export function approvalLabel(tie: ApprovalTie) {
  if (tie.active) return `Active until ${shortDateTimeZoned(tie.endsAt)}`
  return Date.parse(tie.endsAt) <= Date.now() ? `Ended ${shortDateTimeZoned(tie.endsAt)}` : 'Inactive'
}
