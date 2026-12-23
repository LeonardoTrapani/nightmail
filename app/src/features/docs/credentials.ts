// Every Nightmail credential, in one line each.
export const credentials: { name: string; line: string; where: string }[] = [
  { name: 'API key', line: 'Workspace, send-only, addresses, or one inbox.', where: 'API keys → Create key' },
  { name: 'Agent token', line: 'MCP sign-in and 30 s–24 h script tokens.', where: 'Connect your agent' },
  { name: 'SMTP login', line: 'Send-only API key (all domains, chosen domains or addresses).', where: 'SMTP & IMAP → Outbound SMTP' },
  { name: 'App password', line: 'IMAP/SMTP for a permanent address or persistent inbox.', where: 'SMTP & IMAP → Inbox IMAP & SMTP' },
]
