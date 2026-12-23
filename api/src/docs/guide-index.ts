// Zero-dependency catalog of public documentation guides (/docs/<id>), shared by the API's /docs.md and /llms.txt
// indexes (openapi-docs.ts) and the dashboard build (app/src/features/docs/guide-names.ts, app/site-pages.ts).
// Titles stay stable for route cards and navigation; every entry's `markdown` file is emitted as /docs/<id>.md.
export interface GuideMeta {
  id: string;
  title: string;
  summary: string;
  /** Path relative to the repository root, emitted as /docs/<id>.md by app/site-pages.ts. */
  markdown: `docs/${string}.md`;
}

export const GUIDE_INDEX: readonly GuideMeta[] = [
  { id: 'receiving', title: 'Receiving', summary: 'Addresses, routes, rules and endpoints for incoming mail.', markdown: 'docs/receiving.md' },
  { id: 'rules', title: 'Rules and AI decisions', summary: 'Post, forward, junk and label mail with scripts or AI decisions.', markdown: 'docs/rules.md' },
  { id: 'topics', title: 'Topics and unsubscribes', summary: 'Let recipients opt out of one marketing topic and keep the rest.', markdown: 'docs/topics.md' },
  { id: 'endpoints', title: 'Endpoints and routes', summary: 'Slack, Discord, webhook and forward targets; routes vs rules.', markdown: 'docs/endpoints.md' },
  { id: 'inboxes', title: 'Agent inboxes', summary: 'Expiring, sandbox or persistent addresses for agents and tests.', markdown: 'docs/inboxes.md' },
  { id: 'mcp', title: 'Connect an agent (MCP)', summary: 'Hosted MCP server for OpenCode, Claude Code, Codex, Cursor and ChatGPT.', markdown: 'docs/mcp.md' },
  { id: 'keys', title: 'Keys and tokens', summary: 'API keys, SMTP logins, agent tokens and app passwords.', markdown: 'docs/keys.md' },
  { id: 'agent-setup', title: 'Give a coding agent its own key', summary: 'Request a workspace API key via prompt token or device code.', markdown: 'docs/agent-setup.md' },
  { id: 'built-in-domain', title: 'Send from the built-in domain', summary: 'Limits, allowed recipients and refusals on the Hosted starter domain.', markdown: 'docs/built-in-domain.md' },
  { id: 'webhook-signatures', title: 'Verify webhook signatures', summary: 'Standard Webhooks headers, signing secret and verification example.', markdown: 'docs/webhook-signatures.md' },
  { id: 'email-events', title: 'Email events and suppressions', summary: 'Webhook event payloads, send matching and automatic suppressions.', markdown: 'docs/email-events.md' },
  { id: 'migrate-from-inbound', title: 'Migrate from inbound.new', summary: 'Move domains, addresses, webhooks, forwards and IMAP mail without downtime.', markdown: 'docs/migrate-from-inbound.md' },
];
