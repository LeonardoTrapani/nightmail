/**
 * Senders' paths and operations (routes.ts, migrations 620-625): sub-tenants inside a Hosted workspace. While
 * NIGHTMAIL_SENDERS is off (config.senders) each of their paths answers exactly what a path no route answers (app.ts), MCP
 * lists none of their operations (mcp/server.ts), the published reference leaves them out (flows/gate.ts
 * unreleasedOperations) and no send is judged by them (gate.ts sendThrough, send_admission), as flows are. No imports: the
 * route guards (core/access.ts) and flows/gate.ts read these.
 */
export const sendersRoute = (path: string) => /^\/v1\/senders(?:\/|$)/.test(path);
export const senderOperations = ['createSender', 'listSenders', 'getSender', 'updateSender'] as const;
