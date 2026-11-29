/**
 * The paths that belong to flows. While NIGHTMAIL_FLOWS is off (config.flows) each answers exactly what a path no route
 * answers (app.ts), MCP lists none of their operations (mcp/server.ts) and route advice never names one.
 */
export const flowsRoute = (method: string, path: string) =>
  /^\/v1\/(?:flows|app-events)(?:\/|$)/.test(path) || (method.toUpperCase() === 'POST' && path === '/v1/contacts/identify');
/** Registered operations the published reference (openapi.json, the docs) leaves out until flows are released. The SDK,
 *  the permission table and MCP keep them (docs/openapi-docs.ts publicDocument). */
export const unreleasedOperations: ReadonlySet<string> = new Set(['identifyContact']);
