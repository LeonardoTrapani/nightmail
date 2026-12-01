import { senderOperations } from '../senders/paths.js';

/**
 * The paths that belong to flows. While NIGHTMAIL_FLOWS is off (config.flows) each answers exactly what a path no route
 * answers (app.ts), MCP lists none of their operations (mcp/server.ts) and route advice never names one.
 */
export const flowsRoute = (method: string, path: string) => flowsPrefix(path) || (method.toUpperCase() === 'POST' && path === '/v1/contacts/identify');
/** Flows' own prefixes. While flows are off, the guards keyed on a prefix (unrestrictedRoute, requiredFor's permission,
 *  restrictedArea) treat these as the unknown paths they then are, so no answer tells a caller the prefix exists. */
export const flowsPrefix = (path: string) => /^\/v1\/(?:flows|app-events)(?:\/|$)/.test(path);
/** Registered operations the published reference (openapi.json, the docs) leaves out until flows are released, and senders'
 *  until they are (senders/gate.ts). The SDK, the permission table and MCP keep them (docs/openapi-docs.ts publicDocument). */
export const unreleasedOperations: ReadonlySet<string> = new Set([...senderOperations, 'identifyContact', 'trackAppEvent', 'getFlowSchema', 'createFlow', 'updateFlowDraft', 'listFlows', 'getFlow', 'validateFlow', 'simulateFlow', 'requestFlowActivation', 'pauseFlow', 'getFlowVersion', 'getFlowVersionEmail', 'sendFlowTestEmail', 'getFlowStats', 'listFlowEnrollments', 'getFlowEnrollment']);
