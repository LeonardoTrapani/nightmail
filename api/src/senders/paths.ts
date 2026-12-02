/**
 * Senders' paths and operations (routes.ts, migrations 620-625): sub-tenants inside a Hosted workspace. While
 * NIGHTMAIL_SENDERS is off (config.senders) each of their paths answers exactly what a path no route answers (app.ts), MCP
 * lists none of their operations (mcp/server.ts), the published reference leaves them out (flows/gate.ts
 * unreleasedOperations) and no send is judged by them (gate.ts sendThrough, send_admission), as flows are. No imports: the
 * route guards (core/access.ts) and flows/gate.ts read these.
 */
export const sendersRoute = (path: string) => /^\/v1\/senders(?:\/|$)/.test(path);
export const senderOperations = ['createSender', 'listSenders', 'getSender', 'updateSender'] as const;

/**
 * `senderId` on what is not a sender: the field a send and a key take, and that an email, a key, a key's history and an
 * email event's webhook payload carry. While NIGHTMAIL_SENDERS is off nothing outside shows it, so a deployment that never
 * had senders, or switched them off, reads as it did before they existed. The two functions below are how every place
 * that answers a caller leaves it out. No imports, as the rest of this file.
 */
export const SENDER_FIELD = 'senderId';
/**
 * A copy of an OpenAPI document, or of any JSON Schema tree (an MCP tool's input or output schema with its $defs), without
 * the senderId property: wherever an object in the tree has its own `properties` object with its own `senderId` key, that
 * key is gone from the copy, and so is 'senderId' from the same object's `required` array when it has one (a `required`
 * left empty is removed). Nothing else differs, key order included, and the argument is never modified. Arrays and nested
 * objects are walked to any depth; a value that is not a plain object or array is returned as it is.
 * Used for the published reference and the SDK's input until senders are released (docs/openapi-docs.ts), and for MCP's
 * tools while senders are off (mcp/catalog.ts).
 */
export function withoutSenderField<T>(document: T): T {
  const plain = (value: unknown): value is Record<string, unknown> => {
    if (typeof value !== 'object' || value === null) return false;
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
  };
  const strip = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(strip);
    if (!plain(value)) return value;
    const hasSender = plain(value.properties) && Object.hasOwn(value.properties, SENDER_FIELD), copy: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (hasSender && key === 'properties') {
        const kept = Object.entries(entry as Record<string, unknown>).filter(([name]) => name !== SENDER_FIELD);
        copy[key] = Object.fromEntries(kept.map(([name, schema]) => [name, strip(schema)]));
      } else if (hasSender && key === 'required' && Array.isArray(entry)) {
        const required = entry.filter(name => name !== SENDER_FIELD);
        if (required.length) copy[key] = required;
      } else copy[key] = strip(entry);
    }
    return copy;
  };
  return strip(document) as T;
}
/**
 * `data` without its own top-level senderId key, as a new object; `data` itself when it has none. For a result or an
 * event's data answered while senders are off: a webhook payload (webhooks/crypto.ts outwardEvent), the before and after of
 * a key's history (auth/audit.ts).
 */
export function withoutSenderId<T extends Record<string, unknown>>(data: T): T {
  if (!Object.hasOwn(data, SENDER_FIELD)) return data;
  const { [SENDER_FIELD]: _senderId, ...rest } = data;
  return rest as T;
}
