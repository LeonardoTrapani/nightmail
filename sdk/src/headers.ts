/**
 * Request headers as a plain object, in whichever form the caller passed them: a Headers instance, [name, value] pairs
 * or an object (returned as it is). The generated operations add their Content-Type by spreading options.headers into
 * an object, and spreading a Headers instance or a list of pairs copies none of its headers (hey-api/hey-api#4478), so
 * an Idempotency-Key passed that way was never sent. `bun run sdk` routes every such spread through this
 * (api/scripts/sdk-headers.mjs). A name given twice in pairs keeps both values, as Headers would.
 */
export function headerRecord(headers: unknown): Record<string, unknown> | undefined {
  if (!headers) return undefined;
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    const record: Record<string, string> = Object.create(null);
    headers.forEach((value, name) => { record[name] = value; });
    return record;
  }
  if (Array.isArray(headers)) {
    // Header names are case-insensitive, as Headers keeps them; no prototype, so a name like constructor is a name.
    const record: Record<string, string | string[]> = Object.create(null);
    for (const [name, value] of headers as [string, string][]) {
      const key = name.toLowerCase(), had = record[key];
      record[key] = had === undefined ? value : ([] as string[]).concat(had, value);
    }
    return record;
  }
  return headers as Record<string, unknown>;
}
