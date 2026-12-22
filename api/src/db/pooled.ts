import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { databaseCodeOf, transientDatabaseError, transientReason } from '../core/errors.js';
import { log } from '../log.js';

// An exhausted pool has already made BEGIN wait its turn: asking again only adds to the queue.
const EXHAUSTED = new Set<string | undefined>(['58000', '53300']);

/**
 * Drizzle on a pool, whose transactions outlive a connection that was already dead when they took it.
 *
 * Drizzle sends BEGIN before its own try: when that fails, the client is never given back, and the pool is a client
 * short for good. A Worker request's pool has one, so whatever the request does next waits out the connect timeout.
 * Nor does anything listen for a checked-out client's own error, which ends a Node process when its connection drops.
 *
 * BEGIN is also where a pooled connection that died idle is found out. None of the transaction has run by then, so it
 * begins once more on another connection; once its work has started, a failure is the caller's, as before.
 */
export function pooledDb(pool: Pool) {
  const db = drizzle(pool);
  const transaction: typeof db.transaction = async (work, config) => {
    for (let retried = false; ; retried = true) {
      const client = await pool.connect();
      const dropped = () => { /* The statement it was running reports it. */ };
      client.on('error', dropped);
      let began = false;
      try {
        return await drizzle(client).transaction(tx => { began = true; return work(tx); }, config);
      } catch (error) {
        if (began || retried || pool.ending || !transientDatabaseError(error) || EXHAUSTED.has(databaseCodeOf(error))) throw error;
        log('warn', { code: 'DATABASE_BEGIN_RETRIED', databaseCode: databaseCodeOf(error), reason: transientReason(error) });
      } finally {
        client.off('error', dropped);
        client.release(!began);
      }
    }
  };
  db.transaction = transaction;
  return db;
}
