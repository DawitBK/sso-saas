import { pool } from '../db/pool.js';

/**
 * How long identity events stay in the feed. The event contract keeps events at least 90 days, and identity and employee events 400 days
 * (a leaver's trail must outlive a year-end review). A consumer that is down for longer than this has to resynchronise from the directory.
 */
export const EVENT_RETENTION_DAYS = 400;

export async function purgeOldEvents(): Promise<number> {
  const res = await pool.query('DELETE FROM event_log WHERE occurred_at < NOW() - make_interval(days => $1::int)', [EVENT_RETENTION_DAYS]);
  return res.rowCount ?? 0;
}
