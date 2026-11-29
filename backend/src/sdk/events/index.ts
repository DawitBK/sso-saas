/**
 * events: the platform's change feed (EVENT-CONTRACT v1, decision B4).
 *
 * Producer:  writeEvent(tx, {...})            inside the business transaction, LAST statement (see migrations-template/001_event_log.sql)
 *            eventFeedRouter({...})           GET /events?after=&limit=&types=&wait=   (mounted under /api/v1 by the system)
 * Consumer:  createConsumer({...}).run()      long-polls the feed, applies each event once, parks the ones that cannot be applied
 *
 * Pull, not push: DMS's outbound-webhook guard refuses internal addresses, and a pull feed needs no inbound route into the consumer. The cursor
 * is the producer's `id`; ids appear in commit order (writeEvent serializes inserts with an advisory lock), so a consumer that has read up to N
 * has seen everything that will ever have an id at or below N.
 *
 * Personal data: an event whose dataClass is not `internal` is only returned to a caller whose token also carries `<producer>:events.personal.read`.
 */
import crypto from 'node:crypto';
import { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { ApiError, errorHandler } from '../errors/index.js';
import { requireScope, type ServiceTokenClient, type ServiceTokenVerifier } from '../service-auth/index.js';

/** The minimal shape of a pg Pool or PoolClient, so the SDK needs no hard dependency on `pg` at the type level. */
export interface Db {
  query(text: string, values?: unknown[]): Promise<{ rows: any[]; rowCount?: number | null }>;
}

export const DATA_CLASSES = ['internal', 'personal', 'confidential'] as const;
export type DataClass = (typeof DATA_CLASSES)[number];

export const EVENT_TYPE_RE = /^[a-z]+(_[a-z]+)*\.[a-z]+(_[a-z]+)*$/;
export const EVENT_SUBJECT_RE = /^[a-z]+(_[a-z]+)*\/.+$/;
export const MAX_DATA_BYTES = 65_536;

export interface EventEnvelope {
  id: string;
  type: string;
  source: string;
  subject: string;
  time: string;
  version: number;
  correlationId: string | null;
  dataClass: DataClass;
  data: Record<string, unknown>;
}

/** The envelope as a consumer validates it on receipt. Unknown fields are ignored (additive evolution). */
export const EnvelopeSchema = z.object({
  id: z.string().uuid(),
  type: z.string().regex(EVENT_TYPE_RE),
  source: z.string().min(1).max(64),
  subject: z.string().regex(EVENT_SUBJECT_RE).max(300),
  time: z.string().datetime({ offset: true }),
  version: z.number().int().min(1),
  correlationId: z.string().max(200).nullable().optional().transform((v) => v ?? null),
  dataClass: z.enum(DATA_CLASSES),
  data: z.record(z.string(), z.unknown()),
});

export class EventValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EventValidationError';
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// ids

/** UUID version 7: a 48-bit millisecond timestamp, then random bits. Sorts by creation time and is unguessable. */
export function uuidv7(nowMs: number = Date.now()): string {
  const b = crypto.randomBytes(16);
  b.writeUIntBE(nowMs, 0, 6);
  b[6] = (b[6]! & 0x0f) | 0x70;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// Producer

const typeSchemas = new Map<string, z.ZodTypeAny>();

/** Register the shape of `data` for an event type. Producers validate before insert; consumers may validate on receipt. */
export function registerEventSchema(type: string, schema: z.ZodTypeAny): void {
  if (!EVENT_TYPE_RE.test(type)) throw new Error(`events: "${type}" is not a valid event type (noun.past_tense_verb)`);
  typeSchemas.set(type, schema);
}

export function validateEventData(type: string, data: unknown): void {
  const schema = typeSchemas.get(type);
  if (!schema) return;
  const parsed = schema.safeParse(data);
  if (!parsed.success) throw new EventValidationError(`data for ${type} does not match its schema: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`);
}

export interface EventInput {
  type: string;
  /** What it is about: `<kind>/<key>`, for example `employee/ET-00123`. */
  subject: string;
  /** Ids and the changed fields, not whole records. At most 64 KB. */
  data: Record<string, unknown>;
  dataClass?: DataClass;
  version?: number;
  correlationId?: string | null;
  eventId?: string;
}

/** One lock for the event log of this database: held from the insert to the end of the transaction. */
const EVENT_LOG_LOCK = `SELECT pg_advisory_xact_lock(hashtext('kup:event_log')::bigint)`;

/**
 * Write an event IN THE CALLER'S TRANSACTION. Call it as the LAST statement of the business transaction: it takes an advisory lock so that ids
 * appear in commit order (see migrations-template/001_event_log.sql), and the lock is held until the transaction ends.
 * Returns the event's id (the feed cursor value) and its event id.
 */
export async function writeEvent(tx: Db, input: EventInput): Promise<{ id: number; eventId: string }> {
  if (!EVENT_TYPE_RE.test(input.type)) throw new EventValidationError(`"${input.type}" is not a valid event type (noun.past_tense_verb, lower case)`);
  if (!EVENT_SUBJECT_RE.test(input.subject) || input.subject.length > 300) throw new EventValidationError(`"${input.subject}" is not a valid subject (<kind>/<key>)`);
  const dataClass = input.dataClass ?? 'internal';
  if (!DATA_CLASSES.includes(dataClass)) throw new EventValidationError(`dataClass must be one of ${DATA_CLASSES.join(', ')}`);
  if (!input.data || typeof input.data !== 'object' || Array.isArray(input.data)) throw new EventValidationError('data must be an object');
  if (Buffer.byteLength(JSON.stringify(input.data), 'utf8') > MAX_DATA_BYTES) throw new EventValidationError(`data is larger than ${MAX_DATA_BYTES} bytes: send ids and changed fields, not whole records`);
  validateEventData(input.type, input.data);
  const eventId = input.eventId ?? uuidv7();
  await tx.query(EVENT_LOG_LOCK);
  const { rows } = await tx.query(
    `INSERT INTO event_log (event_id, type, subject, version, data_class, correlation_id, data)
     VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
    [eventId, input.type, input.subject, input.version ?? 1, dataClass, input.correlationId ?? null, JSON.stringify(input.data)],
  );
  return { id: Number(rows[0].id), eventId };
}

export interface FeedPage {
  data: EventEnvelope[];
  /** The cursor to ask for next: the last id this page covered (also when filters hid some rows in the range). */
  next: number;
  hasMore: boolean;
  /** The highest id that exists, so a consumer can compute its lag. */
  head: number;
}

export const FEED_MAX_LIMIT = 500;

/**
 * One page of the feed. `classes` is what the caller is allowed to see (internal only, or all). The page covers a window of ids; rows in the
 * window that the filters hide still advance `next`, so a consumer that follows one type does not rescan the rest for ever.
 */
export async function readFeedPage(
  db: Db,
  q: { producer: string; after: number; limit: number; types?: string[]; classes: readonly DataClass[] },
): Promise<FeedPage> {
  const limit = Math.min(Math.max(1, Math.floor(q.limit)), FEED_MAX_LIMIT);
  const after = Math.max(0, Math.floor(q.after));
  const { rows: win } = await db.query(`SELECT max(id) AS window_end FROM (SELECT id FROM event_log WHERE id > $1 ORDER BY id LIMIT $2) w`, [after, limit]);
  const { rows: headRows } = await db.query('SELECT max(id) AS head FROM event_log');
  const head = Number(headRows[0]?.head ?? 0);
  const end = win[0]?.window_end === null || win[0]?.window_end === undefined ? null : Number(win[0].window_end);
  if (end === null) return { data: [], next: after, hasMore: false, head };

  const params: unknown[] = [after, end, [...q.classes]];
  let typeFilter = '';
  if (q.types && q.types.length) {
    params.push(q.types);
    typeFilter = ` AND type = ANY($${params.length}::text[])`;
  }
  const { rows } = await db.query(
    `SELECT id, event_id, type, subject, occurred_at, version, data_class, correlation_id, data
       FROM event_log WHERE id > $1 AND id <= $2 AND data_class = ANY($3::text[])${typeFilter} ORDER BY id`,
    params,
  );
  return {
    data: rows.map((r) => ({
      id: String(r.event_id),
      type: r.type,
      source: q.producer,
      subject: r.subject,
      time: new Date(r.occurred_at).toISOString(),
      version: Number(r.version),
      correlationId: r.correlation_id ?? null,
      dataClass: r.data_class,
      data: r.data,
    })),
    next: end,
    hasMore: head > end,
    head,
  };
}

export interface FeedRouterOptions {
  db: Db;
  /** The producing system id, for example `idp`: it names the scopes (`idp:events.read`) and fills `source`. */
  producer: string;
  verifier: ServiceTokenVerifier;
  /** How often a held (long-poll) request looks again. Default 500 ms. */
  pollMs?: number;
  /** Longest a request may be held. Default 20 s. */
  maxWaitSeconds?: number;
}

/**
 * `GET /events?after=<id>&limit=<=500&types=a,b&wait=<=20` -> `{ data: [envelope...], next, hasMore }` and `X-Feed-Head`.
 * Scope `<producer>:events.read` returns `internal` events; `<producer>:events.personal.read` as well returns personal and confidential ones.
 */
export function eventFeedRouter(opts: FeedRouterOptions): Router {
  const router = Router();
  const pollMs = opts.pollMs ?? 500;
  const maxWait = opts.maxWaitSeconds ?? 20;
  const readScope = `${opts.producer}:events.read`;
  const personalScope = `${opts.producer}:events.personal.read`;

  router.get('/events', requireScope(opts.verifier, readScope), async (req: Request, res: Response, next: NextFunction) => {
    try {
      const num = (v: unknown, name: string, dflt: number, max: number): number => {
        if (v === undefined || v === '') return dflt;
        const n = Number(v);
        if (!Number.isInteger(n) || n < 0 || n > max) throw new ApiError('ERR-VALIDATION-FAILED', `${name} must be a whole number from 0 to ${max}.`, { details: [{ field: name, message: `0 to ${max}` }] });
        return n;
      };
      const after = num(req.query.after, 'after', 0, Number.MAX_SAFE_INTEGER);
      const limit = Math.max(1, num(req.query.limit, 'limit', 100, FEED_MAX_LIMIT));
      const wait = num(req.query.wait, 'wait', 0, maxWait);
      const types = typeof req.query.types === 'string' && req.query.types ? req.query.types.split(',').map((t) => t.trim()).filter(Boolean) : undefined;
      if (types && types.some((t) => !EVENT_TYPE_RE.test(t))) throw new ApiError('ERR-VALIDATION-FAILED', 'types must be event types such as employee.changed.', { details: [{ field: 'types', message: 'noun.past_tense_verb' }] });
      const classes: readonly DataClass[] = req.service?.scopes.includes(personalScope) ? DATA_CLASSES : ['internal'];

      const deadline = Date.now() + wait * 1000;
      let aborted = false;
      req.on('close', () => {
        aborted = true;
      });
      for (;;) {
        const page = await readFeedPage(opts.db, { producer: opts.producer, after, limit, types, classes });
        const nothingNew = page.data.length === 0 && page.next === after;
        if (!nothingNew || Date.now() >= deadline || aborted) {
          res.setHeader('X-Feed-Head', String(page.head));
          res.setHeader('Cache-Control', 'no-store');
          res.json({ data: page.data, next: page.next, hasMore: page.hasMore });
          return;
        }
        // Nothing new: hold the request, looking again every pollMs, until the deadline.
        await new Promise((r) => setTimeout(r, Math.min(pollMs, Math.max(0, deadline - Date.now()))));
      }
    } catch (err) {
      next(err);
    }
  });

  router.use(errorHandler());
  return router;
}

// ---------------------------------------------------------------------------------------------------------------------
// Consumer

export interface ConsumerOptions {
  db: Db & { connect?: () => Promise<Db & { release(): void }> };
  /** The producing system id (names the cursor row). */
  producer: string;
  /** Returns the next page after `after`. `httpFeedFetcher` is the standard implementation. */
  fetchPage: (after: number, o: { limit: number; waitSeconds: number }) => Promise<FeedPage>;
  /** Applies one event. Must be idempotent. It runs inside the transaction that records the event as processed: if it throws, nothing is recorded. */
  handler: (event: EventEnvelope, tx: Db) => Promise<void>;
  pageSize?: number;
  /** Delays before each retry. A failure after the last one parks the event. Default 1 s, 5 s, 30 s, 2 min, 10 min. */
  backoffMs?: number[];
  sleep?: (ms: number) => Promise<void>;
  onParked?: (event: EventEnvelope, error: string) => void;
  onError?: (err: unknown) => void;
}

export interface ConsumeStats {
  applied: number;
  duplicates: number;
  parked: number;
  invalid: number;
  cursor: number;
  head: number;
}

const DEFAULT_BACKOFF_MS = [1_000, 5_000, 30_000, 120_000, 600_000];

export function createConsumer(opts: ConsumerOptions) {
  const backoff = opts.backoffMs ?? DEFAULT_BACKOFF_MS;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const pageSize = opts.pageSize ?? 100;
  let stopped = false;

  async function readCursor(): Promise<number> {
    const { rows } = await opts.db.query('SELECT cursor FROM feed_cursor WHERE producer = $1', [opts.producer]);
    return rows[0] ? Number(rows[0].cursor) : 0;
  }

  async function saveCursor(cursor: number): Promise<void> {
    await opts.db.query(
      `INSERT INTO feed_cursor (producer, cursor, updated_at) VALUES ($1, $2, now())
       ON CONFLICT (producer) DO UPDATE SET cursor = GREATEST(feed_cursor.cursor, EXCLUDED.cursor), updated_at = now()`,
      [opts.producer, cursor],
    );
  }

  async function inTransaction<T>(fn: (tx: Db) => Promise<T>): Promise<T> {
    if (!opts.db.connect) throw new Error('events: the consumer needs a pool (db.connect) so each event runs in its own transaction');
    const tx = await opts.db.connect();
    try {
      await tx.query('BEGIN');
      const out = await fn(tx);
      await tx.query('COMMIT');
      return out;
    } catch (err) {
      await tx.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      tx.release();
    }
  }

  /** Applies one event exactly once. Returns what happened to it. */
  async function applyOne(event: EventEnvelope): Promise<'applied' | 'duplicate' | 'parked'> {
    let lastError = '';
    for (let attempt = 0; attempt <= backoff.length; attempt++) {
      try {
        const outcome = await inTransaction(async (tx) => {
          const ins = await tx.query('INSERT INTO processed_events (event_id, producer) VALUES ($1, $2) ON CONFLICT DO NOTHING', [event.id, opts.producer]);
          if (ins.rowCount === 0) return 'duplicate' as const;
          await opts.handler(event, tx);
          return 'applied' as const;
        });
        return outcome;
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
        opts.onError?.(err);
        if (attempt < backoff.length) await sleep(backoff[attempt]!);
      }
    }
    await opts.db.query(
      `INSERT INTO dead_events (event_id, producer, error, attempts, payload) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (event_id) DO UPDATE SET error = EXCLUDED.error, attempts = dead_events.attempts + EXCLUDED.attempts, parked_at = now()`,
      [event.id, opts.producer, lastError.slice(0, 1000), backoff.length + 1, JSON.stringify(event)],
    );
    opts.onParked?.(event, lastError);
    return 'parked';
  }

  /** One page: fetch, apply each event once, persist the cursor. Returns what happened. */
  async function consumeOnce(waitSeconds = 0): Promise<ConsumeStats> {
    const stats: ConsumeStats = { applied: 0, duplicates: 0, parked: 0, invalid: 0, cursor: await readCursor(), head: 0 };
    const page = await opts.fetchPage(stats.cursor, { limit: pageSize, waitSeconds });
    stats.head = page.head;
    for (const raw of page.data) {
      const parsed = EnvelopeSchema.safeParse(raw);
      if (!parsed.success) {
        // An event that does not match the envelope is parked, never dropped and never allowed to stop the feed.
        const id = typeof (raw as { id?: unknown }).id === 'string' && /^[0-9a-f-]{36}$/i.test((raw as { id: string }).id) ? (raw as { id: string }).id : uuidv7();
        await opts.db.query(
          `INSERT INTO dead_events (event_id, producer, error, attempts, payload) VALUES ($1, $2, $3, 0, $4) ON CONFLICT (event_id) DO NOTHING`,
          [id, opts.producer, `invalid envelope: ${parsed.error.issues.map((i) => i.path.join('.')).join(', ')}`, JSON.stringify(raw)],
        );
        stats.invalid += 1;
        continue;
      }
      const outcome = await applyOne(parsed.data);
      if (outcome === 'applied') stats.applied += 1;
      else if (outcome === 'duplicate') stats.duplicates += 1;
      else stats.parked += 1;
    }
    if (page.next > stats.cursor) {
      await saveCursor(page.next);
      stats.cursor = page.next;
    }
    return stats;
  }

  /** Re-run a parked event now that its cause is fixed. Returns true when it was applied and removed from the parking table. */
  async function replayDead(eventId: string): Promise<boolean> {
    const { rows } = await opts.db.query('SELECT payload FROM dead_events WHERE event_id = $1 AND producer = $2', [eventId, opts.producer]);
    if (!rows[0]) return false;
    const parsed = EnvelopeSchema.safeParse(rows[0].payload);
    if (!parsed.success) return false;
    await inTransaction(async (tx) => {
      await tx.query('INSERT INTO processed_events (event_id, producer) VALUES ($1, $2) ON CONFLICT DO NOTHING', [parsed.data.id, opts.producer]);
      await opts.handler(parsed.data, tx);
      await tx.query('DELETE FROM dead_events WHERE event_id = $1', [parsed.data.id]);
    });
    return true;
  }

  /** The long-poll loop. Idle waits back off from 5 s to 30 s; `stop()` ends it after the current page. */
  async function run(): Promise<void> {
    let idle = 5_000;
    while (!stopped) {
      try {
        const s = await consumeOnce(20);
        if (s.applied + s.duplicates + s.parked + s.invalid === 0) {
          await sleep(idle);
          idle = Math.min(idle * 2, 30_000);
        } else {
          idle = 5_000;
        }
      } catch (err) {
        opts.onError?.(err);
        await sleep(idle);
        idle = Math.min(idle * 2, 30_000);
      }
    }
  }

  return { consumeOnce, replayDead, run, stop: () => { stopped = true; } };
}

/** The standard `fetchPage`: GET <baseUrl>/events with a service token for the producer's resource. */
export function httpFeedFetcher(o: {
  baseUrl: string;
  tokens: ServiceTokenClient;
  resource: string;
  scopes: string[];
  types?: string[];
  requestId?: () => string;
}): ConsumerOptions['fetchPage'] {
  return async (after, { limit, waitSeconds }) => {
    const url = new URL(`${o.baseUrl.replace(/\/$/, '')}/events`);
    url.searchParams.set('after', String(after));
    url.searchParams.set('limit', String(limit));
    if (waitSeconds) url.searchParams.set('wait', String(waitSeconds));
    if (o.types?.length) url.searchParams.set('types', o.types.join(','));
    const res = await o.tokens.fetch(o.resource, o.scopes, url.toString(), { requestId: o.requestId?.() });
    if (!res.ok) throw new Error(`feed answered ${res.status}`);
    const body = (await res.json()) as { data: EventEnvelope[]; next: number; hasMore: boolean };
    return { data: body.data, next: body.next, hasMore: body.hasMore, head: Number(res.headers.get('x-feed-head') ?? body.next) };
  };
}
