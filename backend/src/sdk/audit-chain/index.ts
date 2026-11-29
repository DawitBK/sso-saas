/**
 * audit-chain: a tamper-evident trail (the design of SSO's `idp_admin_audit`, generalised; book section 6.4).
 *
 * Every row carries the hash of the previous row and an HMAC over its own fields, so changing, reordering or inserting a row breaks the chain.
 * A one-row anchor records the head, so deleting rows from EITHER end is detected too (without it, a chain with its first or last rows
 * removed still verifies). Writers are serialized by one transaction-scoped advisory lock so the chain cannot fork.
 *
 *   const audit = createAuditChain({ secret: process.env.AUDIT_HMAC_SECRET! });
 *   await audit.write(tx, { actor: 'person@examplecorp.com', action: 'role.granted', target: 'user/42', detail: { role: 'dcc-creator' } });
 *   const result = await audit.verify(pool);      // { ok, checked, breaks: [...] }
 *
 * `write` must be called INSIDE the business transaction (it relies on the transaction-scoped lock), so the change and its audit row commit or
 * roll back together. The secret is a platform secret: whoever holds it can forge rows, so it is not stored in the database it protects.
 */
import crypto from 'node:crypto';
import type { Db } from '../events/index.js';

export interface AuditEntryInput {
  actor: string;
  action: string;
  target?: string;
  detail?: Record<string, unknown>;
  ip?: string;
  userAgent?: string;
  /** For tests; defaults to now. */
  at?: Date;
}

export type BreakKind = 'hash_mismatch' | 'link_broken' | 'head_truncated' | 'tail_truncated' | 'anchor_mismatch' | 'chain_empty';

export interface ChainBreak {
  sequenceNumber: string | null;
  kind: BreakKind;
}

export interface VerifyResult {
  ok: boolean;
  checked: number;
  breaks: ChainBreak[];
}

export interface AuditChainOptions {
  /** HMAC key. At least 16 characters. */
  secret: string;
  table?: string;
  anchorTable?: string;
  lockKey?: string;
}

const NAME_RE = /^[a-z_][a-z0-9_]{0,62}$/;

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) out[key] = sortKeysDeep((value as Record<string, unknown>)[key]);
    return out;
  }
  return value;
}

/** Stable across a JSONB round trip: Postgres does not keep key order or whitespace, so keys are sorted at write time and at verify time. */
function canonicalJson(value: unknown): string {
  return JSON.stringify(sortKeysDeep(value));
}

/**
 * The hashed string is a JSON ARRAY of the fields, so no two different field splits can produce the same input (SSO's first version
 * concatenated the fields with nothing between them, and "user.disa"+"ble:bob" collided with "user.disable"+"bob"; see admin/audit.ts).
 */
function chainData(f: { seq: string; at: string; action: string; actor: string; target: string; detail: unknown; ip: string; ua: string; prev: string | null }): string {
  return canonicalJson(['v2', f.seq, f.at, f.action, f.actor, f.target, f.detail, f.ip, f.ua, f.prev]);
}

export function createAuditChain(opts: AuditChainOptions) {
  if (!opts.secret || opts.secret.length < 16) throw new Error('audit-chain: secret must be at least 16 characters');
  const table = opts.table ?? 'audit_log';
  const anchor = opts.anchorTable ?? 'audit_log_anchor';
  if (!NAME_RE.test(table) || !NAME_RE.test(anchor)) throw new Error('audit-chain: table names must be plain identifiers');
  const lockKey = opts.lockKey ?? `kup:audit:${table}`;
  const hmac = (data: string) => crypto.createHmac('sha256', opts.secret).update(data).digest('hex');

  async function write(tx: Db, e: AuditEntryInput): Promise<{ sequenceNumber: string; entryHash: string }> {
    const at = e.at ?? new Date();
    const entry = {
      actor: e.actor,
      action: e.action,
      target: e.target ?? '',
      detail: e.detail ?? {},
      ip: e.ip ?? '',
      ua: (e.userAgent ?? '').slice(0, 300),
    };
    await tx.query('SELECT pg_advisory_xact_lock(hashtext($1)::bigint)', [lockKey]);
    const last = await tx.query(`SELECT entry_hash FROM ${table} ORDER BY sequence_number DESC LIMIT 1`);
    const prev: string | null = last.rows[0]?.entry_hash ?? null;
    const seqRow = await tx.query(`SELECT nextval(pg_get_serial_sequence('${table}', 'sequence_number')) AS s`);
    const seq = String(seqRow.rows[0].s);
    const entryHash = hmac(chainData({ seq, at: at.toISOString(), prev, ...entry }));
    await tx.query(
      `INSERT INTO ${table} (sequence_number, created_at, actor, action, target, detail, ip, user_agent, previous_hash, entry_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [seq, at, entry.actor, entry.action, entry.target, JSON.stringify(sortKeysDeep(entry.detail)), entry.ip, entry.ua, prev, entryHash],
    );
    // The head anchor moves forward in the same transaction and under the same lock; GREATEST-style guard so a replay can never move it back.
    await tx.query(
      `INSERT INTO ${anchor} (id, sequence_number, entry_hash, updated_at) VALUES (1, $1, $2, now())
       ON CONFLICT (id) DO UPDATE SET sequence_number = EXCLUDED.sequence_number, entry_hash = EXCLUDED.entry_hash, updated_at = now()
       WHERE EXCLUDED.sequence_number >= ${anchor}.sequence_number`,
      [seq, entryHash],
    );
    return { sequenceNumber: seq, entryHash };
  }

  async function verify(db: Db): Promise<VerifyResult> {
    const breaks: ChainBreak[] = [];
    const { rows } = await db.query(
      `SELECT sequence_number, created_at, actor, action, target, detail, ip, user_agent, previous_hash, entry_hash FROM ${table} ORDER BY sequence_number ASC`,
    );
    const anchorRow = (await db.query(`SELECT sequence_number, entry_hash FROM ${anchor} WHERE id = 1`)).rows[0];

    let prevHash: string | null = null;
    rows.forEach((r, i) => {
      const seq = String(r.sequence_number);
      const expected = hmac(
        chainData({
          seq,
          at: new Date(r.created_at).toISOString(),
          action: r.action,
          actor: r.actor,
          target: r.target,
          detail: r.detail,
          ip: r.ip,
          ua: r.user_agent,
          prev: r.previous_hash ?? null,
        }),
      );
      if (expected !== r.entry_hash) breaks.push({ sequenceNumber: seq, kind: 'hash_mismatch' });
      if (i === 0) {
        // The first row of an unbroken chain has no predecessor. One that points at a previous hash had its predecessors removed.
        if (r.previous_hash !== null) breaks.push({ sequenceNumber: seq, kind: 'head_truncated' });
      } else if ((r.previous_hash ?? null) !== prevHash) {
        breaks.push({ sequenceNumber: seq, kind: 'link_broken' });
      }
      prevHash = r.entry_hash;
    });

    if (anchorRow) {
      if (rows.length === 0) breaks.push({ sequenceNumber: String(anchorRow.sequence_number), kind: 'chain_empty' });
      else {
        const lastRow = rows[rows.length - 1]!;
        if (String(lastRow.sequence_number) !== String(anchorRow.sequence_number)) {
          breaks.push({ sequenceNumber: String(anchorRow.sequence_number), kind: Number(lastRow.sequence_number) < Number(anchorRow.sequence_number) ? 'tail_truncated' : 'anchor_mismatch' });
        } else if (lastRow.entry_hash !== anchorRow.entry_hash) {
          breaks.push({ sequenceNumber: String(anchorRow.sequence_number), kind: 'anchor_mismatch' });
        }
      }
    } else if (rows.length > 0) {
      breaks.push({ sequenceNumber: null, kind: 'anchor_mismatch' });
    }
    return { ok: breaks.length === 0, checked: rows.length, breaks };
  }

  return { write, verify };
}
