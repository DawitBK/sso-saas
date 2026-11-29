/**
 * readiness: the standard health answer (API-CONTRACT v1, row "Health").
 *
 *   GET /health         liveness: answers 200 while the process runs; touches no dependency
 *   GET /health/ready   deep: runs the named checks; 200 for ok or degraded, 503 for fail
 *
 *   { "status": "ok" | "degraded" | "fail", "checks": [{ "name", "status", "detail", "latencyMs" }] }
 *
 * A check that throws or times out is a `fail`, never an exception. A failed non-critical check makes the whole
 * answer `degraded`, not `fail`, so a peer that is down does not take this system out of service.
 */

import type { Request, RequestHandler, Response } from 'express';

export type CheckStatus = 'ok' | 'degraded' | 'fail';

export interface CheckResult {
  status: CheckStatus;
  detail?: string;
}

export interface Check {
  name: string;
  run: () => Promise<CheckResult>;
  /** Default 2000. A check that has not answered by then is a fail. */
  timeoutMs?: number;
  /** Default true. A failed non-critical check only degrades the answer. */
  critical?: boolean;
}

export interface CheckReport {
  name: string;
  status: CheckStatus;
  detail: string;
  latencyMs: number;
}

export interface ReadinessReport {
  status: CheckStatus;
  checks: CheckReport[];
}

const NAME_PATTERN = /^[a-z][a-z0-9_.:-]*$/;

async function runOne(check: Check): Promise<CheckReport> {
  const started = Date.now();
  const timeoutMs = check.timeoutMs ?? 2000;
  let timer: NodeJS.Timeout | undefined;
  try {
    const result = await Promise.race([
      check.run(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`no answer within ${timeoutMs} ms`)), timeoutMs);
      }),
    ]);
    return { name: check.name, status: result.status, detail: result.detail ?? '', latencyMs: Date.now() - started };
  } catch (err) {
    // The text of a failure goes in the report so an operator can act; it is the check's own message, not a stack.
    const detail = err instanceof Error ? err.message : 'check failed';
    return { name: check.name, status: 'fail', detail: detail.slice(0, 200), latencyMs: Date.now() - started };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function createReadiness(checks: Check[]) {
  const seen = new Set<string>();
  for (const c of checks) {
    if (!NAME_PATTERN.test(c.name)) throw new Error(`readiness: check name "${c.name}" must match ${NAME_PATTERN}`);
    if (seen.has(c.name)) throw new Error(`readiness: duplicate check name "${c.name}"`);
    seen.add(c.name);
  }

  async function run(): Promise<ReadinessReport> {
    const reports = await Promise.all(checks.map(runOne));
    let status: CheckStatus = 'ok';
    for (const [i, report] of reports.entries()) {
      const critical = checks[i]!.critical !== false;
      if (report.status === 'fail') {
        if (critical) {
          status = 'fail';
        } else if (status !== 'fail') {
          status = 'degraded';
        }
      } else if (report.status === 'degraded' && status === 'ok') {
        status = 'degraded';
      }
    }
    return { status, checks: reports };
  }

  const liveness: RequestHandler = (_req: Request, res: Response) => {
    res.status(200).json({ status: 'ok' });
  };

  const readiness: RequestHandler = async (_req: Request, res: Response) => {
    const report = await run();
    res.status(report.status === 'fail' ? 503 : 200).json(report);
  };

  return { run, liveness, readiness };
}

/** Minimal shape of a pg Pool or Client for the standard checks, so this module needs no hard dependency on `pg`. */
export interface Queryable {
  query(text: string, values?: unknown[]): Promise<{ rows: Array<Record<string, unknown>> }>;
}

/** The database answers a trivial query. */
export function databaseCheck(db: Queryable, name = 'database'): Check {
  return {
    name,
    run: async () => {
      await db.query('SELECT 1');
      return { status: 'ok' };
    },
  };
}

/** Each named table exists in the public schema (a deploy that skipped a migration fails here, not at the first request). */
export function tablesCheck(db: Queryable, tables: string[], name = 'schema'): Check {
  return {
    name,
    run: async () => {
      const { rows } = await db.query(
        `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = ANY($1::text[])`,
        [tables],
      );
      const found = new Set(rows.map((r) => String(r.table_name)));
      const missing = tables.filter((t) => !found.has(t));
      return missing.length ? { status: 'fail', detail: `missing table(s): ${missing.join(', ')}` } : { status: 'ok' };
    },
  };
}

/**
 * "Last successful sync": degraded when older than `warnAfterMs`, fail when older than `failAfterMs`.
 * `lastSuccess` returns the time of the last success, or null when it has never run.
 */
export function freshnessCheck(
  name: string,
  lastSuccess: () => Promise<Date | null>,
  opts: { warnAfterMs: number; failAfterMs: number; now?: () => number },
): Check {
  const now = opts.now ?? Date.now;
  return {
    name,
    critical: false,
    run: async () => {
      const at = await lastSuccess();
      if (!at) return { status: 'degraded', detail: 'has never succeeded' };
      const age = now() - at.getTime();
      if (age > opts.failAfterMs) return { status: 'fail', detail: `last success ${Math.round(age / 1000)} s ago` };
      if (age > opts.warnAfterMs) return { status: 'degraded', detail: `last success ${Math.round(age / 1000)} s ago` };
      return { status: 'ok', detail: `last success ${Math.round(age / 1000)} s ago` };
    },
  };
}

/** A peer system answers its own liveness. Non-critical by default: a peer outage must not take this system out of service. */
export function peerCheck(
  name: string,
  url: string,
  opts: { timeoutMs?: number; critical?: boolean; fetchImpl?: typeof fetch } = {},
): Check {
  const doFetch = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 1500;
  return {
    name,
    critical: opts.critical ?? false,
    timeoutMs: timeoutMs + 500,
    run: async () => {
      const res = await doFetch(url, { signal: AbortSignal.timeout(timeoutMs) });
      return res.ok ? { status: 'ok' } : { status: 'fail', detail: `answered ${res.status}` };
    },
  };
}
