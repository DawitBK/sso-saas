/**
 * The directory, for systems (KUP book chapters 10 and 11): what the Hub and the offboarding flow need to ask the IdP, authenticated as a SERVICE
 * (a short-lived token for `urn:examplecorp:resource:idp`), never as a person.
 *
 *   GET  /api/v1/internal/directory/users/:email            scope idp:directory.read     the facts a system needs about a person
 *   POST /api/v1/internal/directory/users/:email/disable    scope idp:directory.disable  offboarding; body { "dryRun": true } shows what would happen first
 *
 * Rules that keep this safe:
 *   - the platform administrator does not exist here: every answer for that address reads exactly like an address that is not in the directory;
 *   - nothing here returns a secret, a hash, an authenticator state or a recovery code;
 *   - disabling is idempotent (an already-disabled person answers 200 with changed:false), is audited under the CALLER's id and the request id,
 *     ends every session the IdP controls, and the `user.disabled` event is written by the database trigger in the same transaction as the change;
 *   - a dry run changes nothing and says what a real run would end.
 */
import express, { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { writeAudit } from '../../admin/audit.js';
import { isPlatformAdminEmail } from '../../auth/platform-admin.js';
import { requireIdpScope } from '../../auth/service-tokens.js';
import { revokeAllSessions } from '../../auth/revoke.js';
import { pool } from '../../db/pool.js';
import { createLimiter } from '../../infrastructure/rateLimiter.js';
import { logger } from '../../logging/logger.js';
import { sendError, sendOk } from './platform.router.js';

const EmailSchema = z.string().trim().min(3).max(254).email();
const DisableBody = z.object({ dryRun: z.boolean().optional(), reason: z.string().trim().max(300).optional() }).strict();

const limiter = createLimiter('internal-directory', { windowMs: 60_000, limit: 300 });

interface UserRow {
  id: string;
  email: string;
  given_name: string | null;
  family_name: string | null;
  is_active: boolean;
  source: string;
  totp_enabled: boolean;
  last_login_at: Date | null;
}

export function internalDirectoryRouter(): Router {
  const router = Router();
  router.use(limiter);
  router.use(express.json({ limit: '16kb' }));

  /** The person for `:email`, or null after writing the answer. The platform administrator is "not found", always. */
  async function personFor(req: Request, res: Response): Promise<UserRow | null> {
    const parsed = EmailSchema.safeParse(String(req.params.email ?? ''));
    if (!parsed.success) {
      sendError(res, 400, 'ERR-VALIDATION-FAILED', 'That is not a valid email address.', [{ field: 'email', message: 'Enter a valid email address.' }]);
      return null;
    }
    const email = parsed.data.toLowerCase();
    if (await isPlatformAdminEmail(email)) {
      sendError(res, 404, 'ERR-USER-NOT-FOUND', 'User not found');
      return null;
    }
    const { rows } = await pool.query<UserRow>(
      `SELECT id, email, given_name, family_name, is_active, source, totp_enabled, last_login_at FROM idp_users WHERE lower(email) = $1 AND NOT is_platform_admin`,
      [email],
    );
    if (!rows[0]) {
      sendError(res, 404, 'ERR-USER-NOT-FOUND', 'User not found');
      return null;
    }
    return rows[0];
  }

  router.get('/users/:email', requireIdpScope('idp:directory.read'), async (req: Request, res: Response, next: NextFunction) => {
    try {
      const u = await personFor(req, res);
      if (!u) return;
      const { rows: groups } = await pool.query<{ group_dn: string }>('SELECT group_dn FROM idp_user_groups WHERE user_id = $1 ORDER BY group_dn', [u.id]);
      res.set('cache-control', 'no-store');
      sendOk(res, {
        sub: u.id,
        email: u.email,
        givenName: u.given_name,
        familyName: u.family_name,
        active: u.is_active,
        source: u.source,
        mfaEnrolled: u.totp_enabled,
        lastLoginAt: u.last_login_at ? u.last_login_at.toISOString() : null,
        groups: groups.map((g) => g.group_dn),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/users/:email/disable', requireIdpScope('idp:directory.disable'), async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = DisableBody.safeParse(req.body ?? {});
      if (!body.success) {
        return sendError(res, 400, 'ERR-VALIDATION-FAILED', 'Send { "dryRun": true|false, "reason": "..." } or nothing.', [{ field: 'body', message: 'Only dryRun and reason are accepted.' }]);
      }
      const u = await personFor(req, res);
      if (!u) return;
      const caller = req.service!.clientId;
      const requestId = String(req.headers['x-request-id'] ?? '').slice(0, 100);

      if (body.data.dryRun) {
        const [sessions, tokens] = await Promise.all([
          pool.query<{ n: string }>(`SELECT count(*) AS n FROM oidc_artifacts WHERE kind = 'Session' AND payload->>'accountId' = $1`, [u.id]),
          pool.query<{ n: string }>(`SELECT count(*) AS n FROM oidc_artifacts WHERE kind IN ('AccessToken', 'RefreshToken') AND payload->>'accountId' = $1`, [u.id]),
        ]);
        return sendOk(res, {
          dryRun: true,
          sub: u.id,
          wouldChange: u.is_active,
          alreadyDisabled: !u.is_active,
          wouldEnd: { ssoSessions: Number(sessions.rows[0]?.n ?? 0), tokens: Number(tokens.rows[0]?.n ?? 0) },
        });
      }

      if (!u.is_active) return sendOk(res, { dryRun: false, sub: u.id, changed: false, alreadyDisabled: true });

      // The change and its audit row commit together; the user.disabled event is written by the trigger inside this same transaction.
      const db = await pool.connect();
      try {
        await db.query('BEGIN');
        const upd = await db.query('UPDATE idp_users SET is_active = FALSE, updated_at = NOW() WHERE id = $1 AND is_active = TRUE AND NOT is_platform_admin', [u.id]);
        if (upd.rowCount === 1) {
          await writeAudit(req, caller, 'user.disable', u.email, { userId: u.id, via: 'directory-api', reason: body.data.reason ?? null, requestId }, db);
        }
        await db.query('COMMIT');
      } catch (err) {
        await db.query('ROLLBACK').catch(() => undefined);
        throw err;
      } finally {
        db.release();
      }
      // After the commit, end what the IdP controls. If this fails the person is still disabled (sign-in refuses at once); the failure is loud.
      let revoked: Awaited<ReturnType<typeof revokeAllSessions>> | null = null;
      try {
        revoked = await revokeAllSessions(u.id, u.email);
      } catch (err) {
        logger.error({ err, sub: u.id, caller }, '[idp:directory:ALERT] person disabled but ending their sessions failed; run "sign out everywhere" from the console');
      }
      sendOk(res, { dryRun: false, sub: u.id, changed: true, sessionsEnded: revoked !== null, revoked });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
