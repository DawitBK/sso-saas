/**
 * Application roles for product clients (KUP book 7.9): who holds which role in an application, administered from the console.
 *
 *   GET /api/v1/admin/app-roles                                   the product clients and the roles each declares (what the console's "Application roles" panel lists)
 *   GET /api/v1/admin/app-roles/:clientId                         the roles that application declares, its group mappings, how many people hold grants
 *   GET /api/v1/admin/app-roles/:clientId/users/:email            one person's explicit grants and the roles that will reach the application
 *   PUT /api/v1/admin/app-roles/:clientId/users/:email            replace that person's explicit grants (ends their sessions: a demotion must bite)
 *   PUT /api/v1/admin/app-roles/:clientId/group-mappings          replace the whole "directory group -> role" mapping (applies to the next sign-in)
 *
 * Reading and writing belong to every console administrator (the same line GMS role grants draw). Only product clients are served here:
 * edams and gms keep their own flows, and the platform administrator can neither be granted a role nor be seen by this API. Each change
 * is validated against the application's role catalogue, written in one transaction WITH its audit row, and the application receives
 * the result as the `app_roles` claim at its next sign-in or token refresh. The catalogue itself is declared at registration
 * (PRODUCT_CLIENTS_JSON `roles`), never invented here.
 */
import express, { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { requireAdminJson } from '../../admin/requireAdmin.js';
import { writeAudit } from '../../admin/audit.js';
import { isPlatformAdminEmail } from '../../auth/platform-admin.js';
import { resolveAppRoles } from '../../auth/client-role-claims.js';
import { getGrantedRoles, setGrantedRoles } from '../../auth/client-user-roles.js';
import { revokeAllSessions } from '../../auth/revoke.js';
import { PRODUCT_CLIENT_ROLES } from '../../config.js';
import { pool } from '../../db/pool.js';
import { logger } from '../../logging/logger.js';
import type { PortalSession } from '../../portal/session.js';
import { issueAdminCsrf, validateAdminApiCsrf } from './admin.router.js';
import { sendError, sendOk } from './platform.router.js';

const requireAdmin = requireAdminJson(sendError);

const EmailSchema = z.string().trim().min(3).max(254).email();
const RolesBody = z.object({ roles: z.array(z.string().trim().min(1).max(64)).max(50) });
const MappingsBody = z.object({
  mappings: z
    .array(z.object({ groupDn: z.string().trim().min(1).max(512), roleName: z.string().trim().min(1).max(64) }))
    .max(500),
});

/** Only the applications registered through PRODUCT_CLIENTS_JSON are served here. */
const isProductClient = (clientId: string): boolean => PRODUCT_CLIENT_ROLES.some((c) => c.client_id === clientId);

export function appRolesRouter(): Router {
  const router = Router();
  router.use(express.json({ limit: '256kb' }));
  router.use(requireAdmin);

  router.param('clientId', (_req, res, next, clientId: string) => {
    if (!isProductClient(clientId)) {
      sendError(res, 404, 'ERR-CLIENT-NOT-FOUND', 'No such application.');
      return;
    }
    next();
  });

  const actorOf = (req: Request): string => ((req as Request & { adminSession?: PortalSession }).adminSession as PortalSession).email;

  // The product clients and their role catalogues, for the user page's "Application roles" panel. Clients come from the registration
  // (PRODUCT_CLIENTS_JSON); roles come from idp_client_roles, the catalogue a grant is validated against. An empty list is a normal answer.
  router.get('/', async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const ids = PRODUCT_CLIENT_ROLES.map((c) => c.client_id);
      const { rows } = ids.length
        ? await pool.query<{ client_id: string; role_name: string; display_name: string }>(
            'SELECT client_id, role_name, display_name FROM idp_client_roles WHERE client_id = ANY($1::text[]) ORDER BY sort_order ASC, role_name ASC',
            [ids],
          )
        : { rows: [] as Array<{ client_id: string; role_name: string; display_name: string }> };
      res.set('cache-control', 'no-store');
      sendOk(
        res,
        PRODUCT_CLIENT_ROLES.map((c) => ({
          clientId: c.client_id,
          name: c.name || c.client_id,
          roles: rows.filter((r) => r.client_id === c.client_id).map((r) => ({ name: r.role_name, label: r.display_name })),
        })),
      );
    } catch (err) {
      next(err);
    }
  });

  router.get('/:clientId', async (req: Request, res: Response, next: NextFunction) => {
    try {
      const clientId = String(req.params.clientId);
      const [roles, mappings, grants] = await Promise.all([
        pool.query<{ role_name: string; display_name: string }>(
          'SELECT role_name, display_name FROM idp_client_roles WHERE client_id = $1 ORDER BY sort_order ASC, role_name ASC',
          [clientId],
        ),
        pool.query<{ group_dn: string; role_name: string }>(
          'SELECT group_dn, role_name FROM idp_client_group_roles WHERE client_id = $1 ORDER BY group_dn ASC, role_name ASC',
          [clientId],
        ),
        pool.query<{ people: string }>('SELECT COUNT(DISTINCT email) AS people FROM idp_client_user_roles WHERE client_id = $1', [clientId]),
      ]);
      res.set('cache-control', 'no-store');
      sendOk(res, {
        clientId,
        roles: roles.rows.map((r) => ({ name: r.role_name, label: r.display_name })),
        groupMappings: mappings.rows.map((m) => ({ groupDn: m.group_dn, roleName: m.role_name })),
        peopleWithGrants: Number(grants.rows[0]?.people ?? 0),
        csrf: issueAdminCsrf(res),
      });
    } catch (err) {
      next(err);
    }
  });

  async function personFor(req: Request, res: Response): Promise<{ email: string; id: string; groups: string[] } | null> {
    const email = EmailSchema.safeParse(String(req.params.email ?? ''));
    if (!email.success) {
      sendError(res, 400, 'ERR-VALIDATION-FAILED', 'That is not a valid email address.', [{ field: 'email', message: 'Enter a valid email address.' }]);
      return null;
    }
    const address = email.data.toLowerCase();
    // The platform administrator is invisible here: asking about that address reads exactly like an address that does not exist.
    if (await isPlatformAdminEmail(address)) {
      sendError(res, 404, 'ERR-USER-NOT-FOUND', 'User not found');
      return null;
    }
    const { rows } = await pool.query<{ id: string }>('SELECT id FROM idp_users WHERE lower(email) = $1', [address]);
    if (!rows[0]) {
      sendError(res, 404, 'ERR-USER-NOT-FOUND', 'User not found');
      return null;
    }
    const { rows: groups } = await pool.query<{ group_dn: string }>('SELECT group_dn FROM idp_user_groups WHERE user_id = $1', [rows[0].id]);
    return { email: address, id: rows[0].id, groups: groups.map((g) => g.group_dn) };
  }

  router.get('/:clientId/users/:email', async (req: Request, res: Response, next: NextFunction) => {
    try {
      const person = await personFor(req, res);
      if (!person) return;
      const clientId = String(req.params.clientId);
      const [granted, effective] = await Promise.all([getGrantedRoles(person.email, clientId), resolveAppRoles(clientId, person.email, person.groups)]);
      res.set('cache-control', 'no-store');
      sendOk(res, { clientId, email: person.email, granted, effective, csrf: issueAdminCsrf(res) });
    } catch (err) {
      next(err);
    }
  });

  router.put('/:clientId/users/:email', async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (!validateAdminApiCsrf(req)) return sendError(res, 403, 'ERR-INVALID-CSRF', 'Invalid CSRF token');
      const person = await personFor(req, res);
      if (!person) return;
      const body = RolesBody.safeParse(req.body);
      if (!body.success) {
        return sendError(res, 400, 'ERR-VALIDATION-FAILED', 'Send { "roles": [role names] }.', [{ field: 'roles', message: 'Roles must be a list of role names.' }]);
      }
      const clientId = String(req.params.clientId);
      const before = await getGrantedRoles(person.email, clientId);
      const db = await pool.connect();
      try {
        await db.query('BEGIN');
        try {
          await setGrantedRoles(person.email, clientId, body.data.roles, actorOf(req), db);
        } catch (err) {
          await db.query('ROLLBACK');
          // An unknown role is the caller's mistake, said in words, never a 500.
          return sendError(res, 400, 'ERR-VALIDATION-FAILED', (err as Error).message.replace(/^Unknown role/, 'Unknown role'), [{ field: 'roles', message: 'One of these is not a role of this application.' }]);
        }
        const after = await getGrantedRolesOn(db, person.email, clientId);
        await writeAudit(req, actorOf(req), 'app_roles.user.set', `${clientId}:${person.email}`, { clientId, before, after }, db);
        await db.query('COMMIT');
      } catch (err) {
        await db.query('ROLLBACK').catch(() => undefined);
        throw err;
      } finally {
        db.release();
      }
      // A demotion must bite, so the person's sessions end (same rule as every other role or access change). Best effort and logged:
      // the change itself has committed.
      await revokeAllSessions(person.id, person.email).catch((err) => logger.error({ err, clientId }, '[idp:app-roles] session revoke after a role change failed'));
      const effective = await resolveAppRoles(clientId, person.email, person.groups);
      sendOk(res, { clientId, email: person.email, granted: await getGrantedRoles(person.email, clientId), effective, csrf: issueAdminCsrf(res) });
    } catch (err) {
      next(err);
    }
  });

  router.put('/:clientId/group-mappings', async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (!validateAdminApiCsrf(req)) return sendError(res, 403, 'ERR-INVALID-CSRF', 'Invalid CSRF token');
      const body = MappingsBody.safeParse(req.body);
      if (!body.success) {
        return sendError(res, 400, 'ERR-VALIDATION-FAILED', 'Send { "mappings": [{ "groupDn", "roleName" }] }.', [{ field: 'mappings', message: 'Mappings must be a list of group and role pairs.' }]);
      }
      const clientId = String(req.params.clientId);
      const unique = [...new Map(body.data.mappings.map((m) => [`${m.groupDn}\u0000${m.roleName}`, m])).values()];
      const db = await pool.connect();
      try {
        await db.query('BEGIN');
        const { rows: valid } = await db.query<{ role_name: string }>('SELECT role_name FROM idp_client_roles WHERE client_id = $1', [clientId]);
        const known = new Set(valid.map((r) => r.role_name));
        const unknown = [...new Set(unique.map((m) => m.roleName).filter((r) => !known.has(r)))];
        if (unknown.length) {
          await db.query('ROLLBACK');
          return sendError(res, 400, 'ERR-VALIDATION-FAILED', `Unknown role(s) for this application: ${unknown.join(', ')}`, [{ field: 'mappings', message: 'Every role must be one this application declares.' }]);
        }
        const { rows: beforeRows } = await db.query<{ group_dn: string; role_name: string }>(
          'SELECT group_dn, role_name FROM idp_client_group_roles WHERE client_id = $1 ORDER BY group_dn, role_name',
          [clientId],
        );
        await db.query('DELETE FROM idp_client_group_roles WHERE client_id = $1', [clientId]);
        for (const m of unique) {
          await db.query('INSERT INTO idp_client_group_roles (client_id, group_dn, role_name, created_by) VALUES ($1, $2, $3, $4)', [clientId, m.groupDn, m.roleName, actorOf(req)]);
        }
        await writeAudit(
          req,
          actorOf(req),
          'app_roles.groups.set',
          clientId,
          { clientId, before: beforeRows.map((r) => ({ groupDn: r.group_dn, roleName: r.role_name })), after: unique },
          db,
        );
        await db.query('COMMIT');
      } catch (err) {
        await db.query('ROLLBACK').catch(() => undefined);
        throw err;
      } finally {
        db.release();
      }
      sendOk(res, { clientId, groupMappings: unique, csrf: issueAdminCsrf(res) });
    } catch (err) {
      next(err);
    }
  });

  return router;
}

async function getGrantedRolesOn(db: { query: typeof pool.query }, email: string, clientId: string): Promise<string[]> {
  const { rows } = await db.query<{ role_name: string }>('SELECT role_name FROM idp_client_user_roles WHERE email = $1 AND client_id = $2 ORDER BY role_name ASC', [email, clientId]);
  return rows.map((r) => r.role_name);
}
