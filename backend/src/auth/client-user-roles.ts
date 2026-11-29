/**
 * Per-user client-scoped role grants (directive §6.3 follow-up to
 * idp_client_roles / migration 009). This is the "grant a role directly to
 * one person" mechanism the AD-group mapping (idp_gms_role_mappings) can't
 * express — an admin action, or a first-run backfill, writes here; role
 * resolution at login reads it before falling back to group mapping.
 */

import type { PoolClient } from 'pg';
import { pool } from '../db/pool.js';

export interface ClientUserRoleGrant {
  email: string;
  clientId: string;
  roleName: string;
  grantedBy: string;
  grantedAt: string;
}

/**
 * Current per-user grants for one user + client. An empty array means "no
 * explicit grant" — resolution falls through to group mapping / default,
 * same as if the row never existed. There is no separate "explicitly zero
 * roles" state: revoking every grant is exactly the same as never granting
 * one, which is the simpler and more useful semantic (it re-exposes
 * whatever the group mapping or default would otherwise say).
 */
export async function getGrantedRoles(email: string, clientId: string): Promise<string[]> {
  const { rows } = await pool.query<{ role_name: string }>(
    'SELECT role_name FROM idp_client_user_roles WHERE email = $1 AND client_id = $2 ORDER BY role_name ASC',
    [email.toLowerCase(), clientId],
  );
  return rows.map((r) => r.role_name);
}

/**
 * Replace this user's entire grant set for a client — matches GMS's own
 * admin endpoint semantics (`PATCH /:id/roles` replaces the whole set, not
 * an incremental add/remove). Validates every role name against the
 * `idp_client_roles` catalog for this client before writing anything.
 */
export async function setGrantedRoles(
  email: string,
  clientId: string,
  roles: string[],
  grantedBy: string,
  /** An already-open, already-BEGIN'd client: the grant then joins the caller's transaction (so a change and its audit row commit together)
   *  and BEGIN/COMMIT/ROLLBACK are left entirely to the caller. Omit it for the original behaviour: this function opens and commits its own. */
  existingClient?: PoolClient,
): Promise<void> {
  const normalizedEmail = email.toLowerCase();
  const uniqueRoles = Array.from(new Set(roles));

  const ownsTransaction = !existingClient;
  const client = existingClient ?? (await pool.connect());
  try {
    if (ownsTransaction) await client.query('BEGIN');

    if (uniqueRoles.length > 0) {
      const { rows: valid } = await client.query<{ role_name: string }>(
        'SELECT role_name FROM idp_client_roles WHERE client_id = $1 AND role_name = ANY($2)',
        [clientId, uniqueRoles],
      );
      const validNames = new Set(valid.map((r) => r.role_name));
      const unknown = uniqueRoles.filter((r) => !validNames.has(r));
      if (unknown.length > 0) {
        throw new Error(`Unknown role(s) for client "${clientId}": ${unknown.join(', ')}`);
      }
    }

    await client.query(
      'DELETE FROM idp_client_user_roles WHERE email = $1 AND client_id = $2',
      [normalizedEmail, clientId],
    );

    // One statement for the whole set (not one per role): the identity event feed writes one event per statement, so replacing a person's
    // roles is one event for the removal and one for the new set, however many roles there are.
    if (uniqueRoles.length > 0) {
      await client.query(
        `INSERT INTO idp_client_user_roles (email, client_id, role_name, granted_by)
         SELECT $1, $2, r, $4 FROM unnest($3::text[]) AS r`,
        [normalizedEmail, clientId, uniqueRoles, grantedBy],
      );
    }

    if (ownsTransaction) await client.query('COMMIT');
  } catch (err) {
    if (ownsTransaction) await client.query('ROLLBACK');
    throw err;
  } finally {
    if (ownsTransaction) client.release();
  }
}

/** List every per-user grant for a client (admin console listing). */
export async function listGrantedRolesForClient(clientId: string): Promise<ClientUserRoleGrant[]> {
  const { rows } = await pool.query<{
    email: string;
    client_id: string;
    role_name: string;
    granted_by: string;
    granted_at: string;
  }>(
    'SELECT email, client_id, role_name, granted_by, granted_at FROM idp_client_user_roles WHERE client_id = $1 ORDER BY email ASC, role_name ASC',
    [clientId],
  );
  return rows.map((r) => ({
    email: r.email,
    clientId: r.client_id,
    roleName: r.role_name,
    grantedBy: r.granted_by,
    grantedAt: r.granted_at,
  }));
}
