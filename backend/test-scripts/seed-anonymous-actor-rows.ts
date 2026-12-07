/**
 * DEV ONLY. Writes three chain-valid audit rows under the anonymous actor ('platform'), the name the platform administrator's own actions are
 * recorded under, so the visibility rule can be watched in a real browser on a database that cannot hold a platform administrator.
 * The rows are real chain entries (written through writeAudit) and are never removed. Refuses outside the dev database.
 *
 *   cd SSO/backend && npx tsx test-scripts/seed-anonymous-actor-rows.ts
 */
import type { Request } from 'express';
import { IDP_CONFIG } from '../src/config.js';
import { pool } from '../src/db/pool.js';
import { ANONYMOUS_ACTOR } from '../src/auth/platform-admin.js';
import { writeAudit } from '../src/admin/audit.js';

async function main(): Promise<void> {
  const { rows } = await pool.query<{ db: string }>('SELECT current_database() AS db');
  if (rows[0]!.db !== 'idp') throw new Error(`Refused: this writes demo rows and runs only on the dev database "idp", not "${rows[0]!.db}".`);
  void IDP_CONFIG;
  const req = { get: () => 'dev-seed', ip: '127.0.0.1', headers: {}, socket: { remoteAddress: '127.0.0.1' } } as unknown as Request;
  await writeAudit(req, ANONYMOUS_ACTOR, 'settings.change', 'password.minLength', { value: 10, note: 'dev visibility fixture' });
  // An action nothing else ever writes, so the action drop-down can be checked for it.
  await writeAudit(req, ANONYMOUS_ACTOR, 'fixture.hidden_only', 'dev', { note: 'dev visibility fixture' });
  await writeAudit(req, ANONYMOUS_ACTOR, 'group.entitlements', 'CN=EDAMS_Users,OU=Groups,DC=examplecorp,DC=com', { note: 'dev visibility fixture' });
  const { rows: seen } = await pool.query<{ n: string }>(`SELECT COUNT(*)::text AS n FROM idp_admin_audit WHERE actor_email = $1`, [ANONYMOUS_ACTOR]);
  console.log(`wrote 3 rows; the dev chain now holds ${seen[0]!.n} rows under the anonymous actor`);
  await pool.end();
}
main().catch((e) => { console.error(String(e.message ?? e)); process.exit(1); });
