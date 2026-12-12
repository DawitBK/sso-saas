/**
 * Dev seed: two local top-level accounts (admin@examplecorp.com, master@examplecorp.com) + group membership, GMS role mapping, and app
 * entitlements, so the SSO flow and GMS bridge can be exercised without AD.
 *
 * DEVELOPMENT ONLY (2026-12-09). In production and the mirror (IDP_CONFIG.isProd) this refuses: the same work there overwrites real
 * administrators' passwords, so it lives behind the destructive-operation guard as `npm run admin:set-bootstrap-passwords:prod`
 * (scripts/set-bootstrap-admin-passwords.ts). The shared logic is src/db/bootstrap-admins.ts.
 *
 * Run: npm run db:seed:dev
 */
import { pool } from './pool.js';
import { IDP_CONFIG } from '../config.js';
import { seedBootstrapAdmins } from './bootstrap-admins.js';

async function main(): Promise<void> {
  if (IDP_CONFIG.isProd) {
    throw new Error(
      'Refusing: db:seed:dev is for development only. In production or the mirror use "npm run admin:set-bootstrap-passwords:prod" ' +
        '(or :mirror): it is a dry run unless --execute and needs I_UNDERSTAND_THIS_DESTROYS=<database name> and a verified backup.',
    );
  }
  await seedBootstrapAdmins();
  await pool.end();
}

main().catch((err) => {
  // eslint-disable-next-line no-console
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
