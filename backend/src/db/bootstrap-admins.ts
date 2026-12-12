/**
 * The two bootstrap administrator accounts (admin@examplecorp.com, master@examplecorp.com): create them, or OVERWRITE THEIR PASSWORD when they
 * exist, put them in the administrators' group, map that group to GMS super_admin and entitle it to both apps.
 *
 * Two entry points use this, on purpose with different names:
 *  - src/db/seed-dev.ts (npm run db:seed:dev): development only, refuses in production and the mirror.
 *  - scripts/set-bootstrap-admin-passwords.ts (npm run admin:set-bootstrap-passwords:prod | :mirror): production, behind the destructive-operation
 *    guard (dry run by default, I_UNDERSTAND_THIS_DESTROYS=<database>, a verified dump, row counts). It used to be `db:seed:dev:prod`, a name that read
 *    like a setup command while it reset real administrators' passwords.
 */
import { pool } from './pool.js';
import { hashPassword } from '../auth/password.js';
import { IDP_CONFIG } from '../config.js';

export const ADMIN_GROUP = 'CN=EDAMS_Admins,OU=Groups,DC=examplecorp,DC=com';

// Both accounts land in ADMIN_GROUP, which already carries top-level access on
// both relying parties without any extra per-user wiring: GMS maps it to
// super_admin below, and DMS's own idp_role_mappings (seeded by
// db:seed:reference, relying_party='edams') maps it to SYSTEM_ADMIN.
export const ACCOUNTS = [
  {
    email: process.env.SEED_ADMIN_EMAIL ?? 'admin@examplecorp.com',
    password: process.env.SEED_ADMIN_PASSWORD ?? 'demo',
    devDefaultPassword: 'demo',
    familyName: 'Administrator',
  },
  {
    // A second, distinct top-level account: mirrors the one manually seeded directly on the live server during the
    // 2026-08-02 infra audit (SERVER-INFRASTRUCTURE-AUDIT.md section 8), now a permanent part of the seed.
    email: process.env.SEED_MASTER_EMAIL ?? 'master@examplecorp.com',
    password: process.env.SEED_MASTER_PASSWORD ?? 'MasterTest#2026!',
    devDefaultPassword: 'MasterTest#2026!',
    familyName: 'Master',
  },
];

async function seedAccount(email: string, familyName: string, password: string): Promise<string> {
  const pwd = await hashPassword(password);
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active)
     VALUES ($1, TRUE, 'System', $2, $3, 'local', TRUE)
     ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash, email_verified = TRUE
     RETURNING id`,
    [email, familyName, pwd],
  );
  const userId = rows[0].id;

  await pool.query(
    `INSERT INTO idp_user_groups (user_id, group_dn) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
    [userId, ADMIN_GROUP],
  );

  return userId;
}

/** Refuses a production run that would still carry a password published in this repository's git history, whoever runs it. */
export function assertNoPublicDefaultPasswords(): void {
  for (const { email, password, devDefaultPassword } of ACCOUNTS) {
    if (IDP_CONFIG.isProd && password === devDefaultPassword) {
      throw new Error(
        `Refusing to seed ${email} with its public dev default password in production — ` +
          `set the matching SEED_*_PASSWORD env var to a real password before running this against prod.`,
      );
    }
  }
}

export async function seedBootstrapAdmins(): Promise<void> {
  for (const { email, familyName, password } of ACCOUNTS) {
    const userId = await seedAccount(email, familyName, password);
    // The password is never printed in production: it is a real one.
    // eslint-disable-next-line no-console
    console.log(`Set local user ${email} (id=${userId}) with group ${ADMIN_GROUP}${IDP_CONFIG.isProd ? '' : ` / ${password}`}`);
  }

  // GMS: EDAMS_Admins → super_admin (super role → no office_id required).
  await pool.query(
    `INSERT INTO idp_gms_role_mappings (group_dn, role_name) VALUES ($1, 'super_admin') ON CONFLICT DO NOTHING`,
    [ADMIN_GROUP],
  );

  // Portal entitlements (which apps this group may open): group-level, so shared by every account in ADMIN_GROUP.
  for (const rp of ['edams', 'gms']) {
    await pool.query(
      `INSERT INTO idp_app_entitlements (relying_party, group_dn) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [rp, ADMIN_GROUP],
    );
  }
}
