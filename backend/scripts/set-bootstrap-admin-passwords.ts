/**
 * Creates the two bootstrap administrators in a production or mirror database, or OVERWRITES THEIR PASSWORDS when they already exist.
 * (Until 2026-12-09 this was `npm run db:seed:dev:prod`: a seed-sounding name for a password reset. That name now only refuses.)
 *
 * Guarded by scripts/lib/destructive-guard.cjs: a DRY RUN unless --execute; with --execute in production it needs
 * I_UNDERSTAND_THIS_DESTROYS=<database name>, a verified pg_dump of the database newer than 24 hours in BACKUP_DIR (or --dump-first),
 * SEED_ADMIN_PASSWORD and SEED_MASTER_PASSWORD set to real passwords (the public dev defaults are refused), and it writes a before/after
 * row count of every table next to the dump.
 *
 * First install of a new server (nothing to lose yet, so the dump is of an empty database):
 *   $env:SEED_ADMIN_PASSWORD = "<real>"; $env:SEED_MASTER_PASSWORD = "<real>"; $env:I_UNDERSTAND_THIS_DESTROYS = "idpprod"
 *   npm run admin:set-bootstrap-passwords:prod -- --execute --dump-first
 */
import { pool } from '../src/db/pool.js';
import { IDP_CONFIG } from '../src/config.js';
import { assertNoPublicDefaultPasswords, seedBootstrapAdmins } from '../src/db/bootstrap-admins.js';
import { beginDestructive, runGuarded } from './lib/destructive-guard.cjs';

async function main(): Promise<void> {
  // Before the guard, so a refusal costs no dump: a production run may not carry a password published in this repository.
  assertNoPublicDefaultPasswords();
  const guard = await beginDestructive({
    script: 'set-bootstrap-admin-passwords',
    what: 'create the two bootstrap administrators, or overwrite their passwords if they exist',
    connection: IDP_CONFIG.databaseUrl,
    query: (sql: string) => pool.query(sql),
    // This command exists for production and the mirror. On a development database it is the same as db:seed:dev: no ceremony.
    nodeEnv: IDP_CONFIG.isProd ? 'production' : process.env.NODE_ENV,
    productionOnly: true,
  });
  if (!guard.execute) {
    await pool.end();
    return;
  }
  await seedBootstrapAdmins();
  await guard.finish();
  await pool.end();
}

runGuarded(main);
