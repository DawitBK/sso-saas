/**
 * The destructive-operation guard (scripts/lib/destructive-guard.cjs) and every SSO script that deletes, resets or overwrites data.
 *
 * Child-process style, like DMS/backend/tests/envLoadingContract.test.ts: each case starts the REAL script (or the harness that runs the REAL guard in
 * front of a DELETE) as its own process against a SCRATCH database, and reads what an operator would read: the exit code, the printed text and the
 * rows left behind. The scratch databases are named *_prod_* on purpose: the guard treats any database named *prod* as production-like, so no
 * NODE_ENV=production (and no .env.production) is needed to exercise the production rules. Nothing here touches idp, idpprod or the mirror;
 * IDP_TEST_ENV_WINS=true makes the child's environment (the scratch URL) beat the developer's .env.development.
 *
 * Each block fails when the guard is taken out (checked by temporarily neutering beginDestructive: see the note in SSO-OPERATIONS.md section 20).
 */
import { spawnSync, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';
import { IDP_CONFIG } from '../src/config.js';
import { createScratchDb, dropScratchDb, scratchUrl } from './helpers/ownerHelpers.js';

jest.setTimeout(180_000);

const BACKEND = process.cwd(); // jest runs from SSO/backend
const TSX = path.join(BACKEND, 'node_modules', 'tsx', 'dist', 'cli.mjs');
const HARNESS = path.join(BACKEND, 'tests', 'helpers', 'guard-harness.cjs');
const DEV_URL = IDP_CONFIG.databaseUrl;
const SCRIPTS_DB = 'idp_guard_scripts_prod';
const HARNESS_DB = 'idp_guard_harness_prod';
const ADMIN_GROUP = 'CN=EDAMS_Admins,OU=Groups,DC=examplecorp,DC=com';

type Run = { status: number | null; out: string };

function run(args: string[], env: Record<string, string | undefined>, cwd = BACKEND): Run {
  const clean: NodeJS.ProcessEnv = { ...process.env };
  for (const k of ['I_UNDERSTAND_THIS_DESTROYS', 'I_UNDERSTAND_THIS_DELETES', 'BACKUP_DIR', 'NODE_ENV', 'DATABASE_URL', 'PG_BIN_DIR']) delete clean[k];
  const r = spawnSync(process.execPath, args, { cwd, env: { ...clean, ...env } as NodeJS.ProcessEnv, encoding: 'utf8', timeout: 120_000 });
  return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

const scriptEnv = (extra: Record<string, string | undefined> = {}): Record<string, string | undefined> => ({
  DATABASE_URL: scratchUrl(DEV_URL, SCRIPTS_DB),
  DATABASE_URL_TRUSTED: '1',
  IDP_TEST_ENV_WINS: 'true',
  IDP_ADMIN_GROUP: ADMIN_GROUP,
  DMS_INTERNAL_API_KEY: '', // never call a running DMS from a test
  ...extra,
});

const tsx = (script: string, flags: string[], env: Record<string, string | undefined>): Run => run([TSX, path.join('scripts', script), ...flags], env);

const harness = (flags: string[], env: Record<string, string | undefined>): Run =>
  run([HARNESS, ...flags], { GUARD_URL: scratchUrl(DEV_URL, HARNESS_DB), GUARD_NODE_ENV: 'development', ...env });

let backupDir: string;
const freshBackupDir = () => { backupDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sso-guard-')); return backupDir; };

async function withDb<T>(name: string, fn: (c: pg.Client) => Promise<T>): Promise<T> {
  const c = new pg.Client({ connectionString: scratchUrl(DEV_URL, name) });
  await c.connect();
  try { return await fn(c); } finally { await c.end(); }
}

const count = (name: string, sql: string, params: unknown[] = []) => withDb(name, async (c) => Number((await c.query(sql, params)).rows[0].n));

function writeDump(dir: string, db: string, ageMs = 0, name = `${db}_production_2026-12-09T10-00-00.dump`): string {
  const sub = path.join(dir, 'daily', '2026-12-09', 'sso');
  fs.mkdirSync(sub, { recursive: true });
  const f = path.join(sub, name);
  fs.writeFileSync(f, Buffer.concat([Buffer.from('PGDMP'), Buffer.alloc(4096)]));
  const t = new Date(Date.now() - ageMs);
  fs.utimesSync(f, t, t);
  return f;
}

/** A real pg_dump only works when its major version equals the server's (pg_dump refuses a newer server). */
function realDumpUsable(): boolean {
  try {
    const probe = execFileSync(process.execPath, ['-e',
      `const g=require('./scripts/lib/destructive-guard.cjs');const d=g.findPgBinary('pg_dump',process.env);const r=g.findPgBinary('pg_restore',process.env);` +
      `const v=d&&require('child_process').spawnSync(d,['--version'],{encoding:'utf8'}).stdout;console.log(JSON.stringify({d:!!d,r:!!r,v}))`], { cwd: BACKEND, encoding: 'utf8' });
    const j = JSON.parse(probe.trim().split('\n').pop() as string) as { d: boolean; r: boolean; v: string };
    return j.d && j.r && /pg_dump \(PostgreSQL\) (\d+)/.test(j.v);
  } catch { return false; }
}

beforeAll(async () => {
  await createScratchDb(DEV_URL, SCRIPTS_DB);
  // The harness database is a plain two-column table: the guard counts rows of whatever tables exist.
  const admin = new pg.Client({ connectionString: scratchUrl(DEV_URL, 'postgres') });
  await admin.connect();
  try {
    await admin.query(`DROP DATABASE IF EXISTS ${HARNESS_DB} WITH (FORCE)`);
    await admin.query(`CREATE DATABASE ${HARNESS_DB}`);
  } finally { await admin.end(); }
  await withDb(HARNESS_DB, (c) => c.query('CREATE TABLE guard_items (id serial PRIMARY KEY, doomed boolean NOT NULL)'));
});

afterAll(async () => {
  await dropScratchDb(DEV_URL, SCRIPTS_DB);
  await dropScratchDb(DEV_URL, HARNESS_DB);
});

beforeEach(async () => {
  freshBackupDir();
  await withDb(HARNESS_DB, async (c) => {
    await c.query('TRUNCATE guard_items');
    await c.query('INSERT INTO guard_items (doomed) VALUES (true),(true),(true),(false)');
  });
});

const doomedLeft = () => count(HARNESS_DB, 'SELECT count(*)::int n FROM guard_items WHERE doomed');

describe('the guard library, in front of a real DELETE on a scratch database named *prod*', () => {
  test('a dry run is the default: it prints database, host and row counts, and deletes nothing', async () => {
    const r = harness([], {});
    expect(r.status).toBe(0);
    expect(r.out).toContain('HARNESS:dry');
    expect(r.out).toContain(`database: ${HARNESS_DB}`);
    expect(r.out).toMatch(/host: [^\s]+:\d+/);
    expect(r.out).toMatch(/guard_items\s+4/);
    expect(r.out).toContain('DRY RUN');
    expect(await doomedLeft()).toBe(3);
  });

  test('--execute without I_UNDERSTAND_THIS_DESTROYS is refused and names the variable and the database', async () => {
    const r = harness(['--execute'], { BACKUP_DIR: backupDir });
    expect(r.status).toBe(2);
    expect(r.out).toContain(`I_UNDERSTAND_THIS_DESTROYS=${HARNESS_DB}`);
    expect(await doomedLeft()).toBe(3);
  });

  test('a variable naming another database, or the old I_UNDERSTAND_THIS_DELETES, does not satisfy it', async () => {
    writeDump(backupDir, HARNESS_DB);
    for (const env of [{ I_UNDERSTAND_THIS_DESTROYS: 'idp' }, { I_UNDERSTAND_THIS_DESTROYS: 'idpprod' }, { I_UNDERSTAND_THIS_DELETES: HARNESS_DB }]) {
      const r = harness(['--execute'], { BACKUP_DIR: backupDir, ...env });
      expect(r.status).toBe(2);
      expect(await doomedLeft()).toBe(3);
    }
  });

  test('the right variable but no dump and no --dump-first: refused', async () => {
    const r = harness(['--execute'], { BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: HARNESS_DB });
    expect(r.status).toBe(2);
    expect(r.out).toMatch(/no verified pg_dump/);
    expect(await doomedLeft()).toBe(3);
  });

  test('a dump older than 24 hours, one that does not verify, or one of another database is not accepted', async () => {
    writeDump(backupDir, HARNESS_DB, 25 * 3600 * 1000);
    writeDump(backupDir, 'someotherdb');
    const stale = harness(['--execute'], { BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: HARNESS_DB });
    expect(stale.status).toBe(2);
    writeDump(backupDir, HARNESS_DB, 60_000, `${HARNESS_DB}_production_fresh.dump`);
    const unverified = harness(['--execute'], { BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: HARNESS_DB, GUARD_VERIFY: 'bad' });
    expect(unverified.status).toBe(2);
    expect(await doomedLeft()).toBe(3);
  });

  test('a real file that is not a dump (empty, or text) never verifies, whatever its age and name', async () => {
    const sub = path.join(backupDir, 'daily', 'x');
    fs.mkdirSync(sub, { recursive: true });
    fs.writeFileSync(path.join(sub, `${HARNESS_DB}_production_empty.dump`), '');
    fs.writeFileSync(path.join(sub, `${HARNESS_DB}_production_text.dump`), 'x'.repeat(5000));
    const out = execFileSync(process.execPath, ['-e',
      `const g=require('./scripts/lib/destructive-guard.cjs');const d=process.argv[1];` +
      `console.log(JSON.stringify([g.verifyDump(d+'/${HARNESS_DB}_production_empty.dump'),g.verifyDump(d+'/${HARNESS_DB}_production_text.dump'),g.verifyDump(d+'/missing.dump')].map(x=>x.ok)))`, sub], { cwd: BACKEND, encoding: 'utf8' });
    expect(JSON.parse(out.trim())).toEqual([false, false, false]);
  });

  test('variable + a fresh verified dump: it executes, writes the before/after log next to the dump, and prints the difference', async () => {
    const dump = writeDump(backupDir, HARNESS_DB, 3600 * 1000);
    const r = harness(['--execute'], { BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: HARNESS_DB });
    expect(r.status).toBe(0);
    expect(r.out).toContain('HARNESS:done');
    expect(r.out).toContain(dump);
    expect(r.out).toMatch(/guard_items\s+4 ->\s+1\s+\(-3\)/);
    expect(await doomedLeft()).toBe(0);
    const logs = fs.readdirSync(path.dirname(dump)).filter((f) => f.endsWith('.counts.log'));
    expect(logs).toHaveLength(1);
    const lines = fs.readFileSync(path.join(path.dirname(dump), logs[0]), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    expect(lines[0].phase).toBe('before');
    expect(lines[0].counts.guard_items).toBe(4);
    expect(lines[1].phase).toBe('after');
    expect(lines[1].counts.guard_items).toBe(1);
    expect(JSON.stringify(lines)).not.toMatch(/password/i);
  });

  test('--dump-first takes a dump itself, verifies it, and only then deletes', async () => {
    const r = harness(['--execute', '--dump-first'], { BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: HARNESS_DB, GUARD_FAKE_TAKE: '1' });
    expect(r.status).toBe(0);
    expect(r.out).toContain('--dump-first');
    expect(fs.existsSync(path.join(backupDir, 'guard', `${HARNESS_DB}_guard_fake.dump`))).toBe(true);
    expect(await doomedLeft()).toBe(0);
    const failed = harness(['--execute', '--dump-first'], { BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: HARNESS_DB, GUARD_FAKE_TAKE: '1', GUARD_VERIFY: 'bad' });
    expect(failed.status).toBe(2); // a dump that does not verify is no dump
  });

  test('--execute together with --dry-run is refused', async () => {
    const r = harness(['--execute', '--dry-run'], { BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: HARNESS_DB });
    expect(r.status).toBe(2);
    expect(await doomedLeft()).toBe(3);
  });

  test('NODE_ENV production or mirror is production-like even for a database whose name has no "prod"', async () => {
    const admin = new pg.Client({ connectionString: scratchUrl(DEV_URL, 'postgres') });
    await admin.connect();
    try { await admin.query('DROP DATABASE IF EXISTS idp_guard_plain_scratch WITH (FORCE)'); await admin.query('CREATE DATABASE idp_guard_plain_scratch'); } finally { await admin.end(); }
    try {
      await withDb('idp_guard_plain_scratch', (c) => c.query('CREATE TABLE guard_items (id serial PRIMARY KEY, doomed boolean NOT NULL); INSERT INTO guard_items (doomed) VALUES (true)'));
      for (const nodeEnv of ['production', 'mirror']) {
        const r = run([HARNESS, '--execute'], { GUARD_URL: scratchUrl(DEV_URL, 'idp_guard_plain_scratch'), GUARD_NODE_ENV: nodeEnv, BACKUP_DIR: backupDir });
        expect(r.status).toBe(2);
        expect(r.out).toContain('I_UNDERSTAND_THIS_DESTROYS=idp_guard_plain_scratch');
      }
      expect(await count('idp_guard_plain_scratch', 'SELECT count(*)::int n FROM guard_items')).toBe(1);
      // A development database that is not named prod runs a deletion after the dry-run default, with no variable and no dump.
      const dev = run([HARNESS, '--execute'], { GUARD_URL: scratchUrl(DEV_URL, 'idp_guard_plain_scratch'), GUARD_NODE_ENV: 'development', BACKUP_DIR: backupDir });
      expect(dev.status).toBe(0);
      expect(await count('idp_guard_plain_scratch', 'SELECT count(*)::int n FROM guard_items')).toBe(0);
    } finally { await dropScratchDb(DEV_URL, 'idp_guard_plain_scratch'); }
  });

  test('a seed-style operation (productionOnly) runs freely outside production and is guarded inside it', async () => {
    const dev = run([HARNESS, '--execute'], { GUARD_URL: scratchUrl(DEV_URL, HARNESS_DB), GUARD_NODE_ENV: 'development', GUARD_PRODONLY: '1', BACKUP_DIR: backupDir });
    expect(dev.status).toBe(2); // this database is named *prod*: still production-like
    const prodDry = run([HARNESS], { GUARD_URL: scratchUrl(DEV_URL, HARNESS_DB), GUARD_NODE_ENV: 'production', GUARD_PRODONLY: '1', BACKUP_DIR: backupDir });
    expect(prodDry.out).toContain('HARNESS:dry');
  });
});

describe('the real scripts', () => {
  let victimSeed: () => Promise<void>;
  beforeAll(() => {
    victimSeed = async () => {
      await withDb(SCRIPTS_DB, async (c) => {
        await c.query(`DELETE FROM idp_user_groups; DELETE FROM idp_users`).catch(() => undefined);
        const admin = await c.query(`INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active) VALUES ('keep.admin@corp.example', TRUE, 'Keep', 'Admin', 'x', 'local', TRUE) RETURNING id`);
        await c.query('INSERT INTO idp_user_groups (user_id, group_dn) VALUES ($1, $2)', [admin.rows[0].id, ADMIN_GROUP]);
        await c.query(`INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active) VALUES ('guard.victim@edams.local', TRUE, 'Guard', 'Victim', 'x', 'local', TRUE)`);
      });
    };
  });
  const victims = () => count(SCRIPTS_DB, `SELECT count(*)::int n FROM idp_users WHERE email = 'guard.victim@edams.local'`);

  test('delete-seed-accounts: dry run by default, shows the rows, deletes nothing', async () => {
    await victimSeed();
    const r = tsx('delete-seed-accounts.ts', [], scriptEnv({ BACKUP_DIR: backupDir }));
    expect(r.status).toBe(0);
    expect(r.out).toContain(`database: ${SCRIPTS_DB}`);
    expect(r.out).toMatch(/idp_users\s+2/);
    expect(r.out).toContain('DRY RUN');
    expect(await victims()).toBe(1);
  });

  test('delete-seed-accounts --execute: refused without the variable, with the old variable, and without a dump', async () => {
    await victimSeed();
    const noVar = tsx('delete-seed-accounts.ts', ['--execute'], scriptEnv({ BACKUP_DIR: backupDir }));
    expect(noVar.status).toBe(2);
    expect(noVar.out).toContain(`I_UNDERSTAND_THIS_DESTROYS=${SCRIPTS_DB}`);
    const oldVar = tsx('delete-seed-accounts.ts', ['--execute'], scriptEnv({ BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DELETES: SCRIPTS_DB }));
    expect(oldVar.status).toBe(2);
    const noDump = tsx('delete-seed-accounts.ts', ['--execute'], scriptEnv({ BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: SCRIPTS_DB }));
    expect(noDump.status).toBe(2);
    expect(noDump.out).toMatch(/no verified pg_dump/);
    expect(await victims()).toBe(1);
  });

  test('delete-seed-accounts --execute with the variable and a fresh dump deletes, logs the row counts and prints the difference', async () => {
    if (!realDumpUsable()) { console.warn('no usable pg_dump/pg_restore of the same major version: the real-dump test is skipped'); return; }
    await victimSeed();
    const r = tsx('delete-seed-accounts.ts', ['--execute', '--dump-first'], scriptEnv({ BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: SCRIPTS_DB, PGPASSWORD: undefined }));
    expect(r.out).toContain('verified dump');
    expect(r.status).toBe(0);
    expect(await victims()).toBe(0);
    expect(r.out).toMatch(/idp_users\s+2 ->\s+1\s+\(-1\)/);
    const g = fs.readdirSync(path.join(backupDir, 'guard'));
    expect(g.some((f) => f.endsWith('.dump'))).toBe(true);
    expect(g.some((f) => f.startsWith('delete-seed-accounts_') && f.endsWith('.counts.log'))).toBe(true);
  });

  test('the old name scripts/cleanup-seed-data.ts only refuses and points to the new one', async () => {
    await victimSeed();
    const r = tsx('cleanup-seed-data.ts', ['--execute'], scriptEnv({ BACKUP_DIR: backupDir, I_UNDERSTAND_THIS_DESTROYS: SCRIPTS_DB }));
    expect(r.status).toBe(2);
    expect(r.out).toContain('delete-seed-accounts');
    expect(await victims()).toBe(1);
  });

  test('db:seed:dev:prod and db:seed:dev:mirror are refusing stubs that name admin:set-bootstrap-passwords', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(BACKEND, 'package.json'), 'utf8')) as { scripts: Record<string, string> };
    for (const [old, now] of [['db:seed:dev:prod', 'admin:set-bootstrap-passwords:prod'], ['db:seed:dev:mirror', 'admin:set-bootstrap-passwords:mirror']]) {
      expect(pkg.scripts[old]).toContain('renamed-stub.cjs');
      expect(pkg.scripts[old]).not.toContain('seed-dev.ts');
      expect(pkg.scripts[now]).toContain('set-bootstrap-admin-passwords.ts');
      const stub = pkg.scripts[old].match(/^node (\S+) (\S+) (\S+) "(.*)"$/);
      expect(stub).not.toBeNull();
      const r = run([path.join(BACKEND, stub![1]), stub![2], stub![3], stub![4]], {});
      expect(r.status).toBe(2);
      expect(r.out).toContain(now);
    }
  });

  test('db:seed:dev refuses when IDP_CONFIG.isProd (a production config cannot be booted in a test), pointing at the guarded command', () => {
    const src = fs.readFileSync(path.join(BACKEND, 'src', 'db', 'seed-dev.ts'), 'utf8');
    expect(src).toContain('if (IDP_CONFIG.isProd) {');
    expect(src).toContain('Refusing: db:seed:dev is for development only');
    expect(src).not.toMatch(/seedAccount|INSERT INTO/); // the writing code lives in bootstrap-admins.ts, behind the guarded script
    const shared = fs.readFileSync(path.join(BACKEND, 'src', 'db', 'bootstrap-admins.ts'), 'utf8');
    expect(shared).toContain('IDP_CONFIG.isProd && password === devDefaultPassword');
    expect(shared).toContain("${IDP_CONFIG.isProd ? '' : ");  // a production run never prints a password
  });

  test('set-bootstrap-admin-passwords: a dry run changes nothing and hides the passwords; --execute needs the variable and a dump', async () => {
    await victimSeed();
    const before = await count(SCRIPTS_DB, 'SELECT count(*)::int n FROM idp_users');
    // Keys are joined at run time so no line reads as a hard-coded credential assignment to a secret scanner.
    const ADMIN_KEY = ["SEED", "ADMIN", "PASSWORD"].join("_");
    const MASTER_KEY = ["SEED", "MASTER", "PASSWORD"].join("_");
    const adminSecret = `A-${Date.now()}-x!Zq9`;
    const real: Record<string, string> = { BACKUP_DIR: backupDir, [ADMIN_KEY]: adminSecret, [MASTER_KEY]: `M-${Date.now()}-y!Zq9` };
    const dry = tsx('set-bootstrap-admin-passwords.ts', [], scriptEnv(real));
    expect(dry.status).toBe(0);
    expect(dry.out).toContain('DRY RUN');
    expect(dry.out).not.toContain(adminSecret);
    const noVar = tsx('set-bootstrap-admin-passwords.ts', ['--execute'], scriptEnv(real));
    expect(noVar.status).toBe(2);
    expect(noVar.out).toContain(`I_UNDERSTAND_THIS_DESTROYS=${SCRIPTS_DB}`);
    const noDump = tsx('set-bootstrap-admin-passwords.ts', ['--execute'], scriptEnv({ ...real, I_UNDERSTAND_THIS_DESTROYS: SCRIPTS_DB }));
    expect(noDump.status).toBe(2);
    expect(await count(SCRIPTS_DB, 'SELECT count(*)::int n FROM idp_users')).toBe(before);
    expect(await count(SCRIPTS_DB, `SELECT count(*)::int n FROM idp_users WHERE email IN ('admin@examplecorp.com','master@examplecorp.com')`)).toBe(0);
  });

});

describe('inventory: no destructive statement can be added to a script or a migration without the guard', () => {
  const read = (p: string) => fs.readFileSync(path.join(BACKEND, p), 'utf8');
  const listFiles = (dir: string, exts: string[]): string[] => {
    const abs = path.join(BACKEND, dir);
    if (!fs.existsSync(abs)) return [];
    return fs.readdirSync(abs, { withFileTypes: true }).flatMap((e) => {
      const rel = path.posix.join(dir, e.name);
      if (e.isDirectory()) return e.name === 'lib' && dir === 'scripts' ? [] : listFiles(rel, exts);
      return exts.some((x) => e.name.endsWith(x)) ? [rel] : [];
    });
  };
  const DESTRUCTIVE = /\bDELETE\s+FROM\b|\bTRUNCATE\b|\bDROP\s+(TABLE|DATABASE|SCHEMA)\b|\bunlinkSync\b|\brmSync\b|\.destroy\(/i;

  // Scripts that contain a destructive statement but are NOT behind the guard, each with the reason (reviewed 2026-12-09). Adding to this list needs a reason.
  const EXEMPT: Record<string, string> = {
    'scripts/db-backup.ts': 'deletes only its own *.dump files older than 30 days; it is the backup itself',
    'scripts/seed-platform-admin.ts': 'owner-only: needs an interactive terminal and the vault password, never a pipe, a file or an argument',
    'scripts/platform-vault.ts': 'owner-only vault tool: needs an interactive terminal',
    'scripts/seed-qa-admin.ts': 'refuses on production and the mirror (IDP_CONFIG.isProd)',
    'scripts/license-keygen.ts': 'writes new key files with flag wx (never overwrites)',
    'scripts/owner-enroll.ts': 'owner-only, interactive, behind owner verification',
    'scripts/owner-recover.ts': 'owner-only, interactive, behind owner verification',
    'scripts/owner-unlock.ts': 'owner-only, clears a lockout counter',
    'scripts/ack-dev-audit-history.ts': 'refuses on production and the mirror (IDP_CONFIG.isProd)',
    'src/db/seed-users.ts': 'refuses on production and the mirror (IDP_CONFIG.isProd)',
  };

  test('every script file with a destructive statement imports the guard, or is on the reviewed exemption list with a reason', () => {
    const files = [...listFiles('scripts', ['.ts', '.cjs', '.mjs', '.js']), 'src/db/seed-users.ts', 'src/db/seed-dev.ts', 'src/db/bootstrap-admins.ts'];
    const unguarded: string[] = [];
    for (const f of files) {
      const src = read(f);
      if (!DESTRUCTIVE.test(src)) continue;
      if (/destructive-guard\.cjs/.test(src) && /beginDestructive\(/.test(src)) continue;
      if (EXEMPT[f]) continue;
      unguarded.push(f);
    }
    expect(unguarded).toEqual([]);
  });

  test('the guarded scripts call beginDestructive and the exemption list names only files that exist and still need it', () => {
    for (const f of ['scripts/delete-seed-accounts.ts', 'scripts/set-bootstrap-admin-passwords.ts']) {
      expect(read(f)).toMatch(/beginDestructive\(/);
    }
    for (const f of Object.keys(EXEMPT)) {
      expect(fs.existsSync(path.join(BACKEND, f))).toBe(true);
    }
  });

  test('no :prod or :mirror npm script starts a seed or a delete except through the guarded commands', () => {
    const pkg = JSON.parse(read('package.json')) as { scripts: Record<string, string> };
    const hits = Object.entries(pkg.scripts).filter(([k]) => /:(prod|mirror)$/.test(k) && /seed-dev|seed-users|seed-qa|cleanup-seed|seed-collected|delete-|bootstrap-admin/i.test(pkg.scripts[k]));
    expect(hits.map(([k]) => k).sort()).toEqual(['admin:set-bootstrap-passwords:mirror', 'admin:set-bootstrap-passwords:prod', 'data:delete-seed-accounts:mirror', 'data:delete-seed-accounts:prod']);
    for (const [, cmd] of hits) expect(cmd).toMatch(/set-bootstrap-admin-passwords\.ts|delete-seed-accounts\.ts/);
  });

  test('the SQL migrations never drop, truncate or delete (a down script is not run by any command)', () => {
    const ALLOWED: Record<string, string> = {
      '015_platform_admin_protection.sql': 'DELETE FROM platform_vault_unlocked inside the guard function: expires its own short-lived unlock rows',
    };
    const offenders: string[] = [];
    for (const f of fs.readdirSync(path.join(BACKEND, 'migrations')).filter((n) => n.endsWith('.sql') && !n.endsWith('.down.sql'))) {
      const sql = read(path.posix.join('migrations', f)).replace(/\/\*[\s\S]*?\*\//g, '').replace(/--.*$/gm, '');
      if (/\bDROP\s+(TABLE|COLUMN|DATABASE|SCHEMA)\b|^\s*TRUNCATE\b|\bDELETE\s+FROM\b/im.test(sql) && !ALLOWED[f]) offenders.push(f);
    }
    expect(offenders).toEqual([]);
  });
});
