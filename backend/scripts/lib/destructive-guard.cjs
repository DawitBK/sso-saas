/**
 * The destructive-operation guard (written 2026-12-09). One rule for every script that deletes, resets or overwrites real data.
 * The same names and the same sequence are used in GMS, DMS and DCC, so an operator learns it once.
 *
 *   1. DRY RUN is the default. `--execute` applies. (`--dry-run` is accepted and means the default.)
 *   2. In production (NODE_ENV production or mirror, or a database whose name contains "prod") `--execute` is refused unless
 *      I_UNDERSTAND_THIS_DESTROYS equals the database name the script actually resolved. A script that touches two databases
 *      takes the names comma-separated (I_UNDERSTAND_THIS_DESTROYS=idpprod,gmsprod); each name must be in the list.
 *   3. In production `--execute` is also refused unless a VERIFIED pg_dump of that database, newer than 24 hours, is in the backup
 *      folder (BACKUP_DIR; default B:\EXAMPLECORP-BACKUP when it exists, else SSO\backups), or the operator passed `--dump-first`:
 *      the guard then takes one itself (into BACKUP_DIR\guard) and verifies it. "Verified" = more than 1 KB, the custom-format
 *      header "PGDMP", and `pg_restore --list` exits 0.
 *   4. A before and after row count of EVERY table is written to a log file next to the dump (<script>_<database>_<time>.counts.log)
 *      and the difference is printed at the end.
 *   5. Before anything is applied the guard prints the database, host and row counts, so the operator sees what is at stake;
 *      at a terminal in production the operator must also type the database name.
 *
 * Nothing here ever prints a password. Plain CommonJS with no dependency but node, so a .cjs one-time script and a tsx script share it.
 */
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const readline = require('node:readline');

const CONFIRM_VAR = 'I_UNDERSTAND_THIS_DESTROYS';
const MAX_DUMP_AGE_MS = 24 * 60 * 60 * 1000;
const MIN_DUMP_BYTES = 1024;

class GuardRefusal extends Error {
  constructor(message, exitCode = 2) {
    super(message);
    this.name = 'GuardRefusal';
    this.exitCode = exitCode;
  }
}

/** { name, host, port, user, password } from a postgres:// URL (password kept only to hand to pg_dump through PGPASSWORD). */
function parseDatabaseUrl(url) {
  let u;
  try { u = new URL(url); } catch { throw new GuardRefusal('The database address cannot be read, so nothing can be named or protected. Nothing was changed.'); }
  return {
    name: decodeURIComponent(u.pathname.replace(/^\//, '')),
    host: u.hostname || 'localhost',
    port: u.port || '5432',
    user: decodeURIComponent(u.username || ''),
    password: decodeURIComponent(u.password || ''),
  };
}

/** Production-like: the live server and the production-parity mirror (both run NODE_ENV production or mirror), or any database named *prod*. */
function isProductionTarget(nodeEnv, dbName) {
  return nodeEnv === 'production' || nodeEnv === 'mirror' || /prod/i.test(String(dbName));
}

function defaultBackupDir(env, platform = process.platform) {
  if (env.BACKUP_DIR) return env.BACKUP_DIR;
  const live = 'B:\\EXAMPLECORP-BACKUP';
  if (platform === 'win32' && fs.existsSync(live)) return live;
  return path.resolve(__dirname, '..', '..', '..', 'backups'); // SSO\backups, where db-backup.ts writes
}

function findPgBinary(name, env) {
  const exe = process.platform === 'win32' ? `${name}.exe` : name;
  if (env.PG_BIN_DIR) { const p = path.join(env.PG_BIN_DIR, exe); if (fs.existsSync(p)) return p; }
  for (const dir of String(env.PATH || '').split(path.delimiter)) {
    if (dir && fs.existsSync(path.join(dir, exe))) return path.join(dir, exe);
  }
  if (process.platform === 'win32') {
    for (const v of [18, 17, 16, 15]) { const p = `C:\\Program Files\\PostgreSQL\\${v}\\bin\\${exe}`; if (fs.existsSync(p)) return p; }
  }
  return null;
}

/** { ok, reason }: non-empty, custom-format header, and readable by pg_restore. */
function verifyDump(file, env = process.env) {
  let st;
  try { st = fs.statSync(file); } catch { return { ok: false, reason: 'the file is missing' }; }
  if (st.size < MIN_DUMP_BYTES) return { ok: false, reason: `only ${st.size} bytes` };
  const fd = fs.openSync(file, 'r');
  const head = Buffer.alloc(5);
  try { fs.readSync(fd, head, 0, 5, 0); } finally { fs.closeSync(fd); }
  if (head.toString('latin1') !== 'PGDMP') return { ok: false, reason: 'not a pg_dump custom-format file' };
  const restore = findPgBinary('pg_restore', env);
  if (!restore) return { ok: false, reason: 'pg_restore was not found, so the dump cannot be verified (set PG_BIN_DIR)' };
  const r = cp.spawnSync(restore, ['--list', file], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  if (r.status !== 0) return { ok: false, reason: 'pg_restore --list could not read it' };
  return { ok: true, reason: 'ok' };
}

function* walk(dir, depth) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (depth > 0 && !/\.partial$/i.test(e.name)) yield* walk(p, depth - 1); }
    else yield p;
  }
}

/** The newest dump of `dbName` under `dir` (daily\<date>\<system>\, guard\, or flat) that is under 24 hours old and verifies, else null. */
function findRecentVerifiedDump(dir, dbName, { now = Date.now(), verify = verifyDump, env = process.env } = {}) {
  const re = new RegExp(`^${dbName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}_.*\\.dump$`, 'i');
  const candidates = [];
  for (const f of walk(dir, 4)) {
    if (!re.test(path.basename(f))) continue;
    try { candidates.push({ file: f, mtime: fs.statSync(f).mtimeMs }); } catch { /* vanished */ }
  }
  candidates.sort((a, b) => b.mtime - a.mtime);
  for (const c of candidates) {
    if (now - c.mtime > MAX_DUMP_AGE_MS) return null; // sorted newest first: every later one is older still
    if (verify(c.file, env).ok) return c;
  }
  return null;
}

function takeDump(db, dir, { env = process.env, verify = verifyDump, now = Date.now() } = {}) {
  const pgDump = findPgBinary('pg_dump', env);
  if (!pgDump) throw new GuardRefusal('--dump-first needs pg_dump and it was not found (set PG_BIN_DIR to the PostgreSQL bin folder). Nothing was changed.');
  const outDir = path.join(dir, 'guard');
  fs.mkdirSync(outDir, { recursive: true });
  const stamp = new Date(now).toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const file = path.join(outDir, `${db.name}_guard_${stamp}.dump`);
  const part = `${file}.part`;
  const r = cp.spawnSync(pgDump, ['--format=custom', '--compress=6', '-h', db.host, '-p', db.port, '-U', db.user, '-d', db.name, '-f', part], {
    env: { ...env, PGPASSWORD: db.password }, encoding: 'utf8',
  });
  if (r.status !== 0) {
    try { fs.unlinkSync(part); } catch { /* none */ }
    throw new GuardRefusal(`pg_dump of "${db.name}" failed (${String(r.stderr || '').trim().split('\n')[0] || 'exit ' + r.status}). Nothing was changed.`);
  }
  fs.renameSync(part, file);
  const v = verify(file, env);
  if (!v.ok) throw new GuardRefusal(`The dump just taken (${file}) did not verify: ${v.reason}. Nothing was changed.`);
  return { file, mtime: now };
}

const qi = (t) => `"${String(t).replace(/"/g, '""')}"`;

/** { table: rowCount } for every ordinary table in the public schema. `query(sql)` returns { rows }. */
async function snapshotCounts(query) {
  const { rows } = await query(`SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename`);
  const out = {};
  for (const r of rows) {
    const c = await query(`SELECT count(*)::text AS n FROM public.${qi(r.tablename)}`);
    out[r.tablename] = Number(c.rows[0].n);
  }
  return out;
}

function diffCounts(before, after) {
  const names = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
  return names
    .map((t) => ({ table: t, before: before[t] ?? null, after: after[t] ?? null, delta: (after[t] ?? 0) - (before[t] ?? 0) }))
    .filter((d) => d.delta !== 0 || d.before === null || d.after === null);
}

function askTyped(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (a) => { rl.close(); resolve(a.trim()); });
  });
}

/**
 * Starts a guarded operation. Call it BEFORE the first write.
 *   opts.script        short name, used in the log file name
 *   opts.what          one sentence: what dies
 *   opts.connection    a postgres:// URL, or { name, host, port, user, password }
 *   opts.query         async (sql) => ({ rows }) on that database (read-only use here)
 *   opts.productionOnly  true for an operation that is only risky in production (a seed): outside production it runs at once
 * Returns { execute, db, production, dumpFile, logFile, before, finish() }. When execute is false the caller must write nothing.
 * Throws GuardRefusal (exit code 2) for every refusal; use runGuarded() around main to turn that into a printed message.
 */
async function beginDestructive(opts) {
  const argv = opts.argv || process.argv;
  const env = opts.env || process.env;
  const out = opts.out || ((s) => console.log(s));
  const nodeEnv = opts.nodeEnv || env.NODE_ENV || 'development';
  const deps = { verify: verifyDump, confirm: askTyped, isTTY: Boolean(process.stdin.isTTY), now: Date.now(), ...(opts.deps || {}) };

  const db = typeof opts.connection === 'string' ? parseDatabaseUrl(opts.connection) : opts.connection;
  if (!db || !db.name) throw new GuardRefusal('The database name could not be resolved, so the operation cannot be guarded. Nothing was changed.');
  const production = isProductionTarget(nodeEnv, db.name);
  // A dump taken by --dump-first is a dump only once it verifies (whoever took it: the built-in pg_dump or a test's stand-in).
  const takeAndVerify = (d, dir) => {
    const t = opts.deps && opts.deps.takeDump ? opts.deps.takeDump(d, dir) : takeDump(d, dir, { env, verify: deps.verify, now: deps.now });
    const v = deps.verify(t.file, env);
    if (!v.ok) throw new GuardRefusal(`The dump just taken (${t.file}) did not verify: ${v.reason}. Nothing was changed.`);
    return t;
  };

  const wantsExecute = argv.includes('--execute');
  if (wantsExecute && argv.includes('--dry-run')) throw new GuardRefusal('--execute and --dry-run were both given. Choose one. Nothing was changed.');
  const dumpFirst = argv.includes('--dump-first');

  if (opts.productionOnly && !production) {
    return { execute: true, guarded: false, db, production, dumpFile: null, logFile: null, before: null, finish: async () => [] };
  }

  const before = await snapshotCounts(opts.query);
  const nonEmpty = Object.entries(before).filter(([, n]) => n > 0);
  out('');
  out(`  GUARD  ${opts.script}: ${opts.what}`);
  out(`  database: ${db.name}   host: ${db.host}:${db.port}   NODE_ENV: ${nodeEnv}${production ? '   (production-like)' : ''}`);
  out(`  rows now (${nonEmpty.length} of ${Object.keys(before).length} tables hold data):`);
  for (const [t, n] of nonEmpty) out(`    ${t.padEnd(44)} ${String(n).padStart(9)}`);

  if (!wantsExecute) {
    out('');
    out('  DRY RUN (the default). Nothing was changed. Add --execute to apply.');
    return { execute: false, guarded: true, db, production, dumpFile: null, logFile: null, before, finish: async () => [] };
  }

  let dump = null;
  if (production) {
    const named = String(env[CONFIRM_VAR] || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!named.includes(db.name)) {
      throw new GuardRefusal(
        `Refusing to change "${db.name}" on ${db.host}:${db.port} in production without ${CONFIRM_VAR}=${db.name} (it must equal the database name this run resolved` +
        `${named.length ? `; it is "${String(env[CONFIRM_VAR])}"` : '; it is not set'}). Nothing was changed.`);
    }
    const dir = defaultBackupDir(env);
    dump = findRecentVerifiedDump(dir, db.name, { now: deps.now, verify: deps.verify, env });
    if (!dump) {
      if (!dumpFirst) {
        throw new GuardRefusal(
          `Refusing: no verified pg_dump of "${db.name}" newer than 24 hours was found under ${dir}. Take one (deploy\\backup-all.ps1) or add --dump-first so this run takes and verifies one itself. Nothing was changed.`);
      }
      out(`  --dump-first: taking a dump of ${db.name} into ${path.join(dir, 'guard')} ...`);
      dump = takeAndVerify(db, dir);
    }
    out(`  verified dump: ${dump.file}`);
    if (deps.isTTY) {
      const typed = await deps.confirm(`  About to change "${db.name}" on ${db.host}:${db.port}. Type the database name to continue: `);
      if (typed !== db.name) throw new GuardRefusal('The name typed does not match. Nothing was changed.');
    }
  } else if (dumpFirst) {
    const dir = defaultBackupDir(env);
    out(`  --dump-first: taking a dump of ${db.name} into ${path.join(dir, 'guard')} ...`);
    dump = takeAndVerify(db, dir);
    out(`  verified dump: ${dump.file}`);
  }

  const logDir = dump ? path.dirname(dump.file) : path.join(defaultBackupDir(env), 'guard');
  fs.mkdirSync(logDir, { recursive: true });
  const stamp = new Date(deps.now).toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const logFile = path.join(logDir, `${opts.script}_${db.name}_${stamp}.counts.log`);
  fs.writeFileSync(logFile, JSON.stringify({ phase: 'before', at: new Date(deps.now).toISOString(), script: opts.script, database: db.name, host: db.host, dump: dump ? dump.file : null, counts: before }) + os.EOL);
  out(`  row-count log: ${logFile}`);
  out('  EXECUTING.');

  return {
    execute: true, guarded: true, db, production, dumpFile: dump ? dump.file : null, logFile, before,
    async finish(queryAfter) {
      const after = await snapshotCounts(queryAfter || opts.query);
      const diff = diffCounts(before, after);
      fs.appendFileSync(logFile, JSON.stringify({ phase: 'after', at: new Date().toISOString(), counts: after, changed: diff }) + os.EOL);
      out('');
      out(`  ROW COUNTS BEFORE -> AFTER (${diff.length ? diff.length + ' table(s) changed' : 'no table changed'}), log: ${logFile}`);
      for (const d of diff) out(`    ${d.table.padEnd(44)} ${String(d.before).padStart(9)} -> ${String(d.after).padStart(9)}  (${d.delta > 0 ? '+' : ''}${d.delta})`);
      return diff;
    },
  };
}

/** Wraps a script's main(): a refusal prints its message and exits 2; anything else prints and exits 1. */
function runGuarded(main) {
  Promise.resolve()
    .then(main)
    .catch((e) => {
      if (e instanceof GuardRefusal || (e && e.name === 'GuardRefusal')) { console.error(`\n  ${e.message}\n`); process.exit(e.exitCode || 2); }
      console.error(e instanceof Error ? e.message : e);
      process.exit(1);
    });
}

module.exports = {
  CONFIRM_VAR, MAX_DUMP_AGE_MS, GuardRefusal, parseDatabaseUrl, isProductionTarget, defaultBackupDir, findPgBinary,
  verifyDump, findRecentVerifiedDump, takeDump, snapshotCounts, diffCounts, beginDestructive, runGuarded,
};
