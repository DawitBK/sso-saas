// A tiny destructive script for tests/destructive-guard.test.ts: it runs the REAL guard (scripts/lib/destructive-guard.cjs) in front of a DELETE
// on a scratch database, in its own process, so the test sees exactly what an operator sees: the exit code, the printed text and the rows.
// Controlled by environment variables only (never by anything typed in): GUARD_URL, GUARD_NODE_ENV, GUARD_VERIFY=ok|bad, GUARD_FAKE_TAKE=1,
// GUARD_PRODONLY=1, GUARD_SCRIPT. Flags (--execute, --dump-first) are real argv.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const pg = require('pg');
const g = require('../../scripts/lib/destructive-guard.cjs');

g.runGuarded(async () => {
  const pool = new pg.Pool({ connectionString: process.env.GUARD_URL });
  try {
    const deps = {
      isTTY: false,
      verify: process.env.GUARD_VERIFY === 'bad' ? () => ({ ok: false, reason: 'test says bad' }) : () => ({ ok: true, reason: 'ok' }),
    };
    if (process.env.GUARD_FAKE_TAKE === '1') {
      deps.takeDump = (db, dir) => {
        const out = path.join(dir, 'guard');
        fs.mkdirSync(out, { recursive: true });
        const file = path.join(out, `${db.name}_guard_fake.dump`);
        fs.writeFileSync(file, Buffer.concat([Buffer.from('PGDMP'), Buffer.alloc(2048)]));
        return { file, mtime: Date.now() };
      };
    }
    const guard = await g.beginDestructive({
      script: process.env.GUARD_SCRIPT || 'harness',
      what: 'delete the harness rows',
      connection: process.env.GUARD_URL,
      query: (sql) => pool.query(sql),
      nodeEnv: process.env.GUARD_NODE_ENV,
      productionOnly: process.env.GUARD_PRODONLY === '1',
      deps,
    });
    if (!guard.execute) { console.log('HARNESS:dry'); return; }
    await pool.query('DELETE FROM guard_items WHERE doomed');
    await guard.finish();
    console.log('HARNESS:done');
  } finally {
    await pool.end();
  }
});
