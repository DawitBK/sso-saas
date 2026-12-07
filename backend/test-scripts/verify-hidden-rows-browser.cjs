// DEV ONLY. Proves in a real browser, as the ordinary QA administrator, that the platform administrator's rows are hidden everywhere an
// administrator can read the audit trail, by comparing what the browser shows with what the database holds.
//   needs: dev SSO on 7300/7301, `npm run db:seed:qa-admin`, and the rows of test-scripts/seed-anonymous-actor-rows.ts
//   run:   cd SSO/backend && node test-scripts/verify-hidden-rows-browser.cjs
const path = require('path');
const fs = require('fs');
const pg = require('pg');
const { chromium } = require(path.join(__dirname, '..', '..', 'frontend', 'node_modules', '@playwright', 'test'));

const BASE = 'http://localhost:7301';
const EMAIL = process.env.SSO_E2E_EMAIL ?? 'qa.ssoadmin@qa.local';
const PASSWORD = process.env.SSO_E2E_PASSWORD ?? 'Pass1234!';
const OUT = path.join(__dirname, '..', '..', 'frontend', 'test-results');
fs.mkdirSync(OUT, { recursive: true });
const results = [];
const check = (name, ok, extra) => { results.push(ok); console.log((ok ? 'PASS ' : 'FAIL ') + name + (extra ? '  -> ' + extra : '')); };

(async () => {
  const db = new pg.Client({ connectionString: process.env.DATABASE_URL ?? 'postgres://postgres:change-me-dev-password@127.0.0.1:5432/idp' });
  await db.connect();
  const q = async (sql, params) => (await db.query(sql, params)).rows[0];
  const hiddenRows = Number((await q(`SELECT COUNT(*) n FROM idp_admin_audit WHERE actor_email = 'platform'`)).n);
  const visibleRows = Number((await q(`SELECT COUNT(*) n FROM idp_admin_audit WHERE lower(actor_email) NOT IN (SELECT lower(email) FROM idp_users WHERE is_platform_admin) AND lower(target) NOT IN (SELECT lower(email) FROM idp_users WHERE is_platform_admin) AND coalesce(detail->>'userId','') NOT IN (SELECT id::text FROM idp_users WHERE is_platform_admin) AND lower(actor_email) <> 'platform'`)).n);
  console.log(`database: ${hiddenRows} rows under the anonymous actor, ${visibleRows} rows an ordinary administrator may see`);
  check('the fixture rows exist', hiddenRows >= 3);

  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome', headless: true });
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, baseURL: BASE });
  const page = await ctx.newPage();
  // sign in the way a person does
  for (let i = 0; i < 3 && !/\/portal(\/|$|\?)/.test(page.url()); i += 1) {
    await page.goto('/portal/login');
    await page.locator('input[name="email"]').waitFor({ state: 'visible', timeout: 30000 }).catch(() => null);
    if (await page.locator('input[name="email"]').isVisible().catch(() => false)) {
      await page.locator('form[data-hydrated="true"]').waitFor({ timeout: 30000 }).catch(() => null);
      await page.locator('input[name="email"]').fill(EMAIL);
      await page.locator('input[name="password"]').fill(PASSWORD);
      await page.locator('button[type="submit"]').click();
      await page.waitForURL(/\/portal(\/|$|\?)/, { timeout: 30000 }).catch(() => null);
    }
  }
  check('signed in as the ordinary administrator', /\/portal/.test(page.url()), EMAIL);

  // --- the list, its total, and the action drop-down (the API the page is built from, and the page itself)
  const list = await (await page.request.get('/api/v1/admin/audit?limit=100&page=1')).json();
  const total = list.data.pagination.total;
  check('the audit total is what an ordinary administrator may see (hidden rows are not counted)', total === visibleRows, `api=${total} db=${visibleRows}`);
  const text = JSON.stringify(list);
  check('no entry is written by the anonymous actor', !list.data.entries.some((e) => e.actor_email.toLowerCase() === 'platform'));
  check('the unique hidden action is absent from the list and the drop-down', !text.includes('fixture.hidden_only') && !list.data.actions.includes('fixture.hidden_only'));
  check('no fixture row is shown by a free-text search for it', (await (await page.request.get('/api/v1/admin/audit?q=fixture.hidden_only')).json()).data.pagination.total === 0);
  check('asking for the anonymous actor by name finds nothing', (await (await page.request.get('/api/v1/admin/audit?actor=platform')).json()).data.pagination.total === 0);
  check('every row has an opaque id and a blank sequence (no gaps to see)', list.data.entries.every((e) => /^[0-9a-f]{16}$/.test(e.id) && e.sequence_number === ''));

  await page.goto('/admin/audit');
  await page.waitForLoadState('networkidle');
  const pageText = await page.locator('body').innerText();
  check('the audit page never says "platform"', !/platform/i.test(pageText));
  check('the page total matches', new RegExp(`\\(${total} entries\\)`).test(pageText) || total <= 50, `total ${total}`);
  await page.screenshot({ path: path.join(OUT, 'hidden-rows-audit-list.png'), fullPage: false });

  // --- integrity check: still says the log is fine, with nothing that counts rows
  await page.getByRole('button', { name: /verify integrity/i }).click();
  const status = page.getByRole('status').filter({ hasText: /chain/i });
  await status.waitFor({ timeout: 30000 });
  const verdict = await status.innerText();
  check('the integrity check still says the log is intact', /Chain intact/.test(verdict) && /passed its integrity check/.test(verdict), verdict.replace(/\s+/g, ' ').slice(0, 90));
  check('the verdict carries no count, range or acknowledgement', !/\d+ entr|sequence|acknowledged|recomputed/i.test(verdict));
  await page.screenshot({ path: path.join(OUT, 'hidden-rows-integrity.png'), fullPage: false });

  // --- CSV export
  const csvRes = await page.request.get('/api/v1/admin/audit/export');
  const csv = await csvRes.text();
  check('the CSV export answers', csvRes.ok(), String(csvRes.status()));
  check('the CSV holds none of the hidden rows, no anonymous actor and no sequence numbers', !/fixture\.hidden_only|dev visibility fixture|(^|,)platform(,|$)/im.test(csv) && csv.split('\n').slice(1).filter(Boolean).every((l) => /^"?,|^,/.test(l) || l.split(',')[0] === '' || l.split(',')[0] === '""'), `${csv.split('\n').length - 1} lines`);

  // --- dashboard seven-day count
  const stats = await (await page.request.get('/api/v1/admin/stats')).json();
  const sevenDay = Number((await q(`SELECT COUNT(*) n FROM idp_admin_audit WHERE created_at > NOW() - INTERVAL '7 days' AND lower(actor_email) NOT IN (SELECT lower(email) FROM idp_users WHERE is_platform_admin) AND lower(actor_email) <> 'platform'`)).n);
  const shown = JSON.stringify(stats);
  const apiCount = stats.data?.audits ?? stats.data?.stats?.audits ?? stats.data?.alerts?.audits ?? (shown.match(/"audits":(\d+)/) || [])[1];
  check('the dashboard seven-day count leaves the hidden rows out', Number(apiCount) === sevenDay, `api=${apiCount} db=${sevenDay}`);
  await page.goto('/admin');
  await page.waitForLoadState('networkidle');
  await page.screenshot({ path: path.join(OUT, 'hidden-rows-dashboard.png'), fullPage: false });

  await browser.close();
  await db.end();
  const bad = results.filter((r) => !r).length;
  console.log(`\n${results.length - bad}/${results.length} passed; screenshots in ${OUT}`);
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
