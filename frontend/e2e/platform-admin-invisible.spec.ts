import { test, expect } from '@playwright/test';
import { login } from './helpers';

/**
 * The platform administrator is invisible to every other administrator (owner requirement). On 2026-12-03 an ordinary IdP administrator
 * saw "Platform administrator" as an actor in the audit log, as a badge on every locked setting, and in the sentences of four more pages.
 *
 * This walks the whole console as the QA administrator (an ordinary one: `npm run db:seed:qa-admin`) and fails if ANY page's text, or any of
 * the replies the pages are built from, says that such an account exists. It cannot tell whether a hidden row is hidden (the dev database cannot
 * hold a platform administrator: backend/tests/platform-admin-visibility.test.ts pins the rule, and the route tests prove it over HTTP), but it
 * does prove that nothing a person can read or fetch gives the game away: not a sentence, not a field name, not an error.
 */
const TELL = /platform[ -]?admin/i;

const PAGES = [
  '/admin',
  '/admin/users',
  '/admin/groups',
  '/admin/dms-roles',
  '/admin/clients',
  '/admin/sessions',
  '/admin/logins',
  '/admin/audit',
  '/admin/system',
  '/admin/settings',
  // reserved pages: an ordinary administrator who types the address gets the ordinary "no access" words
  '/admin/keys',
  '/admin/licenses',
  '/admin/owner-verification',
  '/admin/security-incidents',
];

test.describe('an ordinary administrator never learns that a platform administrator exists', () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
  });

  for (const path of PAGES)
    test(`${path} says nothing about it`, async ({ page }) => {
      await page.goto(path);
      await page.waitForLoadState('networkidle');
      const text = await page.locator('body').innerText();
      expect(text, `${path} mentions the platform administrator`).not.toMatch(TELL);
      // Text a person reads is not only innerText: placeholders, tooltips, accessible names and the title are read too (a filter box once said
      // `Email, or "platform"`, which innerText cannot see).
      const attributes = await page.evaluate(() =>
        [...document.querySelectorAll('[placeholder],[title],[aria-label],[alt],[aria-description]')]
          .flatMap((el) => ['placeholder', 'title', 'aria-label', 'alt', 'aria-description'].map((a) => el.getAttribute(a) ?? ''))
          .concat(document.title),
      );
      expect(attributes.filter((a) => TELL.test(a)), `${path} has an attribute that mentions the platform administrator`).toEqual([]);
      expect(attributes.filter((a) => /platform/i.test(a) && /email|actor|done by/i.test(a)), `${path}: a filter hint names the anonymous actor`).toEqual([]);
    });

  test('every settings group is clean, and a locked setting says only that it is read-only', async ({ page }) => {
    await page.goto('/admin/settings');
    for (const group of ['Branding', 'Portal', 'Passwords', 'Sign-in lockout', 'Two-factor sign-in', 'Sessions and tokens', 'Data retention']) {
      await page.getByRole('button', { name: group, exact: true }).click();
      expect(await page.locator('body').innerText(), group).not.toMatch(TELL);
    }
    await page.getByRole('button', { name: 'Passwords', exact: true }).click();
    await expect(page.getByText('Read-only').first()).toBeVisible();
  });

  test('the audit page and its integrity check show no counts or numbers that could include hidden rows', async ({ page }) => {
    await page.goto('/admin/audit');
    await page.getByRole('button', { name: /verify integrity/i }).click();
    await expect(page.getByText(/integrity check|Chain intact|CHAIN BROKEN/i).first()).toBeVisible();
    const text = await page.locator('body').innerText();
    expect(text).not.toMatch(/\d+ (entry|entries) recomputed/);
    expect(text).not.toMatch(/sequence \d+/i);
    expect(text).not.toMatch(TELL);
    const rows = (await (await page.request.get('/api/v1/admin/audit?limit=100')).json()).data.entries as { id: string; sequence_number: string }[];
    for (const r of rows) {
      expect(r.sequence_number).toBe('');
      expect(r.id).toMatch(/^[0-9a-f]{16}$/);
    }
  });

  test('no reply the console is built from carries the name, in a field, a value or an error', async ({ page }) => {
    const gets = [
      '/api/v1/auth/session',
      '/api/v1/admin/stats',
      '/api/v1/admin/audit?limit=100',
      '/api/v1/admin/audit/verify',
      '/api/v1/admin/settings',
      '/api/v1/admin/clients',
      '/api/v1/admin/users?limit=50',
      '/api/v1/admin/role-catalog',
    ];
    for (const url of gets) {
      const res = await page.request.get(url);
      expect(res.status(), url).toBeLessThan(500);
      expect(await res.text(), url).not.toMatch(TELL);
    }
    // The reserved routes answer an ordinary administrator the way every other refusal does.
    for (const url of ['/api/v1/admin/keys', '/api/v1/admin/licenses']) {
      const res = await page.request.get(url);
      const text = await res.text();
      expect(res.status(), url).toBe(403);
      expect(text, url).not.toMatch(TELL);
      expect(JSON.parse(text).error.code, url).toBe('ERR-FORBIDDEN');
    }
    const incidentsRes = await page.request.get('/api/v1/admin/security-incidents');
    const incidentsText = await incidentsRes.text();
    expect(incidentsRes.status(), '/api/v1/admin/security-incidents').toBe(404);
    expect(incidentsText).not.toMatch(TELL);
    expect(JSON.parse(incidentsText).error.code).toBe('ERR-NOT-FOUND');
    await page.goto('/admin/security-incidents');
    await page.waitForLoadState('networkidle');
    const incidentsPageText = await page.locator('body').innerText();
    expect(incidentsPageText).toContain('You do not have access to this page.');
    expect(incidentsPageText).not.toMatch(/owner['’]s alone/i);
  });
});
