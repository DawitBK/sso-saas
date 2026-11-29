/**
 * A malformed percent-escape in ANY cookie must never turn a request into a 500.
 *
 * Found by sending `Cookie: idp_portal=%E0%A4%A` to /portal on the dev SSO (500 ERR-INTERNAL) and then reading why: eleven places each
 * kept their own `decodeURIComponent` loop over the whole Cookie header, and decodeURIComponent throws on a bad escape. The browser sends every
 * cookie for the host on every request, so another application's cookie was enough to break the portal, the console and the sign-in form.
 * Every reader now goes through http/cookies.ts. These tests pin the helper AND the real entry points that used to throw.
 */
import type { AddressInfo } from 'node:net';
import http from 'node:http';

const sessions: Record<string, { accountId: string; name: string; email: string; groups: string[]; createdAt: number }> = {
  goodkey: { accountId: 'u1', name: 'A', email: 'a@b.co', groups: [], createdAt: Date.now() },
};
jest.mock('../src/portal/session.js', () => ({
  getPortalSession: async (key: string) => sessions[key],
  putPortalSession: jest.fn(),
  dropPortalSession: jest.fn(),
}));
jest.mock('../src/db/pool.js', () => ({ pool: { query: jest.fn(async () => ({ rows: [], rowCount: 0 })), connect: jest.fn() } }));
jest.mock('../src/auth/platform-admin.js', () => ({
  isPlatformAdminSession: async () => false,
  findPlatformAdminForLogin: async () => null,
  isPlatformAdminId: async () => false,
  guardPlatformAdminUserParam: () => (_req: unknown, _res: unknown, next: () => void) => next(),
}));
jest.mock('../src/settings/store.js', () => ({ getBool: () => false, getNumber: () => 1 }));

import express from 'express';
import { cookieValues, cookieValuesFromHeader, firstCookie, parseCookiePairs, safeDecode } from '../src/http/cookies.js';
import { reuseOrIssueCsrf } from '../src/http/csrf-token.js';
import { validateCsrf } from '../src/interactions/csrf.js';
import { requireAdminJson } from '../src/admin/requireAdmin.js';
import { resolveSession } from '../src/owner/session.js';
import { authApiRouter } from '../src/api/v1/auth.router.js';

const BAD = ['%', '%E0%A4%A', '%zz', 'ok%', '%C0%AF', '\ud800'];
// A lone surrogate cannot be written into an HTTP header by the test client at all, so it is only exercised at the helper level.
const BAD_ON_THE_WIRE = BAD.filter((v) => /^[\x20-\x7e]*$/.test(v));

describe('http/cookies helper', () => {
  it('decodes normally', () => {
    expect(safeDecode('a%20b')).toBe('a b');
    expect(safeDecode('plain')).toBe('plain');
    expect(cookieValuesFromHeader('a=1; b=%41; a=2', 'a')).toEqual(['1', '2']);
    expect(cookieValuesFromHeader('a=1; b=%41; a=2', 'b')).toEqual(['A']);
  });

  it.each(BAD)('never throws on a malformed value %j and returns it as sent', (bad) => {
    expect(() => safeDecode(bad)).not.toThrow();
    expect(safeDecode(bad)).toBe(bad);
    expect(cookieValuesFromHeader(`x=${bad}; idp_portal=goodkey`, 'idp_portal')).toEqual(['goodkey']);
    expect(cookieValuesFromHeader(`idp_portal=${bad}`, 'idp_portal')).toEqual([bad]);
  });

  it('keeps order, tolerates missing "=", empty names, empty header and stray semicolons', () => {
    expect(parseCookiePairs(undefined)).toEqual([]);
    expect(parseCookiePairs('')).toEqual([]);
    expect(parseCookiePairs(';;; a=1 ;; =x; b; c=')).toEqual([['a', '1'], ['c', '']]);
    expect(firstCookie({ headers: { cookie: 'k=1; k=2' } }, 'k')).toBe('1');
    expect(cookieValues({ headers: {} }, 'k')).toEqual([]);
  });

  it('keeps "=" inside a value', () => {
    expect(cookieValuesFromHeader('t=abc==; u=1', 't')).toEqual(['abc==']);
  });
});

describe('the entry points that used to throw', () => {
  it('validateCsrf: a malformed unrelated cookie does not break sign-in; a valid pair still matches', () => {
    const token = 'a'.repeat(48);
    const ok = { headers: { cookie: `foo=100%; idp_csrf=${token}` }, body: { csrf: token } } as never;
    expect(validateCsrf(ok)).toBe(true);
    const wrong = { headers: { cookie: `idp_csrf=%E0%A4%A` }, body: { csrf: token } } as never;
    expect(validateCsrf(wrong)).toBe(false);
    const none = { headers: { cookie: `foo=%` }, body: {} } as never;
    expect(validateCsrf(none)).toBe(false);
  });

  it('reuseOrIssueCsrf: a malformed cookie is replaced by a fresh token, not an error', () => {
    const cookies: Array<[string, string]> = [];
    const res = { req: { headers: { cookie: 'idp_csrf=%' } }, cookie: (n: string, v: string) => cookies.push([n, v]) } as never;
    const token = reuseOrIssueCsrf(res, 'idp_csrf', {});
    expect(token).toMatch(/^[a-f0-9]{48}$/);
    expect(cookies).toEqual([['idp_csrf', token]]);
  });

  it('owner resolveSession: bad cookie is "no session", a good one next to it still resolves', async () => {
    expect(await resolveSession({ headers: { cookie: 'idp_portal=%E0%A4%A' } } as never)).toBeNull();
    const r = await resolveSession({ headers: { cookie: 'idp_portal=%E0%A4%A; idp_portal=goodkey' } } as never);
    expect(r?.session.accountId).toBe('u1');
  });

  describe('over real HTTP', () => {
    let server: http.Server;
    let base = '';
    beforeAll(async () => {
      const app = express();
      app.use('/auth', authApiRouter());
      const guard = requireAdminJson((res, status, code, message) => void res.status(status).json({ error: { code, message } }));
      app.get('/admin-only', guard, (_req, res) => void res.json({ ok: true }));
      app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => void res.status(500).json({ error: String(err) }));
      await new Promise<void>((r) => { server = app.listen(0, '127.0.0.1', () => r()); });
      base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });
    afterAll(() => new Promise<void>((r) => server.close(() => r())));

    it.each(BAD_ON_THE_WIRE)('GET /auth/session with Cookie idp_portal=%j is 401 "not authenticated", never 500', async (bad) => {
      const res = await fetch(`${base}/auth/session`, { headers: { cookie: `idp_portal=${bad}` } });
      expect(res.status).toBe(401);
    });

    it('GET /auth/session still works for a good cookie that sits beside a malformed one', async () => {
      const res = await fetch(`${base}/auth/session`, { headers: { cookie: 'junk=%; idp_portal=goodkey' } });
      expect(res.status).toBe(200);
    });

    it('the admin gate answers 401, not 500, for a malformed session cookie, and 403 for a real non-admin', async () => {
      expect((await fetch(`${base}/admin-only`, { headers: { cookie: 'idp_portal=%' } })).status).toBe(401);
      expect((await fetch(`${base}/admin-only`, { headers: { cookie: 'idp_portal=goodkey' } })).status).toBe(403);
    });
  });
});
