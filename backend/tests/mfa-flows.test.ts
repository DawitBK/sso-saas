/**
 * Second-factor behaviour of the REAL sign-in router and the REAL portal Security router, on a scratch database
 * (idp_mfa_flows_scratch: created, migrated with every migration and dropped here; never idp, idpprod or the mirror).
 * The only fake is oidc-provider itself (a stand-in recording what the router tells it to do) and the portal session lookup.
 *
 * Each block pins a defect found by driving the running dev SSO (chaos-engine/sso-mfa-*.mjs), not one imagined from the code:
 *
 *  1. PARALLEL GUESSES. 18 simultaneous wrong codes were ALL checked against a limit of 5 (the counter ended at 6): the lock was a
 *     read-modify-write. Now one atomic reservation before each check: exactly 5 are evaluated, the rest are refused 429.
 *  2. RE-ENROL OVER AN ACTIVE AUTHENTICATOR. A portal session alone could start and confirm a new authenticator while two-factor was already on,
 *     replacing the owner's. Now refused (409) until it is turned off with a current code.
 *  3. PASSWORD CHANGE BEFORE THE SECOND FACTOR. After an administrator reset, the temporary password alone let anyone set the account's
 *     password; the authenticator was only asked afterwards. Now the code comes first.
 *  4. A RECOVERY-CODE SIGN-IN ERASED THE REPLAY MARK (totp_last_counter written NULL), so an authenticator code used a moment earlier became
 *     replayable inside its ~90 second window.
 */
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import http from 'node:http';

const SESSIONS: Record<string, { accountId: string; name: string; email: string; groups: string[]; createdAt: number }> = {};

jest.mock('../src/db/pool.js', () => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const pg = require('pg');
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { IDP_CONFIG } = require('../src/config.js');
  const u = new URL(IDP_CONFIG.databaseUrl);
  u.pathname = '/idp_mfa_flows_scratch';
  const pool = new pg.Pool({ connectionString: u.toString(), max: 12 });
  pool.on('error', () => undefined); // a dropped idle connection must not crash the suite (the scratch database is dropped with FORCE)
  return { pool, query: (...a: unknown[]) => pool.query(...a) };
});
jest.mock('../src/portal/session.js', () => ({
  getPortalSession: async (key: string) => SESSIONS[key],
  putPortalSession: jest.fn(),
  dropPortalSession: jest.fn(),
}));
jest.mock('../src/admin/audit.js', () => ({ writeAudit: jest.fn(async () => undefined) }));
jest.mock('../src/auth/ldap.service.js', () => ({ isAdEnabled: () => false, authenticateAD: jest.fn() }));
jest.mock('../src/auth/revoke.js', () => ({ revokeAllSessions: jest.fn(async () => undefined) }));

import express from 'express';
import { IDP_CONFIG } from '../src/config.js';
import { pool } from '../src/db/pool.js';
import { viewModelMiddleware } from '../src/http/view-model.js';
import { interactionRouter } from '../src/interactions/router.js';
import { portalRouter } from '../src/portal/router.js';
import { hashPassword } from '../src/auth/password.js';
import { claimMfaAttempt, enableTotp, recordMfaSuccess, authenticateLocal } from '../src/auth/local-users.js';
import { generateTotpSecret } from '../src/auth/totp.js';
import { AMR_MFA, AMR_PASSWORD } from '../src/auth/mfa-policy.js';
import { createScratchDb, dropScratchDb, totpCode } from './helpers/ownerHelpers.js';

const SCRATCH = 'idp_mfa_flows_scratch';
const PASSWORD = 'Correct-Horse-Battery-9!';
const NEW_PASSWORD = 'Brand-New-Passphrase-42!';

let server: http.Server;
let base = '';
let passwordHash = '';
const finished: Array<{ uid: string; accountId: string; amr: string[] }> = [];

/** Stand-in for oidc-provider: just enough for interactionRouter, and it records interactionFinished. */
const fakeProvider = {
  interactionDetails: async (req: express.Request) => ({
    uid: String((req.params as Record<string, string>).uid ?? req.url.split('/')[1] ?? 'uid'),
    prompt: { name: 'login', details: {} },
    params: { client_id: 'portal' },
    session: undefined,
    grantId: undefined,
  }),
  Client: { find: async () => ({ clientName: 'Portal' }) },
  interactionFinished: async (req: express.Request, res: express.Response, result: { login?: { accountId: string; amr: string[] } }) => {
    finished.push({ uid: String(req.url.split('/')[1]), accountId: result.login?.accountId ?? '', amr: result.login?.amr ?? [] });
    res.status(303).set('location', '/finished').end();
  },
};

async function makeUser(label: string, over: { mustChange?: boolean; mfa?: boolean; hash?: string } = {}) {
  const email = `${label}-${Math.random().toString(36).slice(2, 8)}@scratch.test`;
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active, must_change_password)
     VALUES ($1, TRUE, 'T', 'U', $2, 'local', TRUE, $3) RETURNING id`,
    [email, over.hash ?? passwordHash, over.mustChange ?? false],
  );
  const id = rows[0]!.id;
  let secret = '';
  if (over.mfa) {
    secret = generateTotpSecret();
    await enableTotp(id, secret, 0);
  }
  return { id, email, secret };
}

const row = async (id: string) =>
  (await pool.query<{ mfa_failed_attempts: number; mfa_locked_until: Date | null; totp_last_counter: string | null; must_change_password: boolean; password_hash: string; totp_enabled: boolean; totp_secret: string | null }>(
    'SELECT mfa_failed_attempts, mfa_locked_until, totp_last_counter, must_change_password, password_hash, totp_enabled, totp_secret FROM idp_users WHERE id = $1', [id],
  )).rows[0]!;

/** A tiny cookie-keeping client for one browser. */
class Browser {
  jar = new Map<string, string>();
  async send(method: string, path: string, form?: Record<string, string>) {
    const headers: Record<string, string> = { 'x-sso-ui': '1' };
    const cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookie) headers.cookie = cookie;
    if (form) headers['content-type'] = 'application/x-www-form-urlencoded';
    const res = await fetch(`${base}${path}`, { method, headers, body: form ? new URLSearchParams(form).toString() : undefined, redirect: 'manual' });
    for (const line of res.headers.getSetCookie?.() ?? []) {
      const first = line.split(';')[0] ?? '';
      const i = first.indexOf('=');
      if (i > 0) this.jar.set(first.slice(0, i).trim(), first.slice(i + 1).trim());
    }
    const text = await res.text();
    let view: { view?: string; locals?: Record<string, any> } = {};
    try { view = JSON.parse(text); } catch { /* not a view */ }
    return { status: res.status, view: view.view, locals: view.locals ?? {}, text };
  }
}

/** Open a sign-in page (gets the CSRF cookie and token) and return its token. */
async function openSignIn(b: Browser, uid: string): Promise<string> {
  const r = await b.send('GET', `/interaction/${uid}`);
  expect(r.view).toBe('login');
  return String(r.locals.csrf);
}

beforeAll(async () => {
  await createScratchDb(IDP_CONFIG.databaseUrl, SCRATCH);
  passwordHash = await hashPassword(PASSWORD);
  const app = express();
  app.use(viewModelMiddleware);
  app.use('/interaction', express.urlencoded({ extended: false }), interactionRouter(fakeProvider as never));
  app.use('/portal', portalRouter());
  await new Promise<void>((r) => { server = app.listen(0, '127.0.0.1', () => r()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}, 120_000);

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  await pool.end().catch(() => undefined);
  await dropScratchDb(IDP_CONFIG.databaseUrl, SCRATCH);
}, 60_000);

beforeEach(() => { finished.length = 0; });

describe('1. parallel guesses cannot outrun the five-attempt lock', () => {
  it('claimMfaAttempt: 40 simultaneous reservations, exactly 5 allowed, then locked', async () => {
    const u = await makeUser('claim', { mfa: true });
    const results = await Promise.all(Array.from({ length: 40 }, () => claimMfaAttempt(u.id)));
    expect(results.filter((r) => r.allowed)).toHaveLength(5);
    const r = await row(u.id);
    expect(r.mfa_failed_attempts).toBe(5);
    expect(r.mfa_locked_until && r.mfa_locked_until.getTime() > Date.now()).toBe(true);
  });

  it('an elapsed lock starts a fresh window at 1, and a correct code puts the counter back to 0', async () => {
    const u = await makeUser('window', { mfa: true });
    await pool.query(`UPDATE idp_users SET mfa_failed_attempts = 5, mfa_locked_until = NOW() - INTERVAL '1 second' WHERE id = $1`, [u.id]);
    expect((await claimMfaAttempt(u.id)).allowed).toBe(true);
    expect((await row(u.id)).mfa_failed_attempts).toBe(1);
    await recordMfaSuccess(u.id);
    const r = await row(u.id);
    expect(r.mfa_failed_attempts).toBe(0);
    expect(r.mfa_locked_until).toBeNull();
  });

  it('over HTTP: 14 parallel wrong codes at one sign-in step evaluate exactly 5 (401) and refuse the rest (429)', async () => {
    const u = await makeUser('race', { mfa: true });
    const b = new Browser();
    const uid = 'race-uid';
    const csrf = await openSignIn(b, uid);
    const login = await b.send('POST', `/interaction/${uid}/login`, { email: u.email, password: PASSWORD, csrf });
    expect(login.view).toBe('totp');
    const totpCsrf = String(login.locals.csrf);
    const codes = await Promise.all(Array.from({ length: 14 }, (_, i) =>
      b.send('POST', `/interaction/${uid}/totp`, { csrf: totpCsrf, code: String(111111 + i * 7777).padStart(6, '0') }).then((r) => r.status)));
    const tally = codes.reduce<Record<number, number>>((a, c) => ({ ...a, [c]: (a[c] ?? 0) + 1 }), {});
    expect(tally).toEqual({ 401: 5, 429: 9 });
    expect((await row(u.id)).mfa_failed_attempts).toBe(5);
    // locked: even the RIGHT code is refused while the lock holds
    const right = await b.send('POST', `/interaction/${uid}/totp`, { csrf: totpCsrf, code: totpCode(u.secret) });
    expect(right.status).toBe(429);
    expect(finished).toHaveLength(0);
  }, 60_000);

  it('a wrong recovery code is counted the same way', async () => {
    const u = await makeUser('recov', { mfa: true });
    const b = new Browser();
    const uid = 'recov-uid';
    const csrf = await openSignIn(b, uid);
    const login = await b.send('POST', `/interaction/${uid}/login`, { email: u.email, password: PASSWORD, csrf });
    const c2 = String(login.locals.csrf);
    const out = await Promise.all(Array.from({ length: 9 }, (_, i) =>
      b.send('POST', `/interaction/${uid}/totp`, { csrf: c2, code: `ABCDE-0000${i}` }).then((r) => r.status)));
    expect(out.filter((s) => s === 401)).toHaveLength(5);
    expect(out.filter((s) => s === 429)).toHaveLength(4);
  }, 60_000);

  it('the password row counter is exact under parallel wrong passwords too (and locks when lockout is on)', async () => {
    // A low-cost stored hash (verifyPassword honours the cost written in the string): 25 parallel full-cost scrypt checks would test the password gate's queue limit,
    // which is not what this proves, and made the test depend on how busy the machine is.
    const salt = crypto.randomBytes(16).toString('hex');
    const cheap = `scrypt$16$8$1$${salt}$${crypto.scryptSync('Correct-Horse-Battery-9!', salt, 64, { N: 16, r: 8, p: 1 }).toString('hex')}`;
    const u = await makeUser('pwrace', { hash: cheap });
    await Promise.all(Array.from({ length: 25 }, () => authenticateLocal(u.email, 'wrong-password', true)));
    const { rows } = await pool.query<{ failed_logins: number }>('SELECT failed_logins FROM idp_users WHERE id = $1', [u.id]);
    expect(rows[0]!.failed_logins).toBe(25);
  }, 60_000);
});

describe('2. a portal session alone cannot replace an authenticator that is already on', () => {
  async function portalBrowser(u: { id: string; email: string }): Promise<Browser> {
    const key = `sess-${u.id}`;
    SESSIONS[key] = { accountId: u.id, name: 'T U', email: u.email, groups: [], createdAt: Date.now() };
    const b = new Browser();
    b.jar.set('idp_portal', key);
    const page = await b.send('GET', '/portal/security');
    expect(page.view).toBe('security');
    return b;
  }

  it('with two-factor ON: /totp/start and /totp/confirm are refused (409) and the stored secret is untouched', async () => {
    const u = await makeUser('enrolon', { mfa: true });
    const before = await row(u.id);
    const b = await portalBrowser(u);
    const page = await b.send('GET', '/portal/security');
    const start = await b.send('POST', '/portal/security/totp/start', { csrf: String(page.locals.csrf) });
    expect(start.status).toBe(409);
    expect(start.locals.pending).toBeNull();
    // even a pending secret created earlier (before two-factor was on) cannot be confirmed over it
    const attackerSecret = generateTotpSecret();
    await pool.query(
      `INSERT INTO idp_web_sessions (kind, key, payload, expires_at) VALUES ('totp_enroll', $1, $2, NOW() + INTERVAL '5 minutes')`,
      [u.id, JSON.stringify({ secret: attackerSecret })],
    );
    const confirm = await b.send('POST', '/portal/security/totp/confirm', { csrf: String(start.locals.csrf), code: totpCode(attackerSecret) });
    expect(confirm.status).toBe(409);
    const after = await row(u.id);
    expect(after.totp_secret).toBe(before.totp_secret);
    expect(after.totp_enabled).toBe(true);
  });

  it('with two-factor OFF: enrolling works as before and issues recovery codes once', async () => {
    const u = await makeUser('enrolOff');
    const b = await portalBrowser(u);
    const page = await b.send('GET', '/portal/security');
    const start = await b.send('POST', '/portal/security/totp/start', { csrf: String(page.locals.csrf) });
    expect(start.status).toBe(200);
    const secret = String(start.locals.pending.secret);
    const confirm = await b.send('POST', '/portal/security/totp/confirm', { csrf: String(start.locals.csrf), code: totpCode(secret) });
    expect(confirm.status).toBe(200);
    expect(confirm.locals.mfaEnabled).toBe(true);
    expect(confirm.locals.newRecoveryCodes).toHaveLength(10);
    expect((await row(u.id)).totp_enabled).toBe(true);
  });

  it('disabling still needs a current code, and a wrong one is counted and bounded', async () => {
    const u = await makeUser('disable', { mfa: true });
    const b = await portalBrowser(u);
    const page = await b.send('GET', '/portal/security');
    const bad = await Promise.all(Array.from({ length: 9 }, (_, i) =>
      b.send('POST', '/portal/security/totp/disable', { csrf: String(page.locals.csrf), code: String(222222 + i * 4321).padStart(6, '0') }).then((r) => r.status)));
    expect(bad.filter((s) => s === 400)).toHaveLength(5);
    expect(bad.filter((s) => s === 429)).toHaveLength(4);
    expect((await row(u.id)).totp_enabled).toBe(true);
  }, 60_000);
});

describe('3. after an administrator reset the second factor comes BEFORE the new password', () => {
  it('two-factor on: the temporary password alone reaches only the code step; the change screen is not reachable without the code', async () => {
    const u = await makeUser('forced', { mustChange: true, mfa: true });
    const b = new Browser();
    const uid = 'forced-uid';
    const csrf = await openSignIn(b, uid);
    const login = await b.send('POST', `/interaction/${uid}/login`, { email: u.email, password: PASSWORD, csrf });
    expect(login.view).toBe('totp');

    // trying to jump straight to the password step is refused and changes nothing
    const hashBefore = (await row(u.id)).password_hash;
    const jump = await b.send('POST', `/interaction/${uid}/password`, { csrf: String(login.locals.csrf), password: NEW_PASSWORD, confirm: NEW_PASSWORD });
    expect(jump.status).toBe(400);
    expect((await row(u.id)).password_hash).toBe(hashBefore);
    expect((await row(u.id)).must_change_password).toBe(true);

    // a WRONG code does not unlock the change either
    const wrong = await b.send('POST', `/interaction/${uid}/totp`, { csrf: String(login.locals.csrf), code: '000000' });
    expect(wrong.status).toBe(401);
    expect(wrong.view).toBe('totp');

    // the right code opens the change screen, and only then the password changes and the sign-in finishes with the real methods used
    const ok = await b.send('POST', `/interaction/${uid}/totp`, { csrf: String(login.locals.csrf), code: totpCode(u.secret, 1) });
    expect(ok.view).toBe('change-password');
    expect(finished).toHaveLength(0);
    const changed = await b.send('POST', `/interaction/${uid}/password`, { csrf: String(ok.locals.csrf), password: NEW_PASSWORD, confirm: NEW_PASSWORD });
    expect(changed.status).toBe(303);
    expect(finished).toEqual([{ uid, accountId: u.id, amr: AMR_MFA }]);
    const r = await row(u.id);
    expect(r.password_hash).not.toBe(hashBefore);
    expect(r.must_change_password).toBe(false);
  }, 60_000);

  it('two-factor off: unchanged behaviour (change screen straight away, finishes with the password method)', async () => {
    const u = await makeUser('forcednomfa', { mustChange: true });
    const b = new Browser();
    const uid = 'forced2-uid';
    const csrf = await openSignIn(b, uid);
    const login = await b.send('POST', `/interaction/${uid}/login`, { email: u.email, password: PASSWORD, csrf });
    expect(login.view).toBe('change-password');
    const changed = await b.send('POST', `/interaction/${uid}/password`, { csrf: String(login.locals.csrf), password: NEW_PASSWORD, confirm: NEW_PASSWORD });
    expect(changed.status).toBe(303);
    expect(finished).toEqual([{ uid, accountId: u.id, amr: AMR_PASSWORD }]);
  }, 60_000);

  it('an ordinary two-factor sign-in still finishes after the code, with the multi-factor methods', async () => {
    const u = await makeUser('plainmfa', { mfa: true });
    const b = new Browser();
    const uid = 'plain-uid';
    const csrf = await openSignIn(b, uid);
    const login = await b.send('POST', `/interaction/${uid}/login`, { email: u.email, password: PASSWORD, csrf });
    expect(login.view).toBe('totp');
    const ok = await b.send('POST', `/interaction/${uid}/totp`, { csrf: String(login.locals.csrf), code: totpCode(u.secret, 1) });
    expect(ok.status).toBe(303);
    expect(finished).toEqual([{ uid, accountId: u.id, amr: AMR_MFA }]);
    expect((await row(u.id)).mfa_failed_attempts).toBe(0);
  }, 60_000);
});

describe('4. a sign-in that carries no counter (recovery code) keeps the replay mark', () => {
  it('recordMfaSuccess without a counter leaves totp_last_counter alone; with a counter it advances and a repeat is a replay', async () => {
    const u = await makeUser('replay', { mfa: true });
    await recordMfaSuccess(u.id, 5_000_000);
    expect((await row(u.id)).totp_last_counter).toBe('5000000');
    expect(await recordMfaSuccess(u.id)).toEqual({ replay: false });
    expect((await row(u.id)).totp_last_counter).toBe('5000000'); // was NULL before the fix
    expect(await recordMfaSuccess(u.id, 5_000_000)).toEqual({ replay: true });
    expect(await recordMfaSuccess(u.id, 5_000_001)).toEqual({ replay: false });
    expect((await row(u.id)).totp_last_counter).toBe('5000001');
  });
});
