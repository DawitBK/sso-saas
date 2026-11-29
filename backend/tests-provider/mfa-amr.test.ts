/**
 * Per-application two-factor sign-in, the `amr` claim and step-up (KUP book P5A-09, decision B17), proved through the REAL sign-in flow:
 * the real authorize endpoint, the real interaction router (login and authenticator screens), the real token endpoint, a scratch database.
 * A cookie-jar "browser" drives it exactly as a person's browser would; nothing is mocked.
 *
 * The step-up claim the DCC relies on ("prompt=login or max_age=0 forces a fresh sign-in") is confirmed here against the library, not assumed.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import { decodeJwt } from 'jose';
import { Browser, startProvider, useScratchDatabase, type Harness, type Outcome } from './harness.js';
import { totpCode } from '../tests/helpers/ownerHelpers.js';

const SECRET_A = 'jest-mfa-secret-alpha-0123456789ab';
const SECRET_B = 'jest-mfa-secret-bravo-0123456789ab';
const REDIRECT_A = 'http://127.0.0.1:59011/callback';
const REDIRECT_B = 'http://127.0.0.1:59012/callback';
const PASSWORD = 'Correct-Horse-Battery-9!';

process.env.PRODUCT_CLIENTS_JSON = JSON.stringify([
  { client_id: 'mfa-alpha', client_secret: SECRET_A, name: 'MFA Alpha', redirect_uris: [REDIRECT_A], post_logout_redirect_uris: [] },
  { client_id: 'mfa-bravo', client_secret: SECRET_B, name: 'MFA Bravo', redirect_uris: [REDIRECT_B], post_logout_redirect_uris: [] },
]);

let h: Harness;
let scratch: { drop: () => Promise<void> };
let pool: typeof import('../src/db/pool.js').pool;
let setRequired: (apps: string[]) => void;
const people: Record<string, { id: string; email: string; totpSecret?: string; recovery?: string[] }> = {};

async function mkPerson(tag: string, opts: { totp?: boolean; recovery?: boolean } = {}) {
  const { hashPassword } = await import('../src/auth/password.js');
  const email = `${tag}@example.invalid`;
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active)
     VALUES ($1, TRUE, 'Jest', $2, $3, 'local', TRUE) RETURNING id`,
    [email, tag, await hashPassword(PASSWORD)],
  );
  const person: (typeof people)[string] = { id: rows[0]!.id, email };
  if (opts.totp) {
    const { generateTotpSecret } = await import('../src/auth/totp.js');
    const { enableTotp } = await import('../src/auth/local-users.js');
    person.totpSecret = generateTotpSecret();
    await enableTotp(person.id, person.totpSecret, 0);
  }
  if (opts.recovery) {
    const { replaceRecoveryCodes } = await import('../src/auth/recovery-codes.js');
    person.recovery = await replaceRecoveryCodes(person.id);
  }
  people[tag] = person;
  return person;
}

const pkce = () => {
  const verifier = crypto.randomBytes(32).toString('base64url');
  return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
};

type App = 'alpha' | 'bravo';
const APPS = {
  alpha: { clientId: 'mfa-alpha', secret: SECRET_A, redirect: REDIRECT_A },
  bravo: { clientId: 'mfa-bravo', secret: SECRET_B, redirect: REDIRECT_B },
};

/** Start sign-in to an application; returns the screen or the code. */
function start(b: Browser, app: App, extra: Record<string, string> = {}) {
  const a = APPS[app];
  const p = pkce();
  const url = b.authorizeUrl({ clientId: a.clientId, redirectUri: a.redirect, scope: 'openid profile email', challenge: p.challenge, extra });
  return b.go(url).then((outcome) => ({ outcome, verifier: p.verifier }));
}

async function redeem(app: App, code: string, verifier: string) {
  const a = APPS[app];
  const res = await fetch(`${h.base}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: a.redirect, code_verifier: verifier, client_id: a.clientId, client_secret: a.secret }),
  });
  const body = (await res.json()) as Record<string, any>;
  assert.equal(res.status, 200, JSON.stringify(body));
  return decodeJwt(body.id_token) as Record<string, any>;
}

function expectView(o: Outcome, view: string): Extract<Outcome, { kind: 'view' }> {
  assert.equal(o.kind, 'view', `expected the "${view}" screen, got ${JSON.stringify(o).slice(0, 300)}`);
  assert.equal((o as { view: string }).view, view);
  return o as Extract<Outcome, { kind: 'view' }>;
}

/** Password step. Returns whatever the flow shows next. */
async function enterPassword(b: Browser, screen: Extract<Outcome, { kind: 'view' }>, email: string, password = PASSWORD) {
  return b.submit(screen.uid, 'login', { email, password }, screen.locals.csrf);
}

async function bump(): Promise<void> {
  // The authenticator replay guard refuses a counter at or below the last accepted one; moving the stored counter back keeps tests independent.
  await pool.query('UPDATE idp_users SET totp_last_counter = 0 WHERE totp_enabled = TRUE');
}

before(async () => {
  scratch = await useScratchDatabase('idp_p5a_mfa_scratch');
  pool = (await import('../src/db/pool.js')).pool;
  h = await startProvider({ interactions: true });
  const store = await import('../src/settings/store.js');
  setRequired = (apps) => store.__setSnapshotForTests(apps.length ? { 'mfa.requiredApps': apps } : {});
});

after(async () => {
  await h?.stop();
  await scratch?.drop();
});

beforeEach(() => {
  setRequired([]);
});

const browser = () => new Browser(h.base, h.issuer, [REDIRECT_A, REDIRECT_B]);

describe('the setting', () => {
  it('is registered as a platform-administrator-only list of applications, empty by default, and its default validates', async () => {
    const { settingDef, parseSettingValue } = await import('../src/settings/registry.js');
    const def = settingDef('mfa.requiredApps')!;
    assert.equal(def.type, 'apps');
    assert.equal(def.editableBy, 'platform');
    assert.deepEqual(def.defaultValue(), []);
    assert.equal(parseSettingValue(def, def.defaultValue(), ['mfa-alpha']).ok, true);
    assert.equal(parseSettingValue(def, ['no-such-app'], ['mfa-alpha']).ok, false);
  });
});

describe('amr in the id_token (nothing required)', () => {
  it('a password-only sign-in is amr [pwd], and the claim is additive (everything else in the token is as before)', async () => {
    const p = await mkPerson('pwd-only');
    const b = browser();
    const { outcome, verifier } = await start(b, 'alpha');
    const login = expectView(outcome, 'login');
    const done = await enterPassword(b, login, p.email);
    assert.equal(done.kind, 'code', JSON.stringify(done).slice(0, 300));
    const claims = await redeem('alpha', (done as { code: string }).code, verifier);
    assert.deepEqual(claims.amr, ['pwd']);
    assert.equal(claims.email, p.email);
    assert.equal(claims.aud, 'mfa-alpha');
    assert.equal(typeof claims.auth_time, 'number');
  });

  it('a sign-in with an authenticator code is amr [pwd, otp, mfa]', async () => {
    await bump();
    const p = await mkPerson('with-totp', { totp: true });
    const b = browser();
    const { outcome, verifier } = await start(b, 'alpha');
    const afterPw = await enterPassword(b, expectView(outcome, 'login'), p.email);
    const totp = expectView(afterPw, 'totp');
    const done = await b.submit(totp.uid, 'totp', { code: totpCode(p.totpSecret!) }, totp.locals.csrf);
    assert.equal(done.kind, 'code', JSON.stringify(done).slice(0, 300));
    const claims = await redeem('alpha', (done as { code: string }).code, verifier);
    assert.deepEqual(claims.amr, ['pwd', 'otp', 'mfa']);
  });

  it('a sign-in with a recovery code is also amr [pwd, otp, mfa]', async () => {
    const p = await mkPerson('with-recovery', { totp: true, recovery: true });
    const b = browser();
    const { outcome, verifier } = await start(b, 'alpha');
    const totp = expectView(await enterPassword(b, expectView(outcome, 'login'), p.email), 'totp');
    const done = await b.submit(totp.uid, 'totp', { code: p.recovery![0]! }, totp.locals.csrf);
    assert.equal(done.kind, 'code', JSON.stringify(done).slice(0, 300));
    const claims = await redeem('alpha', (done as { code: string }).code, verifier);
    assert.deepEqual(claims.amr, ['pwd', 'otp', 'mfa']);
  });

  it('a wrong authenticator code is refused and no code is issued', async () => {
    const p = people['with-totp']!;
    const b = browser();
    const { outcome } = await start(b, 'alpha');
    const totp = expectView(await enterPassword(b, expectView(outcome, 'login'), p.email), 'totp');
    const refused = await b.submit(totp.uid, 'totp', { code: '000000' }, totp.locals.csrf);
    assert.notEqual(refused.kind, 'code');
  });
});

describe('an application in mfa.requiredApps', () => {
  it('a person WITHOUT an authenticator is refused with the way forward, and no code is issued', async () => {
    setRequired(['mfa-alpha']);
    const p = people['pwd-only']!;
    const b = browser();
    const { outcome } = await start(b, 'alpha');
    const refused = await enterPassword(b, expectView(outcome, 'login'), p.email);
    const screen = expectView(refused, 'login');
    assert.equal(screen.status, 403);
    assert.match(String(screen.locals.error), /Two-factor sign-in is required for this application/);
    assert.match(String(screen.locals.error), /Portal > Security/);
  });

  it('the same person signs in to an application that is NOT in the list, as before', async () => {
    setRequired(['mfa-alpha']);
    const p = people['pwd-only']!;
    const b = browser();
    const { outcome } = await start(b, 'bravo');
    const done = await enterPassword(b, expectView(outcome, 'login'), p.email);
    assert.equal(done.kind, 'code');
  });

  it('a person WITH an authenticator is let in and the token says so', async () => {
    setRequired(['mfa-alpha']);
    await bump();
    const p = people['with-totp']!;
    const b = browser();
    const { outcome, verifier } = await start(b, 'alpha');
    const totp = expectView(await enterPassword(b, expectView(outcome, 'login'), p.email), 'totp');
    const done = await b.submit(totp.uid, 'totp', { code: totpCode(p.totpSecret!) }, totp.locals.csrf);
    assert.equal(done.kind, 'code');
    assert.deepEqual((await redeem('alpha', (done as { code: string }).code, verifier)).amr, ['pwd', 'otp', 'mfa']);
  });

  it('the refusal never counts toward a lockout (the password was right)', async () => {
    const { rows } = await pool.query("SELECT reason FROM idp_login_events WHERE email = $1 AND reason = 'mfa_required'", [people['pwd-only']!.email]);
    assert.ok(rows.length >= 1, 'recorded for the administrators');
    const { rows: u } = await pool.query('SELECT failed_logins, locked_until FROM idp_users WHERE id = $1', [people['pwd-only']!.id]);
    assert.equal(Number(u[0].failed_logins), 0);
    assert.equal(u[0].locked_until, null);
  });

  it('an OLD password-only SSO session cannot walk into a required application: it is sent back through sign-in', async () => {
    const p = people['pwd-only']!;
    const b = browser();
    // 1. Sign in to an application that does not require it (password only): an SSO session now exists.
    const first = await start(b, 'bravo');
    const done = await enterPassword(b, expectView(first.outcome, 'login'), p.email);
    assert.equal(done.kind, 'code');
    // 2. The SSO session is reused silently for another application that does not require it (single sign-on still works).
    const silent = await start(b, 'bravo');
    assert.equal(silent.outcome.kind, 'code', 'SSO reuse must be unchanged for applications that do not require it');
    // 3. Now the requirement is switched on for alpha: the same session is NOT enough.
    setRequired(['mfa-alpha']);
    const gated = await start(b, 'alpha');
    assert.equal(gated.outcome.kind, 'view', 'a password-only session must not reach a required application');
    assert.equal((gated.outcome as { view: string }).view, 'login');
  });

  it('a session that DID use the second factor is reused silently for a required application', async () => {
    await bump();
    const p = people['with-totp']!;
    const b = browser();
    const first = await start(b, 'bravo');
    const totp = expectView(await enterPassword(b, expectView(first.outcome, 'login'), p.email), 'totp');
    assert.equal((await b.submit(totp.uid, 'totp', { code: totpCode(p.totpSecret!) }, totp.locals.csrf)).kind, 'code');
    setRequired(['mfa-alpha']);
    const reused = await start(b, 'alpha');
    assert.equal(reused.outcome.kind, 'code', 'one second-factor sign-in covers every application');
    assert.deepEqual((await redeem('alpha', (reused.outcome as { code: string }).code, reused.verifier)).amr, ['pwd', 'otp', 'mfa']);
  });
});

describe('step-up: what the DCC relies on', () => {
  async function signedInWithTotp() {
    await bump();
    const p = people['with-totp']!;
    const b = browser();
    const first = await start(b, 'alpha');
    const totp = expectView(await enterPassword(b, expectView(first.outcome, 'login'), p.email), 'totp');
    const done = await b.submit(totp.uid, 'totp', { code: totpCode(p.totpSecret!) }, totp.locals.csrf);
    assert.equal(done.kind, 'code');
    return { b, p };
  }

  it('without a step-up parameter the existing session is reused silently', async () => {
    const { b } = await signedInWithTotp();
    assert.equal((await start(b, 'alpha')).outcome.kind, 'code');
  });

  it('prompt=login forces a fresh sign-in even though a session exists', async () => {
    const { b } = await signedInWithTotp();
    const stepped = await start(b, 'alpha', { prompt: 'login' });
    assert.equal(stepped.outcome.kind, 'view');
    assert.equal((stepped.outcome as { view: string }).view, 'login');
  });

  it('max_age=0 forces a fresh sign-in', async () => {
    const { b } = await signedInWithTotp();
    const stepped = await start(b, 'alpha', { max_age: '0' });
    assert.equal(stepped.outcome.kind, 'view');
    assert.equal((stepped.outcome as { view: string }).view, 'login');
  });

  it('after the fresh sign-in the token carries a NEW auth_time and amr with mfa', async () => {
    await bump();
    const { b, p } = await signedInWithTotp();
    const before = Math.floor(Date.now() / 1000);
    await new Promise((r) => setTimeout(r, 1100));
    const stepped = await start(b, 'alpha', { prompt: 'login', max_age: '0' });
    const afterPw = await enterPassword(b, expectView(stepped.outcome, 'login'), p.email);
    const totp = expectView(afterPw, 'totp');
    await bump();
    const done = await b.submit(totp.uid, 'totp', { code: totpCode(p.totpSecret!) }, totp.locals.csrf);
    assert.equal(done.kind, 'code', JSON.stringify(done).slice(0, 200));
    const claims = await redeem('alpha', (done as { code: string }).code, stepped.verifier);
    assert.ok(claims.auth_time > before, `auth_time ${claims.auth_time} must be after ${before}`);
    assert.ok(claims.amr.includes('mfa'));
  });
});
