/**
 * The IdP as a resource server (KUP book chapters 7.6, 10, 11), end to end on a scratch database:
 *   a service client obtains a REAL token from the REAL /token endpoint, then calls the directory and the identity event feed, which verify it with
 *   the SDK against the IdP's own keys. The events come from database triggers, so they are written by every code path that changes a person.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import express from 'express';
import { startProvider, useScratchDatabase, type Harness } from './harness.js';

const KUP = path.resolve(import.meta.dirname, '../../../kup');
// ajv is this package's own dev dependency: borrowing it from the sibling kup/sdk workspace made the test unrunnable anywhere that workspace is absent.
const sdkRequire = createRequire(import.meta.url);
// The company tree keeps the shared standards and SDK templates in the kup workspace; a standalone edition carries copies under backend/docs/standards
// (deploy/saas-sync.cjs, EXTRAS). The first place that has the file wins, so the same test runs in both.
const shared = (kupRel: string, localRel: string): string => {
  const found = [path.join(KUP, kupRel), path.join(import.meta.dirname, '..', localRel)].find((p) => fs.existsSync(p));
  if (!found) throw new Error(`shared file not found: ${kupRel} (also looked for ${localRel})`);
  return found;
};
const AjvCtor = sdkRequire('ajv/dist/2020.js') as typeof import('ajv/dist/2020.js').default;

const IDP = 'urn:examplecorp:resource:idp';
const SECRET = (tag: string) => `${tag}-secret-0123456789-abcdefghijklmnopqrstu`.slice(0, 48);

process.env.PRODUCT_SERVICES_JSON = JSON.stringify([
  { client_id: 'svc-hub', client_secret: SECRET('hub'), name: 'Hub', allowed_cidrs: ['127.0.0.0/8', '::1/128'], grants: [{ resource: IDP, scopes: ['idp:directory.read', 'idp:directory.disable', 'idp:events.read'] }] },
  { client_id: 'svc-reader', client_secret: SECRET('reader'), name: 'Reader', allowed_cidrs: ['127.0.0.0/8', '::1/128'], grants: [{ resource: IDP, scopes: ['idp:directory.read', 'idp:events.read'] }] },
  { client_id: 'svc-dmsonly', client_secret: SECRET('dmsonly'), name: 'DMS only', allowed_cidrs: ['127.0.0.0/8', '::1/128'], grants: [{ resource: 'urn:examplecorp:resource:dms', scopes: ['dms:documents.read'] }] },
]);

let h: Harness;
let scratch: { drop: () => Promise<void> };
let pool: typeof import('../src/db/pool.js').pool;

async function tokenFor(clientId: string, resource: string, scope: string): Promise<string> {
  const res = await fetch(`${h.base}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: SECRET(clientId.replace('svc-', '')), resource, scope }),
  });
  const body = (await res.json()) as Record<string, any>;
  assert.equal(res.status, 200, JSON.stringify(body));
  return body.access_token as string;
}

const call = async (method: 'GET' | 'POST', url: string, token: string | null, body?: unknown) => {
  const res = await fetch(`${h.base}${url}`, {
    method,
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}), 'x-request-id': 'req-test-1' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, headers: res.headers, json: (await res.json().catch(() => ({}))) as any };
};

async function mkUser(tag: string, opts: { platform?: boolean; active?: boolean } = {}) {
  // The database refuses to create a platform administrator without the owner's vault (migration 015), which is the protection working. These
  // tests are about what the FEED and the DIRECTORY do with such an account, so the one guard trigger is suspended around the insert, in this
  // scratch database only.
  if (opts.platform) await pool.query('ALTER TABLE idp_users DISABLE TRIGGER idp_platform_admin_guard_users');
  try {
    return await insertUser(tag, opts);
  } finally {
    if (opts.platform) await pool.query('ALTER TABLE idp_users ENABLE TRIGGER idp_platform_admin_guard_users');
  }
}

async function insertUser(tag: string, opts: { platform?: boolean; active?: boolean }) {
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active, is_platform_admin)
     VALUES ($1, TRUE, 'Jest', $2, 'unused', 'local', $3, $4) RETURNING id`,
    [`${tag}@example.invalid`, tag, opts.active ?? true, opts.platform ?? false],
  );
  return { id: rows[0]!.id, email: `${tag}@example.invalid` };
}

const events = async (sinceId = 0) =>
  (await pool.query<{ id: string; type: string; subject: string; data: any; data_class: string; event_id: string }>('SELECT id, type, subject, data, data_class, event_id FROM event_log WHERE id > $1 ORDER BY id', [sinceId])).rows;
const head = async () => Number((await pool.query('SELECT COALESCE(max(id), 0) AS h FROM event_log')).rows[0].h);

before(async () => {
  scratch = await useScratchDatabase('idp_p11_events_scratch');
  pool = (await import('../src/db/pool.js')).pool;
  h = await startProvider({
    mount: async (app) => {
      const { internalDirectoryRouter } = await import('../src/api/v1/internal-directory.router.js');
      const { identityEventsRouter } = await import('../src/api/v1/identity-events.router.js');
      const { lastStopErrorHandler } = await import('../src/http/api-errors.js');
      app.use('/api/v1/internal/directory', internalDirectoryRouter());
      app.use('/api/v1', identityEventsRouter());
      app.use(lastStopErrorHandler());
    },
  });
});

after(async () => {
  await h?.stop();
  await scratch?.drop();
});

describe('who may call', () => {
  it('no token is 401; a token for ANOTHER resource is 401 (a token is for exactly one); a missing scope is 403', async () => {
    const person = await mkUser('who-may-call');
    assert.equal((await call('GET', `/api/v1/internal/directory/users/${person.email}`, null)).status, 401);
    const dms = await tokenFor('svc-dmsonly', 'urn:examplecorp:resource:dms', 'dms:documents.read');
    assert.equal((await call('GET', `/api/v1/internal/directory/users/${person.email}`, dms)).status, 401);
    const reader = await tokenFor('svc-reader', IDP, 'idp:events.read');
    assert.equal((await call('GET', `/api/v1/internal/directory/users/${person.email}`, reader)).status, 403, 'events.read does not allow reading the directory');
    const readerDir = await tokenFor('svc-reader', IDP, 'idp:directory.read');
    assert.equal((await call('POST', `/api/v1/internal/directory/users/${person.email}/disable`, readerDir, {})).status, 403, 'directory.read does not allow disabling');
  });

  it('a token minted by the IdP for ITSELF validates against the shared schema, is accepted by its own verifier and refused for another audience', async () => {
    const { mintInternalToken, idpServiceVerifier } = await import('../src/auth/service-tokens.js');
    const t = await mintInternalToken('urn:examplecorp:resource:dms', ['dms:roles.resolve']);
    const claims = decodeJwt(t) as Record<string, any>;
    assert.equal(claims.sub, 'svc-idp');
    assert.equal(claims.client_id, 'svc-idp');
    assert.equal(decodeProtectedHeader(t).typ, 'at+jwt');
    const schema = JSON.parse(fs.readFileSync(shared('docs/standards/schemas/service-token.schema.json', 'docs/standards/schemas/service-token.schema.json'), 'utf8'));
    const validate = new AjvCtor({ allErrors: true, strict: false }).compile(schema);
    assert.equal(validate({ header: decodeProtectedHeader(t), claims }), true, JSON.stringify(validate.errors));
    // As a token for the IdP itself it verifies against the IdP's own keys; one addressed to DMS does not verify here.
    const self = await mintInternalToken(IDP, ['idp:directory.read']);
    assert.equal((await idpServiceVerifier().verify(self)).clientId, 'svc-idp');
    await assert.rejects(idpServiceVerifier().verify(t));
    await assert.rejects(mintInternalToken('not-a-resource', ['x:y.read']));
    await assert.rejects(mintInternalToken(IDP, []));
  });
});

describe('reading the directory', () => {
  it('answers the facts a system needs and NOTHING secret', async () => {
    const person = await mkUser('reads-directory');
    await pool.query("INSERT INTO idp_user_groups (user_id, group_dn) VALUES ($1, 'CN=Staff,DC=jest,DC=invalid')", [person.id]);
    const token = await tokenFor('svc-reader', IDP, 'idp:directory.read');
    const r = await call('GET', `/api/v1/internal/directory/users/${encodeURIComponent(person.email.toUpperCase())}`, token);
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.equal(r.json.data.sub, person.id);
    assert.equal(r.json.data.email, person.email);
    assert.equal(r.json.data.active, true);
    assert.deepEqual(r.json.data.groups, ['CN=Staff,DC=jest,DC=invalid']);
    const text = JSON.stringify(r.json);
    for (const forbidden of ['password', 'totp_secret', 'secret', 'recovery', 'hash']) assert.ok(!text.toLowerCase().includes(forbidden), forbidden);
    assert.equal(r.headers.get('cache-control'), 'no-store');
  });

  it('an unknown address and the platform administrator are the SAME answer, and a malformed address is a 400', async () => {
    const pa = await mkUser('pa-hidden', { platform: true });
    const token = await tokenFor('svc-reader', IDP, 'idp:directory.read');
    const unknown = await call('GET', '/api/v1/internal/directory/users/nobody@example.invalid', token);
    const hidden = await call('GET', `/api/v1/internal/directory/users/${pa.email}`, token);
    assert.equal(unknown.status, 404);
    assert.equal(hidden.status, 404);
    assert.deepEqual(hidden.json, unknown.json, 'no oracle for the platform administrator');
    assert.equal((await call('GET', '/api/v1/internal/directory/users/not-an-email', token)).status, 400);
  });
});

describe('offboarding: disabling a person', () => {
  it('a dry run changes nothing and says what a real run would end', async () => {
    const person = await mkUser('dry-run');
    await pool.query(`INSERT INTO oidc_artifacts (id, kind, payload, expires_at) VALUES ('dry-sess', 'Session', $1, now() + interval '1 hour')`, [JSON.stringify({ accountId: person.id })]);
    const token = await tokenFor('svc-hub', IDP, 'idp:directory.disable');
    const before = await head();
    const r = await call('POST', `/api/v1/internal/directory/users/${person.email}/disable`, token, { dryRun: true });
    assert.equal(r.status, 200);
    assert.deepEqual([r.json.data.dryRun, r.json.data.wouldChange], [true, true]);
    assert.equal(r.json.data.wouldEnd.ssoSessions, 1);
    assert.equal((await pool.query('SELECT is_active FROM idp_users WHERE id = $1', [person.id])).rows[0].is_active, true);
    assert.equal((await events(before)).length, 0, 'a dry run writes no event');
    assert.equal(Number((await pool.query("SELECT count(*) AS n FROM oidc_artifacts WHERE id = 'dry-sess'")).rows[0].n), 1);
  });

  it('disables the person, ends their sessions, audits it under the CALLER, and writes user.disabled in the same transaction', async () => {
    const person = await mkUser('real-disable');
    await pool.query(`INSERT INTO oidc_artifacts (id, kind, payload, expires_at) VALUES ('real-sess', 'Session', $1, now() + interval '1 hour')`, [JSON.stringify({ accountId: person.id })]);
    const token = await tokenFor('svc-hub', IDP, 'idp:directory.disable');
    const before = await head();
    const r = await call('POST', `/api/v1/internal/directory/users/${person.email}/disable`, token, { reason: 'left the company' });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.deepEqual([r.json.data.changed, r.json.data.sessionsEnded], [true, true]);
    assert.equal((await pool.query('SELECT is_active FROM idp_users WHERE id = $1', [person.id])).rows[0].is_active, false);
    assert.equal(Number((await pool.query("SELECT count(*) AS n FROM oidc_artifacts WHERE id = 'real-sess'")).rows[0].n), 0, 'the session is gone');
    const audit = (await pool.query("SELECT actor_email, action, target, detail FROM idp_admin_audit WHERE action = 'user.disable' AND target = $1", [person.email])).rows[0];
    assert.equal(audit.actor_email, 'svc-hub');
    assert.equal(audit.detail.via, 'directory-api');
    assert.equal(audit.detail.reason, 'left the company');
    assert.equal(audit.detail.requestId, 'req-test-1');
    const ev = (await events(before)).map((e) => e.type);
    assert.deepEqual(ev, ['user.disabled', 'session.revoked']);
  });

  it('is idempotent: disabling someone already disabled answers 200 changed:false and writes nothing', async () => {
    const person = await mkUser('already-off', { active: false });
    const token = await tokenFor('svc-hub', IDP, 'idp:directory.disable');
    const before = await head();
    const r = await call('POST', `/api/v1/internal/directory/users/${person.email}/disable`, token, {});
    assert.deepEqual([r.status, r.json.data.changed, r.json.data.alreadyDisabled], [200, false, true]);
    assert.equal((await events(before)).length, 0);
  });

  it('cannot touch the platform administrator (it reads as an unknown address), and refuses a body with unknown fields', async () => {
    const pa = await mkUser('pa-protected', { platform: true });
    const token = await tokenFor('svc-hub', IDP, 'idp:directory.disable');
    assert.equal((await call('POST', `/api/v1/internal/directory/users/${pa.email}/disable`, token, {})).status, 404);
    assert.equal((await pool.query('SELECT is_active FROM idp_users WHERE id = $1', [pa.id])).rows[0].is_active, true);
    const person = await mkUser('bad-body');
    assert.equal((await call('POST', `/api/v1/internal/directory/users/${person.email}/disable`, token, { dryRun: true, evil: 1 })).status, 400);
  });
});

describe('the identity event feed', () => {
  it('every way of changing a person writes its event in the same transaction: create, disable, enable, roles, group mapping', async () => {
    const before = await head();
    const person = await mkUser('feed-person');
    await pool.query('UPDATE idp_users SET is_active = FALSE WHERE id = $1', [person.id]);
    await pool.query('UPDATE idp_users SET is_active = TRUE WHERE id = $1', [person.id]);
    await pool.query('UPDATE idp_users SET given_name = $2 WHERE id = $1', [person.id, 'Renamed']); // not an identity event
    await pool.query("INSERT INTO idp_client_roles (client_id, role_name, display_name) VALUES ('feed-app', 'feed-editor', 'Editor'), ('feed-app', 'feed-viewer', 'Viewer') ON CONFLICT DO NOTHING");
    const { setGrantedRoles } = await import('../src/auth/client-user-roles.js');
    await setGrantedRoles(person.email, 'feed-app', ['feed-editor', 'feed-viewer'], 'jest');
    await pool.query("INSERT INTO idp_client_group_roles (client_id, group_dn, role_name) VALUES ('feed-app', 'CN=G,DC=x', 'feed-editor')");
    const got = (await events(before)).map((e) => e.type);
    assert.deepEqual(got, ['user.created', 'user.disabled', 'user.enabled', 'user.roles_changed', 'app_roles.mapping_changed']);
    const created = (await events(before))[0]!;
    assert.deepEqual(created.data, { sub: person.id, source: 'local', active: true });
    assert.equal(created.subject, `user/${person.id}`);
    assert.equal(created.data_class, 'internal');
    // Replacing the roles is a DELETE then INSERTs: still ONE event per statement, never one per row.
    const mid = await head();
    await setGrantedRoles(person.email, 'feed-app', ['feed-viewer'], 'jest');
    assert.deepEqual((await events(mid)).map((e) => e.type), ['user.roles_changed', 'user.roles_changed']);
  });

  it('a rolled-back change leaves NO event (an event exists if and only if the change committed)', async () => {
    const before = await head();
    const c = await pool.connect();
    await c.query('BEGIN');
    await c.query(`INSERT INTO idp_users (email, email_verified, source, is_active) VALUES ('rolled-back@example.invalid', TRUE, 'local', TRUE)`);
    await c.query('ROLLBACK');
    c.release();
    assert.equal((await events(before)).length, 0);
  });

  it('the platform administrator NEVER appears: no event for creating it, changing its roles or anything else', async () => {
    const before = await head();
    const pa = await mkUser('pa-events', { platform: true });
    await pool.query("INSERT INTO idp_client_roles (client_id, role_name, display_name) VALUES ('feed-app', 'pa-role', 'PA') ON CONFLICT DO NOTHING");
    await pool.query('INSERT INTO idp_client_user_roles (email, client_id, role_name, granted_by) VALUES ($1, $2, $3, $4)', [pa.email, 'feed-app', 'pa-role', 'jest']);
    const { revokeAllSessions } = await import('../src/auth/revoke.js');
    await revokeAllSessions(pa.id, pa.email);
    assert.deepEqual(await events(before), []);
  });

  it('event ids are uuid v7', async () => {
    const all = await events(0);
    assert.ok(all.length > 3);
    for (const e of all) assert.match(e.event_id, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it('GET /api/v1/events serves the feed with a service token: ordered, paged, X-Feed-Head, and refuses a token without the scope', async () => {
    const hubDir = await tokenFor('svc-hub', IDP, 'idp:directory.read');
    assert.equal((await call('GET', '/api/v1/events?after=0', hubDir)).status, 403);
    assert.equal((await call('GET', '/api/v1/events', null)).status, 401);
    const token = await tokenFor('svc-reader', IDP, 'idp:events.read');
    const first = await call('GET', '/api/v1/events?after=0&limit=3', token);
    assert.equal(first.status, 200);
    assert.equal(first.json.data.length, 3);
    assert.equal(first.json.hasMore, true);
    assert.equal(Number(first.headers.get('x-feed-head')), await head());
    for (const e of first.json.data) {
      assert.equal(e.source, 'idp');
      assert.ok(['user.created', 'user.disabled', 'user.enabled', 'user.roles_changed', 'app_roles.mapping_changed', 'session.revoked'].includes(e.type));
    }
    const rest = await call('GET', `/api/v1/events?after=${first.json.next}&limit=500`, token);
    assert.equal(first.json.data.length + rest.json.data.length, (await events(0)).length);
  });

  it('END TO END: the SDK consumer follows the real feed with a real service token, applies each event once, and a restart resumes', async () => {
    const { createConsumer, httpFeedFetcher, ServiceTokenClient } = await import('../src/sdk/index.js');
    for (const f of ['002_feed_consumer.sql']) await pool.query(fs.readFileSync(shared(`sdk/migrations-template/${f}`, `docs/standards/sdk-migrations-template/${f}`), 'utf8'));
    await pool.query('CREATE TABLE IF NOT EXISTS seen (event_id UUID PRIMARY KEY, type TEXT)');
    const tokens = new ServiceTokenClient({ tokenUrl: `${h.base}/token`, clientId: 'svc-reader', clientSecret: SECRET('reader') });
    const make = () =>
      createConsumer({
        db: pool,
        producer: 'idp',
        pageSize: 4,
        fetchPage: httpFeedFetcher({ baseUrl: `${h.base}/api/v1`, tokens, resource: IDP, scopes: ['idp:events.read'] }),
        handler: async (e, tx) => void (await tx.query('INSERT INTO seen (event_id, type) VALUES ($1, $2)', [e.id, e.type])),
        sleep: async () => undefined,
      });
    const total = (await events(0)).length;
    let applied = 0;
    const consumer = make();
    for (let i = 0; i < Math.ceil(total / 4) + 1; i++) applied += (await consumer.consumeOnce()).applied;
    assert.equal(applied, total);
    // A new event after the consumer caught up; a RESTARTED consumer picks up only that one.
    const person = await mkUser('after-restart');
    const s = await make().consumeOnce();
    assert.deepEqual([s.applied, s.duplicates], [1, 0]);
    assert.equal((await pool.query("SELECT type FROM seen ORDER BY type DESC LIMIT 1")).rows.length, 1);
    assert.equal(Number((await pool.query('SELECT count(*) AS n FROM seen')).rows[0].n), total + 1);
    void person;
  });
});

describe('retention and the shared SDK', () => {
  it('purges events older than 400 days and nothing newer', async () => {
    const { purgeOldEvents } = await import('../src/ops/eventsRetention.js');
    await pool.query("UPDATE event_log SET occurred_at = now() - interval '401 days' WHERE id = (SELECT min(id) FROM event_log)");
    const before = Number((await pool.query('SELECT count(*) AS n FROM event_log')).rows[0].n);
    assert.equal(await purgeOldEvents(), 1);
    assert.equal(Number((await pool.query('SELECT count(*) AS n FROM event_log')).rows[0].n), before - 1);
  });

  it('the SDK copy in this repository is byte-identical to the one in the kup workspace', { skip: !fs.existsSync(KUP) && 'there is no kup workspace next to this checkout (a standalone edition)' }, async () => {
    const { hashTree } = await import(path.join(KUP, 'tools/sdk-sync.mjs').replace(/\\/g, '/').replace(/^([A-Za-z]):/, 'file:///$1:'));
    const record = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '../src/sdk/SDK_VERSION'), 'utf8'));
    const actual = hashTree(path.join(import.meta.dirname, '../src/sdk'));
    assert.equal(actual.hash, record.hash, 'SSO/backend/src/sdk was edited in place: change the SDK in kup/sdk and run npm run sdk:sync');
  });
});
