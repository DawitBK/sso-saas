/**
 * Machine identity (KUP book chapter 7), proved against the REAL provider and the REAL token endpoint on a scratch database.
 *
 * Two things matter above all:
 *   1. a client can never obtain a token it was not granted (wrong resource, wrong scope, wrong address, wrong secret, switched off);
 *   2. what the IdP really issues is what the SDK's verifier accepts and what docs/standards/kup/schemas/service-token.schema.json describes,
 *      so the real IdP and the SDK's fake IdP cannot drift apart without a test failing on one side or the other.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { decodeJwt, decodeProtectedHeader } from 'jose';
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

const SECRET = 'service-secret-alpha-0123456789-abcdefghij';
const RES = 'urn:examplecorp:resource:svcdemo';
const OTHER = 'urn:examplecorp:resource:svcother';

process.env.PRODUCT_RESOURCES_JSON = JSON.stringify([
  { resource: RES, name: 'Service demo', scopes: [{ scope: 'svcdemo:items.read', description: 'read' }, { scope: 'svcdemo:items.write', description: 'write' }] },
  { resource: OTHER, name: 'Other demo', ttl_seconds: 120, scopes: [{ scope: 'svcother:things.read', description: 'read' }] },
]);
process.env.PRODUCT_SERVICES_JSON = JSON.stringify([
  {
    client_id: 'svc-alpha',
    client_secret: SECRET,
    name: 'Alpha',
    allowed_cidrs: ['127.0.0.0/8', '::1/128'],
    grants: [
      { resource: RES, scopes: ['svcdemo:items.read', 'svcdemo:items.write'] },
      { resource: 'urn:examplecorp:resource:kup-hub', scopes: ['kup-hub:master-data.read'] },
    ],
  },
  { client_id: 'svc-narrow', client_secret: SECRET.replace('alpha', 'narrow'), name: 'Narrow', allowed_cidrs: ['127.0.0.1/32', '::1/128'], grants: [{ resource: RES, scopes: ['svcdemo:items.read'] }] },
  { client_id: 'svc-elsewhere', client_secret: SECRET.replace('alpha', 'elsewh'), name: 'Elsewhere', allowed_cidrs: ['10.99.0.0/16'], grants: [{ resource: RES, scopes: ['svcdemo:items.read'] }] },
  { client_id: 'svc-nogrants', client_secret: SECRET.replace('alpha', 'nogran'), name: 'No grants', allowed_cidrs: ['127.0.0.1/32', '::1/128'], grants: [] },
]);
process.env.PRODUCT_CLIENTS_JSON = JSON.stringify([
  { client_id: 'user-app', client_secret: 'user-app-secret-0123456789ab', name: 'User app', redirect_uris: ['http://127.0.0.1:59031/cb'], post_logout_redirect_uris: [] },
]);

let h: Harness;
let scratch: { drop: () => Promise<void> };
let pool: typeof import('../src/db/pool.js').pool;
let metrics: typeof import('../src/ops/serviceMetrics.js');
let validateSchema: (token: string) => { ok: boolean; errors: unknown };

const SECRETS: Record<string, string> = {
  'svc-alpha': SECRET,
  'svc-narrow': SECRET.replace('alpha', 'narrow'),
  'svc-elsewhere': SECRET.replace('alpha', 'elsewh'),
  'svc-nogrants': SECRET.replace('alpha', 'nogran'),
};

async function token(clientId: string, params: Record<string, string | string[]>, secret = SECRETS[clientId]!) {
  const body = new URLSearchParams();
  body.set('grant_type', 'client_credentials');
  body.set('client_id', clientId);
  body.set('client_secret', secret);
  for (const [k, v] of Object.entries(params)) for (const one of Array.isArray(v) ? v : [v]) body.append(k, one);
  const res = await fetch(`${h.base}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body });
  return { status: res.status, body: (await res.json()) as Record<string, any> };
}

const ask = (clientId: string, resource: string, scope: string) => token(clientId, { resource, scope });

before(async () => {
  scratch = await useScratchDatabase('idp_p7_service_scratch');
  pool = (await import('../src/db/pool.js')).pool;
  metrics = await import('../src/ops/serviceMetrics.js');
  h = await startProvider();
  const schema = JSON.parse(fs.readFileSync(shared('docs/standards/schemas/service-token.schema.json', 'docs/standards/schemas/service-token.schema.json'), 'utf8'));
  const validate = new AjvCtor({ allErrors: true, strict: false }).compile(schema);
  validateSchema = (t) => ({ ok: validate({ header: decodeProtectedHeader(t), claims: decodeJwt(t) }) as boolean, errors: validate.errors });
});

after(async () => {
  await h?.stop();
  await scratch?.drop();
});

describe('registration', () => {
  it('seeds the service clients as kind=service with only the client_credentials grant, no redirect addresses', async () => {
    const { rows } = await pool.query("SELECT client_id, kind, grant_types, redirect_uris, allowed_cidrs FROM idp_clients WHERE kind = 'service' ORDER BY client_id");
    assert.deepEqual(rows.map((r) => r.client_id), ['svc-alpha', 'svc-elsewhere', 'svc-narrow', 'svc-nogrants']);
    for (const r of rows) {
      assert.deepEqual(r.grant_types, ['client_credentials']);
      assert.deepEqual(r.redirect_uris, []);
    }
  });

  it('the built-in resources and the environment-declared ones are all registered', async () => {
    const { rows } = await pool.query('SELECT resource_id, access_token_ttl_seconds FROM idp_resources ORDER BY resource_id');
    const byId = Object.fromEntries(rows.map((r) => [r.resource_id, r.access_token_ttl_seconds]));
    for (const id of ['idp', 'dms', 'gms', 'kup-hub', 'notify']) assert.ok(`urn:examplecorp:resource:${id}` in byId, id);
    assert.equal(byId['urn:examplecorp:resource:kup-hub'], 300);
    assert.equal(byId['urn:examplecorp:resource:idp'], 300);
    assert.equal(byId[RES], 600);
    assert.equal(byId[OTHER], 120);
  });
});

describe('discovery', () => {
  it('advertises the client_credentials grant, the amr and auth_time claims, and the app_roles scope', async () => {
    const doc = (await (await fetch(`${h.base}/.well-known/openid-configuration`)).json()) as Record<string, string[]>;
    assert.ok(doc.grant_types_supported!.includes('client_credentials'));
    assert.ok(doc.grant_types_supported!.includes('authorization_code'), 'user flows still advertised');
    assert.ok(doc.claims_supported!.includes('amr'));
    assert.ok(doc.claims_supported!.includes('auth_time'));
    assert.ok(doc.scopes_supported!.includes('app_roles'));
  });
});

describe('a granted request', () => {
  it('returns a signed JWT with the right header, audience, scope and lifetime, and it validates against the shared schema', async () => {
    const r = await ask('svc-alpha', RES, 'svcdemo:items.read svcdemo:items.write');
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.token_type, 'Bearer');
    assert.equal(r.body.expires_in, 600);
    assert.equal(r.body.refresh_token, undefined, 'no refresh token');
    const header = decodeProtectedHeader(r.body.access_token);
    assert.equal(header.typ, 'at+jwt');
    assert.equal(header.alg, 'RS256');
    assert.equal(typeof header.kid, 'string');
    const claims = decodeJwt(r.body.access_token) as Record<string, any>;
    assert.equal(claims.iss, h.issuer);
    assert.equal(claims.sub, 'svc-alpha');
    assert.equal(claims.client_id, 'svc-alpha');
    assert.equal(claims.aud, RES);
    assert.equal(claims.scope, 'svcdemo:items.read svcdemo:items.write');
    assert.equal(claims.exp - claims.iat, 600);
    assert.equal(typeof claims.jti, 'string');
    const v = validateSchema(r.body.access_token);
    assert.equal(v.ok, true, JSON.stringify(v.errors));
  });

  it('the SDK verifier accepts what the real IdP issued (the two sides cannot drift apart unnoticed)', async () => {
    const { createServiceTokenVerifier } = await import('../src/sdk/service-auth/index.js');
    const verifier = createServiceTokenVerifier({ issuer: h.issuer, audience: RES, jwksUri: `${h.base}/jwks` });
    const r = await ask('svc-alpha', RES, 'svcdemo:items.read');
    const principal = await verifier.verify(r.body.access_token);
    assert.equal(principal.clientId, 'svc-alpha');
    assert.deepEqual(principal.scopes, ['svcdemo:items.read']);
    // The same token is refused by a verifier for ANOTHER resource: a token is for exactly one.
    const wrong = createServiceTokenVerifier({ issuer: h.issuer, audience: OTHER, jwksUri: `${h.base}/jwks` });
    await assert.rejects(wrong.verify(r.body.access_token));
  });

  it('a subset request gets exactly that subset (least privilege: ask for what you need)', async () => {
    const r = await ask('svc-alpha', RES, 'svcdemo:items.read');
    assert.equal(r.status, 200);
    assert.equal(decodeJwt(r.body.access_token).scope, 'svcdemo:items.read');
    assert.equal(r.body.scope, 'svcdemo:items.read');
  });

  it('the lifetime follows the resource: 300 s for the Hub, 120 s for a short-lived demo resource', async () => {
    const hub = await ask('svc-alpha', 'urn:examplecorp:resource:kup-hub', 'kup-hub:master-data.read');
    assert.equal(hub.status, 200, JSON.stringify(hub.body));
    assert.equal(hub.body.expires_in, 300);
    await pool.query("INSERT INTO idp_service_grants (client_id, resource_id, scope) VALUES ('svc-alpha', $1, 'svcother:things.read')", [OTHER]);
    const other = await ask('svc-alpha', OTHER, 'svcother:things.read');
    assert.equal(other.body.expires_in, 120);
    await pool.query("DELETE FROM idp_service_grants WHERE client_id = 'svc-alpha' AND resource_id = $1", [OTHER]);
  });

  it('the personal master-data scope exists (migration 033): refused until granted, then issued next to the read scope', async () => {
    const HUB = 'urn:examplecorp:resource:kup-hub';
    const PERSONAL = 'kup-hub:master-data.personal.read';
    const refused = await ask('svc-alpha', HUB, PERSONAL);
    assert.equal(refused.body.error, 'invalid_scope');
    // The grant table references the seeded scopes: this insert fails with a foreign-key error if migration 033 did not seed the scope.
    await pool.query("INSERT INTO idp_service_grants (client_id, resource_id, scope) VALUES ('svc-alpha', $1, $2)", [HUB, PERSONAL]);
    try {
      const both = await token('svc-alpha', { resource: HUB, scope: `kup-hub:master-data.read ${PERSONAL}` });
      assert.equal(both.status, 200, JSON.stringify(both.body));
      assert.equal(decodeJwt(both.body.access_token).scope, `kup-hub:master-data.read ${PERSONAL}`);
    } finally {
      await pool.query("DELETE FROM idp_service_grants WHERE client_id = 'svc-alpha' AND resource_id = $1 AND scope = $2", [HUB, PERSONAL]);
    }
  });
  it('the personal event-feed scope exists (migration 034): refused until granted, then issued next to the events scope', async () => {
    const HUB = 'urn:examplecorp:resource:kup-hub';
    // The name the SDK's eventFeedRouter checks: `${producer}:events.personal.read` with producer `kup-hub`.
    const PERSONAL = 'kup-hub:events.personal.read';
    const refused = await ask('svc-alpha', HUB, PERSONAL);
    assert.equal(refused.body.error, 'invalid_scope');
    // The grant table references the seeded scopes: this insert fails with a foreign-key error if migration 034 did not seed the scope.
    await pool.query("INSERT INTO idp_service_grants (client_id, resource_id, scope) VALUES ('svc-alpha', $1, $2), ('svc-alpha', $1, 'kup-hub:events.read')", [HUB, PERSONAL]);
    try {
      const both = await token('svc-alpha', { resource: HUB, scope: `kup-hub:events.read ${PERSONAL}` });
      assert.equal(both.status, 200, JSON.stringify(both.body));
      assert.equal(decodeJwt(both.body.access_token).scope, `kup-hub:events.read ${PERSONAL}`);
    } finally {
      await pool.query("DELETE FROM idp_service_grants WHERE client_id = 'svc-alpha' AND resource_id = $1 AND scope IN ($2, 'kup-hub:events.read')", [HUB, PERSONAL]);
    }
  });
});

describe('refusals: a client can never obtain what it was not granted', () => {
  it('a scope it was not granted is refused (invalid_scope), not silently dropped', async () => {
    const r = await ask('svc-narrow', RES, 'svcdemo:items.read svcdemo:items.write');
    assert.equal(r.status, 400);
    assert.equal(r.body.error, 'invalid_scope');
    assert.equal(r.body.access_token, undefined);
  });

  it('a scope that belongs to a different resource is refused', async () => {
    const r = await ask('svc-alpha', RES, 'kup-hub:master-data.read');
    assert.equal(r.status, 400);
    assert.equal(r.body.error, 'invalid_scope');
  });

  it('a request with no scope is refused (invalid_scope): ask for what you need', async () => {
    const r = await token('svc-alpha', { resource: RES });
    assert.equal(r.status, 400);
    assert.equal(r.body.error, 'invalid_scope');
  });

  it('a request with no resource is refused (invalid_target)', async () => {
    const r = await token('svc-alpha', { scope: 'svcdemo:items.read' });
    assert.equal(r.status, 400);
    assert.equal(r.body.error, 'invalid_target');
  });

  it('a resource it holds no grant on, an unknown resource and a client with no grants are all invalid_target, and say the same thing', async () => {
    const noGrant = await ask('svc-narrow', 'urn:examplecorp:resource:dms', 'dms:documents.read');
    const unknown = await ask('svc-alpha', 'urn:examplecorp:resource:nowhere', 'nowhere:things.read');
    const nothing = await ask('svc-nogrants', RES, 'svcdemo:items.read');
    for (const r of [noGrant, unknown, nothing]) {
      assert.equal(r.status, 400);
      assert.equal(r.body.error, 'invalid_target');
    }
    assert.equal(noGrant.body.error_description, unknown.body.error_description, 'no grant and no such resource must not be told apart');
  });

  it('two resources in one request are refused (a token is for exactly one)', async () => {
    const r = await token('svc-alpha', { resource: [RES, 'urn:examplecorp:resource:kup-hub'], scope: 'svcdemo:items.read' });
    assert.equal(r.status, 400);
    assert.equal(r.body.error, 'invalid_target');
    assert.equal(r.body.access_token, undefined);
  });

  it('a wrong secret is invalid_client', async () => {
    const r = await token('svc-alpha', { resource: RES, scope: 'svcdemo:items.read' }, 'x'.repeat(40));
    assert.equal(r.status, 401);
    assert.equal(r.body.error, 'invalid_client');
  });

  it('a request from an address outside allowed_cidrs reads EXACTLY like a wrong secret', async () => {
    const outside = await ask('svc-elsewhere', RES, 'svcdemo:items.read');
    const wrong = await token('svc-alpha', { resource: RES, scope: 'svcdemo:items.read' }, 'x'.repeat(40));
    assert.equal(outside.status, wrong.status);
    assert.equal(outside.body.error, wrong.body.error);
    assert.equal(outside.body.error_description, wrong.body.error_description, 'the sentence must be identical too');
    assert.equal(outside.body.access_token, undefined);
  });

  it('a client switched off gets nothing, and a resource switched off gets nothing', async () => {
    await pool.query("UPDATE idp_clients SET is_active = FALSE WHERE client_id = 'svc-narrow'");
    assert.equal((await ask('svc-narrow', RES, 'svcdemo:items.read')).status, 401);
    await pool.query("UPDATE idp_clients SET is_active = TRUE WHERE client_id = 'svc-narrow'");
    assert.equal((await ask('svc-narrow', RES, 'svcdemo:items.read')).status, 200);
    await pool.query('UPDATE idp_resources SET is_active = FALSE WHERE resource_id = $1', [RES]);
    assert.equal((await ask('svc-narrow', RES, 'svcdemo:items.read')).body.error, 'invalid_target');
    await pool.query('UPDATE idp_resources SET is_active = TRUE WHERE resource_id = $1', [RES]);
  });

  it('removing a grant stops NEW tokens at once; a token already issued keeps working until it expires (the documented window)', async () => {
    const { createServiceTokenVerifier } = await import('../src/sdk/service-auth/index.js');
    const issued = await ask('svc-narrow', RES, 'svcdemo:items.read');
    assert.equal(issued.status, 200);
    await pool.query("DELETE FROM idp_service_grants WHERE client_id = 'svc-narrow'");
    assert.equal((await ask('svc-narrow', RES, 'svcdemo:items.read')).body.error, 'invalid_target');
    const verifier = createServiceTokenVerifier({ issuer: h.issuer, audience: RES, jwksUri: `${h.base}/jwks` });
    assert.equal((await verifier.verify(issued.body.access_token)).clientId, 'svc-narrow');
    await pool.query("INSERT INTO idp_service_grants (client_id, resource_id, scope) VALUES ('svc-narrow', $1, 'svcdemo:items.read')", [RES]);
  });

  it('a user client cannot use the client_credentials grant, and cannot ask for a resource on its own flow', async () => {
    const res = await fetch(`${h.base}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'user-app', client_secret: 'user-app-secret-0123456789ab', resource: RES, scope: 'svcdemo:items.read' }),
    });
    const body = (await res.json()) as Record<string, any>;
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(body.access_token, undefined);
    assert.ok(['unauthorized_client', 'invalid_request'].includes(body.error), JSON.stringify(body));
  });
});

describe('what must NOT change: people still sign in exactly as before', () => {
  it('a user client gets an OPAQUE access token and an id_token from the authorization_code grant, and a refresh token still works', async () => {
    const { rows } = await pool.query(
      `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active) VALUES ('person@example.invalid', TRUE, 'A', 'B', 'x', 'local', TRUE) RETURNING id`,
    );
    const r = await h.signIn({ accountId: rows[0].id, clientId: 'user-app', clientSecret: 'user-app-secret-0123456789ab', redirectUri: 'http://127.0.0.1:59031/cb', scope: 'openid profile email' });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(r.body.id_token);
    assert.ok(!String(r.body.access_token).includes('.'), 'the user access token stays opaque (not a JWT)');
    const refreshed = await fetch(`${h.base}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: r.body.refresh_token, client_id: 'user-app', client_secret: 'user-app-secret-0123456789ab' }),
    });
    assert.equal(refreshed.status, 200);
  });
});

describe('usage, metrics and seeding', () => {
  it('records the last token and the count per client, and the issued-tokens metric', async () => {
    const before = (await pool.query("SELECT tokens_total FROM idp_service_usage WHERE client_id = 'svc-alpha'")).rows[0]?.tokens_total ?? 0;
    await ask('svc-alpha', RES, 'svcdemo:items.read');
    await new Promise((r) => setTimeout(r, 150)); // the usage write is fire-and-forget by design
    const { rows } = await pool.query("SELECT last_token_at, tokens_total FROM idp_service_usage WHERE client_id = 'svc-alpha'");
    assert.equal(Number(rows[0].tokens_total), Number(before) + 1);
    assert.ok(rows[0].last_token_at);
    const snap = metrics.snapshotServiceMetrics();
    assert.ok(snap.issued.some((x) => x.client === 'svc-alpha' && x.value >= 1));
    assert.ok(snap.refused.some((x) => x.reason === 'scope_not_granted'));
    assert.ok(snap.refused.some((x) => x.reason === 'outside_allowed_addresses'));
  });

  it('seeding is add-only: a removed grant is NOT put back, a rotated secret is not overwritten, a grant NEW to the list is applied', async () => {
    const { seedServiceIdentity } = await import('../src/oidc/service-identity.js');
    const { IDP_CONFIG } = await import('../src/config.js');
    await pool.query("DELETE FROM idp_service_grants WHERE client_id = 'svc-alpha' AND resource_id = $1 AND scope = 'svcdemo:items.write'", [RES]);
    await pool.query("UPDATE idp_clients SET client_secret = 'rotated-in-the-console-0123456789abcdef' WHERE client_id = 'svc-alpha'");
    const alpha = IDP_CONFIG.serviceSeed.find((c) => c.client_id === 'svc-alpha')!;
    alpha.grants.push({ resource: OTHER, scopes: ['svcother:things.read'] });
    try {
      await seedServiceIdentity();
      const grants = await pool.query("SELECT resource_id, scope FROM idp_service_grants WHERE client_id = 'svc-alpha' ORDER BY resource_id, scope");
      const have = grants.rows.map((g) => g.scope);
      assert.ok(!have.includes('svcdemo:items.write'), 'the removed grant stays removed');
      assert.ok(have.includes('svcdemo:items.read'));
      assert.ok(have.includes('svcother:things.read'), 'a grant new to the list is applied');
      assert.equal((await pool.query("SELECT client_secret FROM idp_clients WHERE client_id = 'svc-alpha'")).rows[0].client_secret, 'rotated-in-the-console-0123456789abcdef');
    } finally {
      alpha.grants.pop();
      await pool.query("UPDATE idp_clients SET client_secret = $1 WHERE client_id = 'svc-alpha'", [SECRET]);
      await pool.query("DELETE FROM idp_service_grants WHERE client_id = 'svc-alpha' AND resource_id = $1", [OTHER]);
      await pool.query("INSERT INTO idp_service_grants (client_id, resource_id, scope) VALUES ('svc-alpha', $1, 'svcdemo:items.write') ON CONFLICT DO NOTHING", [RES]);
    }
  });

  it('a list entry can never turn an existing USER client into a service client', async () => {
    const { seedServiceIdentity } = await import('../src/oidc/service-identity.js');
    const { IDP_CONFIG } = await import('../src/config.js');
    (IDP_CONFIG.serviceSeed as unknown as Array<Record<string, unknown>>).push({ client_id: 'user-app', client_secret: 'y'.repeat(40), name: 'Hijack', allowed_cidrs: [], grants: [] });
    try {
      await seedServiceIdentity();
      assert.equal((await pool.query("SELECT kind FROM idp_clients WHERE client_id = 'user-app'")).rows[0].kind, 'app');
    } finally {
      (IDP_CONFIG.serviceSeed as unknown as unknown[]).pop();
    }
  });
});
