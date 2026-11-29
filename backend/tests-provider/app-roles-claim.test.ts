/**
 * The generic `app_roles` claim (KUP book 7.9, decision B9), proved against the REAL provider and the REAL token endpoint on a scratch
 * database. Nothing is mocked. Run with `npm run test:provider` (oidc-provider is ESM-only, so this suite uses Node's own test runner
 * through tsx rather than Jest's CommonJS mode).
 *
 * What is protected: a token for application A carries only A's roles; application B receives none of A's grants; the built-in
 * clients (edams, gms, portal) are unchanged; a lookup failure OMITS the claim instead of defaulting it; the claim is built on every
 * path that issues claims (code exchange, refresh, /me), not just the first.
 */
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { decodeJwt } from 'jose';
import { startProvider, useScratchDatabase, type Harness } from './harness.js';

const SECRET_A = 'jest-roles-secret-alpha-0123456789';
const SECRET_B = 'jest-roles-secret-bravo-0123456789';
const REDIRECT_A = 'http://127.0.0.1:59001/callback';
const REDIRECT_B = 'http://127.0.0.1:59002/callback';
const CLAIM = 'https://idp.examplecorp.com/app_roles';

process.env.PRODUCT_CLIENTS_JSON = JSON.stringify([
  {
    client_id: 'roles-alpha',
    client_secret: SECRET_A,
    name: 'Roles Alpha',
    redirect_uris: [REDIRECT_A],
    post_logout_redirect_uris: [],
    roles: [
      { name: 'alpha-editor', label: 'Editor' },
      { name: 'alpha-viewer', label: 'Viewer' },
    ],
  },
  {
    client_id: 'roles-bravo',
    client_secret: SECRET_B,
    name: 'Roles Bravo',
    redirect_uris: [REDIRECT_B],
    post_logout_redirect_uris: [],
    roles: [{ name: 'bravo-admin', label: 'Admin' }],
  },
]);

let h: Harness;
let scratch: { drop: () => Promise<void> };
let pool: typeof import('../src/db/pool.js').pool;
let cfg: typeof import('../src/config.js').IDP_CONFIG;
const users: Record<string, string> = {};

async function mkUser(tag: string, groups: string[] = []): Promise<string> {
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active)
     VALUES ($1, TRUE, 'Jest', $2, 'unused', 'local', TRUE) RETURNING id`,
    [`${tag}@example.invalid`, tag],
  );
  const id = rows[0]!.id;
  for (const g of groups) await pool.query('INSERT INTO idp_user_groups (user_id, group_dn) VALUES ($1, $2)', [id, g]);
  users[tag] = id;
  return id;
}

const alpha = (accountId: string, scope = 'openid profile email app_roles') =>
  h.signIn({ accountId, clientId: 'roles-alpha', clientSecret: SECRET_A, redirectUri: REDIRECT_A, scope });
const bravo = (accountId: string, scope = 'openid profile email app_roles') =>
  h.signIn({ accountId, clientId: 'roles-bravo', clientSecret: SECRET_B, redirectUri: REDIRECT_B, scope });

async function grant(tag: string, clientId: string, roles: string[]) {
  const { setGrantedRoles } = await import('../src/auth/client-user-roles.js');
  await setGrantedRoles(`${tag}@example.invalid`, clientId, roles, 'jest');
}

before(async () => {
  scratch = await useScratchDatabase('idp_p7_roles_scratch');
  cfg = (await import('../src/config.js')).IDP_CONFIG;
  pool = (await import('../src/db/pool.js')).pool;
  h = await startProvider();
});

after(async () => {
  await h?.stop();
  await scratch?.drop();
});

describe('registration and seeding', () => {
  it('registers product clients with the app_roles scope and seeds their declared roles add-only', async () => {
    const { rows } = await pool.query("SELECT client_id, scope FROM idp_clients WHERE client_id IN ('roles-alpha','roles-bravo') ORDER BY client_id");
    assert.deepEqual(rows.map((r) => r.scope), ['openid profile email app_roles', 'openid profile email app_roles']);
    const roles = await pool.query("SELECT role_name, display_name FROM idp_client_roles WHERE client_id = 'roles-alpha' ORDER BY sort_order");
    assert.deepEqual(roles.rows, [
      { role_name: 'alpha-editor', display_name: 'Editor' },
      { role_name: 'alpha-viewer', display_name: 'Viewer' },
    ]);
  });

  it('never rewrites a role already in the catalogue (a console edit survives a restart)', async () => {
    const { seedProductRoles } = await import('../src/oidc/clients.js');
    await pool.query("UPDATE idp_client_roles SET display_name = 'Chief editor' WHERE client_id = 'roles-alpha' AND role_name = 'alpha-editor'");
    await seedProductRoles();
    const { rows } = await pool.query("SELECT display_name FROM idp_client_roles WHERE client_id = 'roles-alpha' AND role_name = 'alpha-editor'");
    assert.equal(rows[0].display_name, 'Chief editor');
  });

  it('upgrades a stored legacy scope, and leaves a scope an operator changed alone', async () => {
    const { seedClients } = await import('../src/oidc/clients.js');
    await pool.query("UPDATE idp_clients SET scope = 'openid profile email' WHERE client_id = 'roles-alpha'");
    await pool.query("UPDATE idp_clients SET scope = 'openid email' WHERE client_id = 'roles-bravo'");
    await seedClients();
    const { rows } = await pool.query("SELECT client_id, scope FROM idp_clients WHERE client_id IN ('roles-alpha','roles-bravo') ORDER BY client_id");
    assert.deepEqual(rows, [
      { client_id: 'roles-alpha', scope: 'openid profile email app_roles' },
      { client_id: 'roles-bravo', scope: 'openid email' },
    ]);
    await pool.query("UPDATE idp_clients SET scope = 'openid profile email app_roles' WHERE client_id = 'roles-bravo'");
  });
});

describe('the claim in the id_token from the real token endpoint', () => {
  it('carries explicit grants, and the token verifies against the IdP keys', async () => {
    const id = await mkUser('grant-person');
    await grant('grant-person', 'roles-alpha', ['alpha-viewer', 'alpha-editor']);
    const r = await alpha(id);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.idToken?.[CLAIM], ['alpha-editor', 'alpha-viewer']);
    const verified = await h.verifyIdToken(r.body.id_token, 'roles-alpha');
    assert.deepEqual(verified[CLAIM], ['alpha-editor', 'alpha-viewer']);
  });

  it("falls back to the roles mapped from the person's directory groups", async () => {
    const group = 'CN=Alpha Editors,OU=Groups,DC=jest,DC=invalid';
    const id = await mkUser('group-person', [group]);
    await pool.query("INSERT INTO idp_client_group_roles (client_id, group_dn, role_name) VALUES ('roles-alpha', $1, 'alpha-editor')", [group]);
    assert.deepEqual((await alpha(id)).idToken?.[CLAIM], ['alpha-editor']);
  });

  it('an explicit grant wins over the group mapping', async () => {
    const group = 'CN=Alpha Editors,OU=Groups,DC=jest,DC=invalid';
    const id = await mkUser('both-person', [group]);
    await grant('both-person', 'roles-alpha', ['alpha-viewer']);
    assert.deepEqual((await alpha(id)).idToken?.[CLAIM], ['alpha-viewer']);
  });

  it('a person with no grant and no mapping gets an EMPTY list (present: "no role here"), not a made-up default', async () => {
    const id = await mkUser('nobody');
    const r = await alpha(id);
    assert.ok(r.idToken);
    assert.deepEqual(r.idToken[CLAIM], []);
  });

  it("ISOLATION: a token for one application carries none of another application's roles", async () => {
    const id = await mkUser('two-apps');
    await grant('two-apps', 'roles-alpha', ['alpha-editor']);
    await grant('two-apps', 'roles-bravo', ['bravo-admin']);
    const a = await alpha(id);
    const b = await bravo(id);
    assert.deepEqual(a.idToken?.[CLAIM], ['alpha-editor']);
    assert.deepEqual(b.idToken?.[CLAIM], ['bravo-admin']);
    assert.ok(!JSON.stringify(a.idToken).includes('bravo-admin'));
    assert.ok(!JSON.stringify(b.idToken).includes('alpha-editor'));
  });

  it('ISOLATION: grants made for A never reach B for a person who has nothing in B', async () => {
    const id = await mkUser('only-alpha');
    await grant('only-alpha', 'roles-alpha', ['alpha-editor']);
    assert.deepEqual((await bravo(id)).idToken?.[CLAIM], []);
  });

  it('a client that does not ask for the scope never receives the claim', async () => {
    const r = await alpha(users['grant-person']!, 'openid profile email');
    assert.equal(r.status, 200);
    assert.ok(r.idToken);
    assert.equal(r.idToken[CLAIM], undefined);
  });

  it('a role withdrawn from the catalogue cannot linger in a token (the mapping goes with it)', async () => {
    const group = 'CN=Alpha Temp,OU=Groups,DC=jest,DC=invalid';
    const id = await mkUser('temp-person', [group]);
    await pool.query("INSERT INTO idp_client_roles (client_id, role_name, display_name) VALUES ('roles-alpha', 'alpha-temp', 'Temp')");
    await pool.query("INSERT INTO idp_client_group_roles (client_id, group_dn, role_name) VALUES ('roles-alpha', $1, 'alpha-temp')", [group]);
    assert.deepEqual((await alpha(id)).idToken?.[CLAIM], ['alpha-temp']);
    await pool.query("DELETE FROM idp_client_roles WHERE client_id = 'roles-alpha' AND role_name = 'alpha-temp'");
    assert.deepEqual((await alpha(id)).idToken?.[CLAIM], []);
  });
});

describe('what must NOT change', () => {
  it('the built-in clients never receive app_roles, and still get their own claims', async () => {
    const id = await mkUser('builtin');
    for (const clientId of ['edams', 'gms', 'portal']) {
      const seed = cfg.clientSeed.find((c) => c.client_id === clientId)!;
      const r = await h.signIn({
        accountId: id,
        clientId,
        clientSecret: seed.client_secret,
        redirectUri: seed.redirect_uris[0]!,
        scope: (seed as { scope?: string }).scope ?? 'openid profile email',
      });
      assert.equal(r.status, 200, `${clientId}: ${JSON.stringify(r.body)}`);
      assert.equal(r.idToken?.[CLAIM], undefined, clientId);
      assert.equal(r.idToken?.email, 'builtin@example.invalid');
    }
  });

  it('a built-in client cannot obtain the claim by asking for the scope', async () => {
    const id = users['builtin']!;
    const edams = cfg.clientSeed.find((c) => c.client_id === 'edams')!;
    const r = await h.signIn({ accountId: id, clientId: 'edams', clientSecret: edams.client_secret, redirectUri: edams.redirect_uris[0]!, scope: 'openid email app_roles' });
    assert.equal(r.idToken?.[CLAIM], undefined);
  });
});

describe('every path that issues claims', () => {
  it('the refresh_token grant carries the CURRENT roles (a change is picked up without a new login)', async () => {
    const id = await mkUser('refresher');
    await grant('refresher', 'roles-alpha', ['alpha-viewer']);
    const first = await alpha(id);
    assert.deepEqual(first.idToken?.[CLAIM], ['alpha-viewer']);
    assert.equal(typeof first.body.refresh_token, 'string');
    await grant('refresher', 'roles-alpha', ['alpha-editor']);
    const res = await fetch(`${h.base}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: first.body.refresh_token, client_id: 'roles-alpha', client_secret: SECRET_A }),
    });
    const body = (await res.json()) as Record<string, any>;
    assert.equal(res.status, 200, JSON.stringify(body));
    assert.deepEqual(decodeJwt(body.id_token)[CLAIM], ['alpha-editor']);
  });

  it('/me (userinfo) answers with the roles of the client the access token belongs to', async () => {
    const id = await mkUser('userinfo-person');
    await grant('userinfo-person', 'roles-alpha', ['alpha-editor']);
    const r = await alpha(id);
    const res = await fetch(`${h.base}/me`, { headers: { authorization: `Bearer ${r.body.access_token}` } });
    assert.equal(res.status, 200);
    assert.deepEqual(((await res.json()) as Record<string, unknown>)[CLAIM], ['alpha-editor']);
  });
});

describe('failure handling', () => {
  it('when the role lookup fails the claim is OMITTED (never defaulted) and sign-in still works', async () => {
    const group = 'CN=Alpha Failing,OU=Groups,DC=jest,DC=invalid';
    const id = await mkUser('lookup-fails', [group]);
    await pool.query('ALTER TABLE idp_client_group_roles RENAME TO idp_client_group_roles_hidden');
    try {
      const r = await alpha(id);
      assert.equal(r.status, 200);
      assert.ok(r.idToken);
      assert.equal(r.idToken[CLAIM], undefined);
    } finally {
      await pool.query('ALTER TABLE idp_client_group_roles_hidden RENAME TO idp_client_group_roles');
    }
  });

  it('a disabled person gets no token at all', async () => {
    const id = await mkUser('disabled-person');
    await pool.query('UPDATE idp_users SET is_active = FALSE WHERE id = $1', [id]);
    const r = await alpha(id);
    assert.notEqual(r.status, 200);
    assert.equal(r.idToken, undefined);
  });
});
