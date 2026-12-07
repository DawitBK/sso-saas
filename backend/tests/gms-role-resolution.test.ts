/**
 * ONE rule for a person's GMS roles (auth/client-role-claims.ts), and the internal endpoint GMS reads at refresh and native sign-in.
 *
 * Pure unit tests: the database pool and the per-user grant lookup are mocked, nothing here touches a database. The rule itself (grant, then
 * directory-group mapping, then `guest`) is also covered against a real database by client-role-claims.test.ts.
 */
import type { AddressInfo } from 'node:net';
import http from 'node:http';

const mockQuery = jest.fn();
const mockGetGranted = jest.fn();
const mockIsPlatformAdmin = jest.fn(async (_e: string) => false);

jest.mock('../src/db/pool.js', () => ({ pool: { query: (...a: unknown[]) => mockQuery(...a) } }));
jest.mock('../src/auth/client-user-roles.js', () => ({
  getGrantedRoles: (...a: unknown[]) => mockGetGranted(...a),
  setGrantedRoles: jest.fn(),
}));
jest.mock('../src/auth/platform-admin.js', () => ({
  ...jest.requireActual('../src/auth/platform-admin.js'),
  isPlatformAdminEmail: (e: string) => mockIsPlatformAdmin(e),
}));
jest.mock('../src/admin/audit.js', () => ({ writeAudit: jest.fn(async () => undefined) }));
jest.mock('../src/auth/revoke.js', () => ({ revokeAllSessions: jest.fn(async () => undefined) }));
jest.mock('../src/config.js', () => {
  const actual = jest.requireActual('../src/config.js');
  return {
    ...actual,
    IDP_CONFIG: {
      ...actual.IDP_CONFIG,
      internalApiAllowedIps: '127.0.0.1,::1',
      gms: { ...actual.IDP_CONFIG.gms, rolesApiKey: 'jest-roles-key' },
    },
  };
});

import express from 'express';
import {
  resolveGmsRoles,
  resolveGmsRolesDetailed,
  resolveGmsRolesDetailedByEmail,
  resolveGmsRolesFromGroups,
} from '../src/auth/client-role-claims.js';
import { gmsRoleGrantsRouter } from '../src/admin/gms-role-grants.routes.js';

const GROUP_A = 'CN=group-a,DC=example,DC=invalid';
const GROUP_B = 'CN=group-b,DC=example,DC=invalid';

interface World {
  grants?: string[];
  users?: Record<string, { id: string; groups: string[] }>; // keyed by lower-cased email
  mappings?: Record<string, string[]>; // group dn -> role names
}

/** Answer the three queries the resolver makes from an in-memory world. */
function world(w: World) {
  mockGetGranted.mockImplementation(async () => w.grants ?? []);
  mockQuery.mockImplementation(async (sql: string, params: unknown[]) => {
    if (/FROM idp_users WHERE lower\(btrim\(email\)\)/.test(sql)) {
      const u = (w.users ?? {})[String(params[0])];
      return { rows: u ? [{ id: u.id }] : [] };
    }
    if (/FROM idp_user_groups/.test(sql)) {
      const u = Object.values(w.users ?? {}).find((x) => x.id === params[0]);
      return { rows: (u?.groups ?? []).map((group_dn) => ({ group_dn })) };
    }
    if (/FROM idp_gms_role_mappings/.test(sql)) {
      const wanted = params[0] as string[];
      const roles = new Set<string>();
      for (const g of wanted) for (const r of (w.mappings ?? {})[g] ?? []) roles.add(r);
      return { rows: [...roles].sort().map((role_name) => ({ role_name })) };
    }
    throw new Error(`unexpected query in test: ${sql}`);
  });
}

beforeEach(() => {
  mockQuery.mockReset();
  mockGetGranted.mockReset();
  mockIsPlatformAdmin.mockReset();
  mockIsPlatformAdmin.mockImplementation(async () => false);
});

describe('resolveGmsRolesDetailed: the single rule', () => {
  it('an explicit per-user grant wins and says so', async () => {
    world({ grants: ['admin'], mappings: { [GROUP_A]: ['reception'] } });
    expect(await resolveGmsRolesDetailed('a@example.invalid', [GROUP_A])).toEqual({ roles: ['admin'], source: 'grant' });
  });

  it('without a grant, a directory-group mapping gives the roles and says so', async () => {
    world({ mappings: { [GROUP_A]: ['reception'] } });
    expect(await resolveGmsRolesDetailed('a@example.invalid', [GROUP_A])).toEqual({ roles: ['reception'], source: 'mapping' });
  });

  it('several mapped roles across several groups are all returned, distinct and sorted (still source mapping)', async () => {
    world({ mappings: { [GROUP_A]: ['super_admin', 'host'], [GROUP_B]: ['host', 'reception'] } });
    expect(await resolveGmsRolesDetailed('a@example.invalid', [GROUP_A, GROUP_B])).toEqual({
      roles: ['host', 'reception', 'super_admin'],
      source: 'mapping',
    });
  });

  it('no grant and no mapped group is the guest fallback, marked default so GMS never lets it replace real roles', async () => {
    world({ mappings: {} });
    expect(await resolveGmsRolesDetailed('a@example.invalid', [])).toEqual({ roles: ['guest'], source: 'default' });
    expect(await resolveGmsRolesDetailed('a@example.invalid', ['CN=unmapped,DC=example,DC=invalid'])).toEqual({ roles: ['guest'], source: 'default' });
  });

  it('with no groups it does not query the mapping table at all', async () => {
    world({});
    await resolveGmsRolesDetailed('a@example.invalid', []);
    expect(mockQuery).not.toHaveBeenCalled();
  });

  it('resolveGmsRoles returns exactly the roles of the detailed answer (the OIDC claim is unchanged)', async () => {
    world({ grants: ['host'] });
    expect(await resolveGmsRoles('a@example.invalid', [])).toEqual(['host']);
    world({ mappings: { [GROUP_A]: ['reception'] } });
    expect(await resolveGmsRoles('a@example.invalid', [GROUP_A])).toEqual(['reception']);
    world({});
    expect(await resolveGmsRoles('a@example.invalid', [GROUP_A])).toEqual(['guest']);
  });

  it('resolveGmsRolesFromGroups keeps its old contract (guest default for none / unmatched)', async () => {
    world({ mappings: { [GROUP_A]: ['reception'] } });
    expect(await resolveGmsRolesFromGroups([])).toEqual(['guest']);
    expect(await resolveGmsRolesFromGroups(['CN=nope,DC=example,DC=invalid'])).toEqual(['guest']);
    expect(await resolveGmsRolesFromGroups([GROUP_A])).toEqual(['reception']);
  });
});

describe('resolveGmsRolesDetailedByEmail: the same rule for a person known only by email', () => {
  it('uses the groups SSO holds for that account (mapped through the personal group, as the Access page writes it)', async () => {
    const personal = 'CN=user:5346f17f-0353-4c0a-9493-d9da1d313633,OU=Users,DC=examplecorp,DC=com';
    world({ users: { 'p@example.invalid': { id: 'u1', groups: [personal] } }, mappings: { [personal]: ['super_admin'] } });
    expect(await resolveGmsRolesDetailedByEmail('p@example.invalid')).toEqual({ roles: ['super_admin'], source: 'mapping' });
  });

  it('matches the account on lower(btrim(email)): case and surrounding spaces do not matter', async () => {
    world({ users: { 'p@example.invalid': { id: 'u1', groups: [GROUP_A] } }, mappings: { [GROUP_A]: ['host'] } });
    expect(await resolveGmsRolesDetailedByEmail('  P@Example.INVALID ')).toEqual({ roles: ['host'], source: 'mapping' });
    const lookup = mockQuery.mock.calls.find((c) => /FROM idp_users WHERE lower/.test(String(c[0])));
    expect(lookup?.[1]).toEqual(['p@example.invalid']);
  });

  it('a known account with no mapped group is the guest fallback, marked default', async () => {
    world({ users: { 'p@example.invalid': { id: 'u1', groups: [] } } });
    expect(await resolveGmsRolesDetailedByEmail('p@example.invalid')).toEqual({ roles: ['guest'], source: 'default' });
  });

  it('an unknown person with no grant has no opinion: no roles, source default (and never throws)', async () => {
    world({});
    expect(await resolveGmsRolesDetailedByEmail('nobody@example.invalid')).toEqual({ roles: [], source: 'default' });
  });

  it('an explicit grant applies even for an address SSO has no account for', async () => {
    world({ grants: ['host'] });
    expect(await resolveGmsRolesDetailedByEmail('nobody@example.invalid')).toEqual({ roles: ['host'], source: 'grant' });
  });

  it('an inactive account is resolved like any other (the lookup does not filter on is_active, so nothing throws)', async () => {
    world({ users: { 'gone@example.invalid': { id: 'u2', groups: [GROUP_B] } }, mappings: { [GROUP_B]: ['reception'] } });
    expect(await resolveGmsRolesDetailedByEmail('gone@example.invalid')).toEqual({ roles: ['reception'], source: 'mapping' });
    const lookup = mockQuery.mock.calls.find((c) => /FROM idp_users WHERE lower/.test(String(c[0])));
    expect(String(lookup?.[0])).not.toMatch(/is_active/);
  });
});

describe('GET /api/v1/internal/gms/users/:email/roles', () => {
  let server: http.Server;
  let base = '';

  beforeAll(async () => {
    const app = express();
    app.use('/api/v1/internal/gms', express.json(), gmsRoleGrantsRouter());
    server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/v1/internal/gms`;
  });
  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const get = async (email: string, key: string | null = 'jest-roles-key') => {
    const res = await fetch(`${base}/users/${encodeURIComponent(email)}/roles`, { headers: key ? { 'x-internal-api-key': key } : {} });
    return { status: res.status, body: (await res.json()) as any };
  };

  it('keeps `roles` as the explicit GRANTS only and adds `effective` with the bridge answer', async () => {
    world({
      grants: [],
      users: { 'melkamu@example.invalid': { id: 'u1', groups: [GROUP_A] } },
      mappings: { [GROUP_A]: ['super_admin'] },
    });
    const r = await get('melkamu@example.invalid');
    expect(r.status).toBe(200);
    expect(r.body.success).toBe(true);
    expect(r.body.data.roles).toEqual([]); // no explicit grant: unchanged meaning
    expect(r.body.data.effective).toEqual({ roles: ['super_admin'], source: 'mapping' });
  });

  it('with an explicit grant, `roles` is the grant and `effective` is the same grant', async () => {
    world({ grants: ['host', 'reception'], users: { 'g@example.invalid': { id: 'u1', groups: [GROUP_A] } }, mappings: { [GROUP_A]: ['admin'] } });
    const r = await get('g@example.invalid');
    expect(r.body.data.roles).toEqual(['host', 'reception']);
    expect(r.body.data.effective).toEqual({ roles: ['host', 'reception'], source: 'grant' });
  });

  it('an unknown person answers roles [] and effective { roles: [], source: default }', async () => {
    world({});
    const r = await get('nobody@example.invalid');
    expect(r.status).toBe(200);
    expect(r.body.data).toEqual({ roles: [], effective: { roles: [], source: 'default' } });
  });

  it('the platform administrator answers like an address with nothing, including `effective`', async () => {
    mockIsPlatformAdmin.mockImplementation(async (e: string) => e === 'owner@example.invalid');
    world({ grants: ['super_admin'], mappings: {} });
    const r = await get('owner@example.invalid');
    expect(r.status).toBe(200);
    expect(r.body.data).toEqual({ roles: [], effective: { roles: [], source: 'default' } });
  });

  it('a missing or wrong key is refused before any role is looked up', async () => {
    world({ grants: ['admin'] });
    expect((await get('x@example.invalid', null)).status).toBe(401);
    expect((await get('x@example.invalid', 'wrong-key')).status).toBe(401);
    expect(mockGetGranted).not.toHaveBeenCalled();
  });
});
