/**
 * The application-roles API (api/v1/app-roles.router.ts) over real HTTP against the dev `idp` database. Admin authentication, the platform-administrator
 * check, the session revoker and the audit writer are mocked; the router, the validation, the transaction and the tables are real. Every row this test
 * creates is removed in afterAll.
 */
import type { AddressInfo } from 'node:net';
import http from 'node:http';

const APP = 'jest-roles-app';
const PLATFORM_EMAIL = 'jest-platform-admin@example.invalid';
const mockAudit = jest.fn(async (..._a: unknown[]) => undefined);
const mockRevoke = jest.fn(async (..._a: unknown[]) => undefined);
const mockSession = { accountId: 'jest-roles-admin', name: 'Jest Admin', email: 'jest-roles-admin@example.invalid', groups: [] as string[], createdAt: 0 };

jest.mock('../src/admin/requireAdmin.js', () => {
  const gate = () => (req: { adminSession?: unknown }, _res: unknown, next: () => void) => {
    req.adminSession = mockSession;
    next();
  };
  return { requireAdminJson: gate, getPortalSessionFromRequest: jest.fn() };
});
jest.mock('../src/admin/audit.js', () => ({
  writeAudit: (...a: unknown[]) => mockAudit(...a),
  recentAudit: jest.fn(),
  countAuditRows: jest.fn(),
  verifyAuditChain: jest.fn(),
}));
jest.mock('../src/auth/revoke.js', () => ({ revokeAllSessions: (...a: unknown[]) => mockRevoke(...a) }));
jest.mock('../src/auth/platform-admin.js', () => ({
  ...jest.requireActual('../src/auth/platform-admin.js'),
  isPlatformAdminEmail: async (e: string) => e.toLowerCase() === 'jest-platform-admin@example.invalid',
  isPlatformAdminSession: async () => false,
}));
jest.mock('../src/config.js', () => {
  const actual = jest.requireActual('../src/config.js');
  return { ...actual, PRODUCT_CLIENT_ROLES: [{ client_id: 'jest-roles-app', name: 'Jest Roles App', roles: [{ name: 'jest-editor', label: 'Editor' }, { name: 'jest-viewer', label: 'Viewer' }] }] };
});

import express from 'express';
import { pool } from '../src/db/pool.js';
import { ADMIN_API_CSRF_COOKIE } from '../src/api/v1/admin.router.js';
import { appRolesRouter } from '../src/api/v1/app-roles.router.js';
import { lastStopErrorHandler } from '../src/http/api-errors.js';

const CSRF = 'csrf-token-for-jest-app-roles';
const PERSON = 'jest-roles-person@example.invalid';
const GROUP = 'CN=Jest Roles Group,OU=Groups,DC=jest,DC=invalid';
let server: http.Server;
let base = '';
let personId = '';

async function call(method: 'GET' | 'PUT', path: string, body?: Record<string, unknown>, csrf: string | null = CSRF) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(csrf ? { cookie: `${ADMIN_API_CSRF_COOKIE}=${csrf}` } : {}) },
    body: method === 'GET' ? undefined : JSON.stringify({ ...(body ?? {}), csrf: csrf ?? 'none' }),
  });
  return { status: res.status, body: (await res.json()) as any };
}

async function cleanup() {
  await pool.query('DELETE FROM idp_client_group_roles WHERE client_id = $1', [APP]);
  await pool.query('DELETE FROM idp_client_user_roles WHERE client_id = $1', [APP]);
  await pool.query('DELETE FROM idp_client_roles WHERE client_id = $1', [APP]);
  await pool.query('DELETE FROM idp_user_groups WHERE user_id IN (SELECT id FROM idp_users WHERE email = $1)', [PERSON]);
  await pool.query('DELETE FROM idp_users WHERE email = ANY($1::text[])', [[PERSON, PLATFORM_EMAIL]]);
}

beforeAll(async () => {
  await cleanup();
  await pool.query(
    `INSERT INTO idp_client_roles (client_id, role_name, display_name, sort_order) VALUES ($1,'jest-editor','Editor',10), ($1,'jest-viewer','Viewer',20)`,
    [APP],
  );
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active)
     VALUES ($1, TRUE, 'Jest', 'Person', 'unused', 'local', TRUE) RETURNING id`,
    [PERSON],
  );
  personId = rows[0]!.id;
  await pool.query('INSERT INTO idp_user_groups (user_id, group_dn) VALUES ($1, $2)', [personId, GROUP]);
  await pool.query(
    `INSERT INTO idp_users (email, email_verified, given_name, family_name, password_hash, source, is_active) VALUES ($1, TRUE, 'Jest', 'Platform', 'unused', 'local', TRUE)`,
    [PLATFORM_EMAIL],
  );
  const app = express();
  app.use('/api/v1/admin/app-roles', appRolesRouter());
  app.use(lastStopErrorHandler());
  server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/v1/admin/app-roles`;
});

beforeEach(() => {
  mockAudit.mockClear();
  mockRevoke.mockClear();
});

afterAll(async () => {
  await cleanup();
  await new Promise<void>((r) => server.close(() => r()));
  await pool.end();
});

describe('reading', () => {
  it('lists the product clients with their name and the roles in the catalogue (the panel on the user page reads this)', async () => {
    const r = await call('GET', '');
    expect(r.status).toBe(200);
    expect(r.body.data).toEqual([
      { clientId: APP, name: 'Jest Roles App', roles: [{ name: 'jest-editor', label: 'Editor' }, { name: 'jest-viewer', label: 'Viewer' }] },
    ]);
    expect(r.body.data[0].csrf).toBeUndefined();
  });

  it('lists nothing when no product client is registered (a normal answer, not an error)', async () => {
    const registered = (await import('../src/config.js')).PRODUCT_CLIENT_ROLES as unknown as unknown[];
    const kept = registered.splice(0, registered.length);
    try {
      const r = await call('GET', '');
      expect(r.status).toBe(200);
      expect(r.body.data).toEqual([]);
    } finally {
      registered.push(...kept);
    }
  });

  it('lists the roles an application declares, its mappings and how many people hold grants', async () => {
    const r = await call('GET', `/${APP}`);
    expect(r.status).toBe(200);
    expect(r.body.data.roles).toEqual([{ name: 'jest-editor', label: 'Editor' }, { name: 'jest-viewer', label: 'Viewer' }]);
    expect(r.body.data.groupMappings).toEqual([]);
    expect(r.body.data.peopleWithGrants).toBe(0);
  });

  it('serves product clients only: edams, gms and unknown ids are 404', async () => {
    expect((await call('GET', '/edams')).status).toBe(404);
    expect((await call('GET', '/gms')).status).toBe(404);
    expect((await call('GET', '/nope')).status).toBe(404);
  });
});

describe('granting roles to one person', () => {
  it('rejects a write without a valid CSRF token and changes nothing', async () => {
    const r = await call('PUT', `/${APP}/users/${PERSON}`, { roles: ['jest-editor'] }, null);
    expect(r.status).toBe(403);
    expect(mockAudit).not.toHaveBeenCalled();
    expect((await call('GET', `/${APP}/users/${PERSON}`)).body.data.granted).toEqual([]);
  });

  it('replaces the grants, writes the audit row IN THE SAME TRANSACTION, and ends the person\'s sessions', async () => {
    const r = await call('PUT', `/${APP}/users/${PERSON}`, { roles: ['jest-viewer', 'jest-editor'] });
    expect(r.status).toBe(200);
    expect(r.body.data.granted).toEqual(['jest-editor', 'jest-viewer']);
    expect(r.body.data.effective).toEqual(['jest-editor', 'jest-viewer']);
    expect(mockAudit).toHaveBeenCalledTimes(1);
    const args = mockAudit.mock.calls[0]!;
    expect(args[2]).toBe('app_roles.user.set');
    expect(args[3]).toBe(`${APP}:${PERSON}`);
    expect(args[5]).toBeDefined(); // the transaction client: change and audit commit together
    expect(mockRevoke).toHaveBeenCalledWith(personId, PERSON);
  });

  it('a role that is not in the application\'s catalogue is a 400 in words, and nothing is written or audited', async () => {
    const before = (await call('GET', `/${APP}/users/${PERSON}`)).body.data.granted;
    const r = await call('PUT', `/${APP}/users/${PERSON}`, { roles: ['jest-editor', 'made-up'] });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('ERR-VALIDATION-FAILED');
    expect(r.body.error.message).toMatch(/made-up/);
    expect(mockAudit).not.toHaveBeenCalled();
    expect((await call('GET', `/${APP}/users/${PERSON}`)).body.data.granted).toEqual(before);
  });

  it('if the audit write fails the grant is rolled back (never a change without its audit row)', async () => {
    await call('PUT', `/${APP}/users/${PERSON}`, { roles: ['jest-viewer'] });
    mockAudit.mockClear();
    mockAudit.mockImplementationOnce(async () => {
      throw new Error('audit chain unavailable');
    });
    const r = await call('PUT', `/${APP}/users/${PERSON}`, { roles: ['jest-editor'] });
    expect(r.status).toBe(500);
    expect((await call('GET', `/${APP}/users/${PERSON}`)).body.data.granted).toEqual(['jest-viewer']);
  });

  it('an empty list removes every grant', async () => {
    const r = await call('PUT', `/${APP}/users/${PERSON}`, { roles: [] });
    expect(r.status).toBe(200);
    expect(r.body.data.granted).toEqual([]);
  });

  it('an unknown person and a malformed address are 404 and 400; the platform administrator reads as unknown', async () => {
    expect((await call('PUT', `/${APP}/users/nobody@example.invalid`, { roles: [] })).status).toBe(404);
    expect((await call('PUT', `/${APP}/users/not-an-email`, { roles: [] })).status).toBe(400);
    const pa = await call('PUT', `/${APP}/users/${PLATFORM_EMAIL}`, { roles: ['jest-editor'] });
    expect(pa.status).toBe(404);
    expect(pa.body.error.message).toBe('User not found');
    expect((await call('GET', `/${APP}/users/${PLATFORM_EMAIL}`)).status).toBe(404);
    expect(mockAudit).not.toHaveBeenCalled();
  });
});

describe('mapping directory groups to roles', () => {
  it('replaces the whole mapping, audits it in the same transaction, and the person then receives the group role', async () => {
    const r = await call('PUT', `/${APP}/group-mappings`, { mappings: [{ groupDn: GROUP, roleName: 'jest-viewer' }, { groupDn: GROUP, roleName: 'jest-viewer' }] });
    expect(r.status).toBe(200);
    expect(r.body.data.groupMappings).toEqual([{ groupDn: GROUP, roleName: 'jest-viewer' }]);
    expect(mockAudit.mock.calls[0]![2]).toBe('app_roles.groups.set');
    expect(mockAudit.mock.calls[0]![5]).toBeDefined();
    const person = await call('GET', `/${APP}/users/${PERSON}`);
    expect(person.body.data.granted).toEqual([]);
    expect(person.body.data.effective).toEqual(['jest-viewer']);
    expect((await call('GET', `/${APP}`)).body.data.groupMappings).toEqual([{ groupDn: GROUP, roleName: 'jest-viewer' }]);
  });

  it('an unknown role in the list refuses the whole change and leaves the old mapping in place', async () => {
    const r = await call('PUT', `/${APP}/group-mappings`, { mappings: [{ groupDn: GROUP, roleName: 'made-up' }] });
    expect(r.status).toBe(400);
    expect((await call('GET', `/${APP}`)).body.data.groupMappings).toEqual([{ groupDn: GROUP, roleName: 'jest-viewer' }]);
  });

  it('needs a valid CSRF token; an empty list clears the mapping', async () => {
    expect((await call('PUT', `/${APP}/group-mappings`, { mappings: [] }, null)).status).toBe(403);
    expect((await call('PUT', `/${APP}/group-mappings`, { mappings: [] })).status).toBe(200);
    expect((await call('GET', `/${APP}`)).body.data.groupMappings).toEqual([]);
  });
});
