/**
 * The console's access endpoints for a person's GMS roles (api/v1/admin.router.ts): POST /users/:id/access and GET /users/:id.
 *
 * Over real HTTP against the real router, with everything below it mocked: the admin gate, the database pool, applyAccess (its own behaviour
 * is covered in apply-access-gms-roles.test.ts), the role catalog and the live GMS/DMS reads. No database, no GMS, no DMS.
 */
import type { AddressInfo } from 'node:net';
import http from 'node:http';

const mockApply = jest.fn(async (..._a: unknown[]) => undefined);
const mockAudit = jest.fn(async (..._a: unknown[]) => undefined);
const mockSession = { accountId: 'admin-1', name: 'Jest Admin', email: 'admin@example.invalid', groups: [] as string[], createdAt: 0 };
const mockCatalog = {
  dmsRoles: ['EMPLOYEE', 'APPROVER'],
  gmsRoles: ['guest', 'host', 'reception', 'admin', 'super_admin'],
  gmsOfficeScopedRoles: ['admin', 'reception', 'host'],
};
const mockLive = {
  gms: { exists: true, id: '157', roles: ['host'], departmentIds: [], pendingDepartmentIds: [], officeId: null, active: true, error: null } as any,
  access: {
    dmsRoles: [] as string[],
    dmsError: null as string | null,
    gmsRole: 'super_admin' as string | null,
    gmsRoles: ['super_admin'] as string[],
    gmsRoleSource: 'mapping' as string,
    officeId: null as number | null,
  },
};
const MISSING_DMS = { exists: false, id: null, roles: [], departmentIds: [], pendingDepartmentIds: [], officeId: null, active: null, error: null };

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
jest.mock('../src/auth/revoke.js', () => ({ ...jest.requireActual('../src/auth/revoke.js'), revokeAllSessions: jest.fn(async () => undefined) }));
jest.mock('../src/owner/middleware.js', () => ({ ...jest.requireActual('../src/owner/middleware.js'), authoriseOwnerOperation: async () => true }));
jest.mock('../src/settings/store.js', () => ({ ...jest.requireActual('../src/settings/store.js'), getBool: () => false, getNumber: () => 10 }));
jest.mock('../src/auth/platform-admin.js', () => ({
  ...jest.requireActual('../src/auth/platform-admin.js'),
  isPlatformAdminId: async () => false,
  isPlatformAdminEmail: async () => false,
  isPlatformAdminSession: async () => false,
}));
jest.mock('../src/config.js', () => {
  const actual = jest.requireActual('../src/config.js');
  return { ...actual, IDP_CONFIG: { ...actual.IDP_CONFIG, dmsInternalApiKey: '' } };
});
jest.mock('../src/db/pool.js', () => {
  const USER = { id: 'user-1', email: 'melkamu@example.invalid', email_verified: true, given_name: 'Mel', family_name: 'Kamu', is_active: true, source: 'local', must_change_password: false, totp_enabled: false };
  const query = async (sql: string) => {
    if (/SELECT email FROM idp_users WHERE id/.test(sql)) return { rows: [{ email: USER.email }] };
    if (/FROM idp_users WHERE id = \$1/.test(sql)) return { rows: [USER] };
    if (/FROM idp_user_groups WHERE user_id = \$1 AND group_dn/.test(sql)) return { rows: [] };
    if (/SELECT group_dn FROM idp_user_groups/.test(sql)) return { rows: [] };
    if (/idp_recovery_codes/.test(sql)) return { rows: [{ n: '0' }] };
    return { rows: [] };
  };
  return { pool: { query, connect: async () => ({ query, release: () => undefined }) } };
});
jest.mock('../src/admin/access.js', () => {
  const actual = jest.requireActual('../src/admin/access.js');
  return {
    ...actual,
    applyAccess: (...a: unknown[]) => mockApply(...a),
    roleCatalog: async () => mockCatalog,
    allGroupDns: async () => [],
    getAccess: async () => ({ ...mockLive.access }),
    listOffices: async () => ({ offices: [{ id: 2, name: 'Head office' }], error: null }),
    listDmsDepartmentsForAdmin: async () => ({ departments: [], error: null }),
    liveDmsStatus: async () => MISSING_DMS,
    liveGmsStatus: async () => mockLive.gms,
  };
});

import express from 'express';
import { DmsInternalApiError } from '../src/admin/dms-internal-client.js';
import { GmsInternalApiError } from '../src/admin/gms-internal-client.js';
import { ADMIN_API_CSRF_COOKIE, adminApiRouter, parseGmsRolesInput } from '../src/api/v1/admin.router.js';

const CSRF = 'csrf-token-for-jest-access-gms';
let server: http.Server;
let base = '';

async function post(path: string, body: Record<string, unknown>) {
  const res = await fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: `${ADMIN_API_CSRF_COOKIE}=${CSRF}` },
    body: JSON.stringify({ ...body, csrf: CSRF }),
  });
  return { status: res.status, body: (await res.json()) as any };
}
const get = async (path: string) => {
  const res = await fetch(`${base}${path}`, { headers: { cookie: `${ADMIN_API_CSRF_COOKIE}=${CSRF}` } });
  return { status: res.status, body: (await res.json()) as any };
};
const ACCESS = '/api/v1/admin/users/user-1/access';

beforeAll(async () => {
  const app = express();
  app.use('/api/v1/admin', express.json(), adminApiRouter());
  server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});
beforeEach(() => {
  mockApply.mockReset();
  mockApply.mockImplementation(async () => undefined);
  mockAudit.mockClear();
  mockLive.gms = { exists: true, id: '157', roles: ['host'], departmentIds: [], pendingDepartmentIds: [], officeId: null, active: true, error: null };
  mockLive.access = { dmsRoles: [], dmsError: null, gmsRole: 'super_admin', gmsRoles: ['super_admin'], gmsRoleSource: 'mapping', officeId: null };
});

describe('POST /users/:id/access: the GMS roles in the request', () => {
  it('gms_roles (several) is passed to applyAccess as the exact array', async () => {
    const r = await post(ACCESS, { dms_role: [], gms_roles: ['host', 'reception'], office_id: 2 });
    expect(r.status).toBe(200);
    expect(mockApply).toHaveBeenCalledTimes(1);
    expect(mockApply.mock.calls[0][4]).toEqual(['host', 'reception']);
    expect(mockApply.mock.calls[0][5]).toBe(2);
    const audit = mockAudit.mock.calls.find((c) => c[2] === 'user.access');
    expect(audit?.[4]).toMatchObject({ gmsRoles: ['host', 'reception'], gmsRole: 'host' });
  });

  it('the legacy single gms_role still works', async () => {
    const r = await post(ACCESS, { dms_role: [], gms_role: 'host', office_id: 2 });
    expect(r.status).toBe(200);
    expect(mockApply.mock.calls[0][4]).toEqual(['host']);
  });

  it('the legacy empty gms_role means no GMS access ([])', async () => {
    const r = await post(ACCESS, { dms_role: [], gms_role: '' });
    expect(r.status).toBe(200);
    expect(mockApply.mock.calls[0][4]).toEqual([]);
  });

  it('gms_roles: [] means no GMS access', async () => {
    const r = await post(ACCESS, { dms_role: [], gms_roles: [] });
    expect(r.status).toBe(200);
    expect(mockApply.mock.calls[0][4]).toEqual([]);
  });

  it('duplicates are collapsed', async () => {
    await post(ACCESS, { dms_role: [], gms_roles: ['guest', 'guest'] });
    expect(mockApply.mock.calls[0][4]).toEqual(['guest']);
  });

  it('the "must both be sent" rule holds: without any GMS field (or without dms_role) the save is refused and nothing is applied', async () => {
    const noGms = await post(ACCESS, { dms_role: [] });
    expect(noGms.status).toBe(422);
    expect(noGms.body.error.code).toBe('ERR-ACCESS-INCOMPLETE');
    const noDms = await post(ACCESS, { gms_roles: ['host'] });
    expect(noDms.status).toBe(422);
    expect(noDms.body.error.code).toBe('ERR-ACCESS-INCOMPLETE');
    expect(mockApply).not.toHaveBeenCalled();
  });

  it('an unknown role is refused with its name, not silently dropped', async () => {
    const r = await post(ACCESS, { dms_role: [], gms_roles: ['host', 'wizard'], office_id: 2 });
    expect(r.status).toBe(400);
    expect(r.body.error.message).toBe('Unknown GMS role: wizard.');
    expect(mockApply).not.toHaveBeenCalled();
  });

  it('the office rule: any office-scoped role needs an office (the existing message), guest alone does not', async () => {
    const noOffice = await post(ACCESS, { dms_role: [], gms_roles: ['guest', 'reception'] });
    expect(noOffice.status).toBe(400);
    expect(noOffice.body.error.code).toBe('ERR-OFFICE-REQUIRED');
    expect(noOffice.body.error.message).toBe('GMS role "reception" requires an office to be selected.');
    expect(mockApply).not.toHaveBeenCalled();
    const guestOnly = await post(ACCESS, { dms_role: [], gms_roles: ['guest'] });
    expect(guestOnly.status).toBe(200);
    const withOffice = await post(ACCESS, { dms_role: [], gms_roles: ['reception'], office_id: 2 });
    expect(withOffice.status).toBe(200);
  });

  it('a GMS refusal (422) answers 422 with GMS\'s message', async () => {
    mockApply.mockRejectedValue(new GmsInternalApiError('GMS role update failed — access change was not applied: Role "admin" needs an office', 422, 'ERR-VALIDATION'));
    const r = await post(ACCESS, { dms_role: [], gms_roles: ['host'], office_id: 2 });
    expect(r.status).toBe(422);
    expect(r.body.error.message).toMatch(/not applied/);
    expect(r.body.error.message).toMatch(/needs an office/);
  });

  it('an unreachable GMS answers 503, and any other GMS failure 502', async () => {
    mockApply.mockRejectedValue(new GmsInternalApiError('GMS role update failed — access change was not applied: Could not reach GMS', 503, 'ERR-GMS-UNREACHABLE'));
    expect((await post(ACCESS, { dms_role: [], gms_roles: ['host'], office_id: 2 })).status).toBe(503);
    mockApply.mockRejectedValue(new GmsInternalApiError('GMS role update failed — access change was not applied: boom', 500, 'ERR-UNKNOWN'));
    expect((await post(ACCESS, { dms_role: [], gms_roles: ['host'], office_id: 2 })).status).toBe(502);
  });

  it('a DMS failure is still answered with its own status', async () => {
    mockApply.mockRejectedValue(new DmsInternalApiError('DMS says no', 422, 'ERR-ROLE-NOT-FOUND'));
    const r = await post(ACCESS, { dms_role: ['APPROVER'], gms_roles: [] });
    expect(r.status).toBe(422);
    expect(r.body.error.code).toBe('ERR-ROLE-NOT-FOUND');
  });
});

describe('GET /users/:id: the GMS roles in the access state', () => {
  const read = async () => (await get('/api/v1/admin/users/user-1')).body.data;

  it('SSO\'s assignment (array, source, old single field) next to what GMS really holds', async () => {
    const data = await read();
    expect(data.access).toMatchObject({
      gmsRole: 'super_admin',
      gmsRoles: ['super_admin'],
      gmsRoleSource: 'mapping',
      gmsLocalRoles: ['host'],
      gmsLocalNote: null,
    });
    expect(data.liveGms.roles).toEqual(['host']); // unchanged field
    expect(data.gmsRoles).toEqual(mockCatalog.gmsRoles); // the catalog, unchanged
  });

  it('GMS could not be read: gmsLocalRoles is null with a note that says why', async () => {
    mockLive.gms = { ...mockLive.gms, exists: false, roles: [], error: 'Could not reach GMS' };
    const data = await read();
    expect(data.access.gmsLocalRoles).toBeNull();
    expect(data.access.gmsLocalNote).toMatch(/Could not reach GMS/);
  });

  it('no GMS account yet: an empty list and a note that the first sign-in creates it', async () => {
    mockLive.gms = { ...mockLive.gms, exists: false, roles: [] };
    const data = await read();
    expect(data.access.gmsLocalRoles).toEqual([]);
    expect(data.access.gmsLocalNote).toMatch(/no GMS account yet/);
  });

  it('only the guest fallback: SSO assigns nothing (empty array, null gmsRole)', async () => {
    mockLive.access = { ...mockLive.access, gmsRole: null, gmsRoles: [], gmsRoleSource: 'default' };
    const data = await read();
    expect(data.access).toMatchObject({ gmsRole: null, gmsRoles: [], gmsRoleSource: 'default' });
  });
});

describe('parseGmsRolesInput', () => {
  const cat = { gmsRoles: ['guest', 'host', 'admin'], gmsOfficeScopedRoles: ['admin', 'host'] };
  const say = (r: string) => `needs an office: ${r}`;

  it('prefers gms_roles over gms_role and accepts a bare string', () => {
    expect(parseGmsRolesInput({ gms_roles: ['host'], gms_role: 'admin' }, cat, 1, say)).toEqual({ ok: true, present: true, roles: ['host'] });
    expect(parseGmsRolesInput({ gms_roles: 'host' }, cat, 1, say)).toEqual({ ok: true, present: true, roles: ['host'] });
  });

  it('reports whether anything was sent at all', () => {
    expect(parseGmsRolesInput({}, cat, null, say)).toEqual({ ok: true, present: false, roles: [] });
    expect(parseGmsRolesInput({ gms_role: '' }, cat, null, say)).toEqual({ ok: true, present: true, roles: [] });
  });

  it('names the first role that needs an office', () => {
    expect(parseGmsRolesInput({ gms_roles: ['guest', 'host', 'admin'] }, cat, null, say)).toMatchObject({ ok: false, code: 'ERR-OFFICE-REQUIRED', message: 'needs an office: host' });
  });
});
