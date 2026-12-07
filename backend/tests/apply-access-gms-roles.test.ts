/**
 * Giving and taking a person's GMS roles from the console (admin/access.ts applyAccess, getAccess).
 *
 * No database and no GMS: the IdP tables (the person's grant, their own-group mapping rows, the GMS entitlement, the office) are an in-memory
 * model behind a mocked pool with real BEGIN/COMMIT/ROLLBACK behaviour, and GMS is a mocked internal client holding the person's LOCAL roles.
 * What these tests pin down: the EXACT set chosen is stored as the grant, the personal mapping rows are cleared, the same set is pushed into
 * GMS, a removal ends sessions, an unchanged save does nothing, and a failed push puts SSO back exactly as it was.
 */
import type { Request } from 'express';

interface Model {
  grant: string[];
  mapping: string[];
  entitled: boolean;
  office: number | null;
  tx: { grant: string[]; mapping: string[]; entitled: boolean; office: number | null } | null;
}
const mockDb: Model = { grant: [], mapping: [], entitled: false, office: null, tx: null };
const mockGms = { exists: true, roles: ['host'] as string[], statusError: null as string | null };

const mockSetGranted = jest.fn();
const mockGetStatus = jest.fn();
const mockPut = jest.fn();
const mockRevoke = jest.fn(async (..._a: unknown[]) => undefined);
const mockAudit = jest.fn(async (..._a: unknown[]) => undefined);
const mockResolveByEmail = jest.fn();

jest.mock('../src/config.js', () => {
  const actual = jest.requireActual('../src/config.js');
  return {
    ...actual,
    IDP_CONFIG: {
      ...actual.IDP_CONFIG,
      dmsInternalApiKey: '',
      gms: { ...actual.IDP_CONFIG.gms, internalApiKey: 'jest-gms-key', apiBase: 'http://127.0.0.1:1' },
    },
  };
});
jest.mock('../src/db/pool.js', () => {
  const snap = () => ({ grant: [...mockDb.grant], mapping: [...mockDb.mapping], entitled: mockDb.entitled, office: mockDb.office });
  const run = async (sql: string, params: unknown[] = []) => {
    if (/^\s*BEGIN/i.test(sql)) { mockDb.tx = snap(); return { rows: [], rowCount: 0 }; }
    if (/^\s*COMMIT/i.test(sql)) { mockDb.tx = null; return { rows: [], rowCount: 0 }; }
    if (/^\s*ROLLBACK/i.test(sql)) { if (mockDb.tx) { mockDb.grant = mockDb.tx.grant; mockDb.mapping = mockDb.tx.mapping; mockDb.entitled = mockDb.tx.entitled; mockDb.office = mockDb.tx.office; } mockDb.tx = null; return { rows: [], rowCount: 0 }; }
    if (/SELECT role_name FROM idp_gms_role_mappings WHERE group_dn/.test(sql)) return { rows: mockDb.mapping.map((role_name) => ({ role_name })), rowCount: mockDb.mapping.length };
    if (/SELECT 1 FROM idp_app_entitlements/.test(sql)) return { rows: mockDb.entitled && params[0] === 'gms' ? [{}] : [], rowCount: mockDb.entitled && params[0] === 'gms' ? 1 : 0 };
    if (/SELECT office_id FROM idp_gms_user_office/.test(sql)) return { rows: mockDb.office === null ? [] : [{ office_id: mockDb.office }], rowCount: mockDb.office === null ? 0 : 1 };
    if (/INSERT INTO idp_user_groups/.test(sql)) return { rows: [], rowCount: 1 };
    if (/INSERT INTO idp_app_entitlements/.test(sql) && params[0] === 'gms') { mockDb.entitled = true; return { rows: [], rowCount: 1 }; }
    if (/DELETE FROM idp_app_entitlements/.test(sql) && params[0] === 'gms') { mockDb.entitled = false; return { rows: [], rowCount: 1 }; }
    if (/DELETE FROM idp_gms_role_mappings/.test(sql)) { mockDb.mapping = []; return { rows: [], rowCount: 1 }; }
    if (/INSERT INTO idp_gms_role_mappings/.test(sql)) { mockDb.mapping = [...(params[1] as string[])]; return { rows: [], rowCount: 1 }; }
    if (/INSERT INTO idp_gms_user_office/.test(sql)) { mockDb.office = params[1] as number; return { rows: [], rowCount: 1 }; }
    if (/DELETE FROM idp_gms_user_office/.test(sql)) { mockDb.office = null; return { rows: [], rowCount: 1 }; }
    throw new Error(`unexpected SQL in test: ${sql}`);
  };
  const client = { query: run, release: () => undefined };
  return { pool: { query: run, connect: async () => client } };
});
jest.mock('../src/auth/client-user-roles.js', () => ({
  getGrantedRoles: async () => [...mockDb.grant],
  setGrantedRoles: (...a: unknown[]) => mockSetGranted(...a),
}));
jest.mock('../src/admin/gms-internal-client.js', () => ({
  ...jest.requireActual('../src/admin/gms-internal-client.js'),
  getGmsUserStatus: (...a: unknown[]) => mockGetStatus(...a),
  putGmsUserRoles: (...a: unknown[]) => mockPut(...a),
  listGmsOffices: jest.fn(),
}));
jest.mock('../src/auth/revoke.js', () => ({ revokeAllSessions: (...a: unknown[]) => mockRevoke(...a) }));
jest.mock('../src/admin/audit.js', () => ({ writeAudit: (...a: unknown[]) => mockAudit(...a) }));
jest.mock('../src/auth/client-role-claims.js', () => ({
  ...jest.requireActual('../src/auth/client-role-claims.js'),
  resolveGmsRolesDetailedByEmail: (...a: unknown[]) => mockResolveByEmail(...a),
}));

import { IDP_CONFIG } from '../src/config.js';
import { applyAccess, getAccess } from '../src/admin/access.js';
import { GmsInternalApiError } from '../src/admin/gms-internal-client.js';

const EMAIL = 'melkamu@example.invalid';
const USER_ID = 'user-1';
const DN = 'CN=user:user-1,OU=Users,DC=examplecorp,DC=com';
const ACTOR = 'admin@example.invalid';
const req = { ip: '127.0.0.1', headers: {} } as unknown as Request;

const sorted = (a: string[]) => [...a].sort();
const save = (gmsRoles: string[], officeId: number | null = null, options?: { touchGms?: boolean }) =>
  applyAccess(USER_ID, EMAIL, DN, [], gmsRoles, officeId, ACTOR, req, 'req-1', options);
const auditActions = () => mockAudit.mock.calls.map((c) => c[2]);

beforeEach(() => {
  Object.assign(mockDb, { grant: [], mapping: [], entitled: false, office: null, tx: null });
  Object.assign(mockGms, { exists: true, roles: ['host'], statusError: null });
  (IDP_CONFIG as any).gms.internalApiKey = 'jest-gms-key';
  mockSetGranted.mockReset();
  mockSetGranted.mockImplementation(async (_e: string, _c: string, roles: string[]) => { mockDb.grant = [...new Set(roles)]; });
  mockGetStatus.mockReset();
  mockGetStatus.mockImplementation(async () => {
    if (mockGms.statusError) throw new GmsInternalApiError(mockGms.statusError, 503, 'ERR-GMS-UNREACHABLE');
    return { exists: mockGms.exists, id: mockGms.exists ? '157' : null, roles: mockGms.exists ? [...mockGms.roles] : [], officeId: null, active: mockGms.exists ? true : null };
  });
  mockPut.mockReset();
  mockPut.mockImplementation(async (_e: string, roles: string[]) => {
    const removed = mockGms.roles.filter((r) => !roles.includes(r));
    const added = roles.filter((r) => !mockGms.roles.includes(r));
    mockGms.roles = [...roles];
    return { userId: '157', roles: [...roles], added, removed, sessionsRevoked: removed.length > 0 ? 2 : 0 };
  });
  mockRevoke.mockClear();
  mockAudit.mockClear();
  mockResolveByEmail.mockReset();
});

describe('applyAccess: giving and taking GMS roles', () => {
  it('ADDING a role stores the exact set as the grant, clears the own-group mapping, and pushes the same set into GMS', async () => {
    mockDb.grant = ['host'];
    mockDb.mapping = ['super_admin'];
    mockDb.entitled = true;
    await save(['host', 'reception'], 2);
    expect(sorted(mockDb.grant)).toEqual(['host', 'reception']);
    expect(mockDb.mapping).toEqual([]);
    expect(mockDb.entitled).toBe(true);
    expect(mockDb.office).toBe(2);
    expect(mockPut).toHaveBeenCalledTimes(1);
    expect(mockPut.mock.calls[0][0]).toBe(EMAIL);
    expect(sorted(mockPut.mock.calls[0][1] as string[])).toEqual(['host', 'reception']);
    expect(mockPut.mock.calls[0][2]).toBe(ACTOR);
    expect(sorted(mockGms.roles)).toEqual(['host', 'reception']);
    expect(mockRevoke).toHaveBeenCalledTimes(1); // a change ends the person's sessions
    expect(auditActions()).toContain('user.gms_roles.set');
  });

  it('REMOVING a role: the PUT carries the full remaining set, GMS loses the role, sessions are revoked', async () => {
    mockDb.grant = ['host', 'reception'];
    mockDb.entitled = true;
    mockGms.roles = ['host', 'reception'];
    await save(['host'], 2);
    expect(mockDb.grant).toEqual(['host']);
    expect(mockPut.mock.calls[0][1]).toEqual(['host']);
    expect(mockGms.roles).toEqual(['host']); // really gone in GMS, not merely hidden
    expect(mockRevoke).toHaveBeenCalledTimes(1);
    const row = mockAudit.mock.calls.find((c) => c[2] === 'user.gms_roles.set');
    expect(row?.[4]).toMatchObject({ before: ['host', 'reception'], after: ['host'], removedInGms: ['reception'], gmsSessionsRevoked: 2 });
  });

  it('a pure removal fires the revoke even when SSO\'s own assignment did not change (GMS held an extra local role)', async () => {
    // SSO assigns super_admin; GMS also holds host from before. The administrator unticks host and saves.
    mockDb.grant = ['super_admin'];
    mockDb.entitled = true;
    mockGms.roles = ['host', 'super_admin'];
    await save(['super_admin']);
    expect(mockPut.mock.calls[0][1]).toEqual(['super_admin']);
    expect(mockGms.roles).toEqual(['super_admin']);
    expect(mockRevoke).toHaveBeenCalledTimes(1);
  });

  it('the SAME set again is a no-op: no push, no revoke, no audit row', async () => {
    mockDb.grant = ['host', 'reception'];
    mockDb.entitled = true;
    mockDb.office = 2;
    mockGms.roles = ['reception', 'host']; // order does not matter
    await save(['host', 'reception'], 2);
    expect(mockPut).not.toHaveBeenCalled();
    expect(mockRevoke).not.toHaveBeenCalled();
    expect(auditActions()).not.toContain('user.gms_roles.set');
    expect(sorted(mockDb.grant)).toEqual(['host', 'reception']);
  });

  it('SSO\'s group mapping alone (super_admin) and GMS\'s host become one explicit grant of both when both are saved', async () => {
    // The three accounts SSO makes super_admin through their own group while GMS holds host.
    mockDb.mapping = ['super_admin'];
    mockDb.entitled = true;
    mockGms.roles = ['host'];
    await save(['host', 'super_admin']);
    expect(sorted(mockDb.grant)).toEqual(['host', 'super_admin']);
    expect(mockDb.mapping).toEqual([]);
    expect(sorted(mockGms.roles)).toEqual(['host', 'super_admin']);
    expect(mockRevoke).toHaveBeenCalledTimes(1);
  });

  it('CLEARING access: entitlement, grant, mapping and office are removed and GMS is set to guest', async () => {
    mockDb.grant = ['host', 'reception'];
    mockDb.mapping = [];
    mockDb.entitled = true;
    mockDb.office = 2;
    mockGms.roles = ['host', 'reception'];
    await save([]);
    expect(mockDb.grant).toEqual([]);
    expect(mockDb.entitled).toBe(false);
    expect(mockDb.office).toBeNull();
    expect(mockPut.mock.calls[0][1]).toEqual(['guest']);
    expect(mockGms.roles).toEqual(['guest']);
    expect(mockRevoke).toHaveBeenCalledTimes(1);
  });

  it('a person with no GMS account yet: nothing is pushed (the first sign-in provisions them with the grant)', async () => {
    mockGms.exists = false;
    await save(['host'], 2);
    expect(sorted(mockDb.grant)).toEqual(['host']);
    expect(mockPut).not.toHaveBeenCalled();
  });

  it('GMS answering 404 to the PUT when its status could not be read is fine (no account)', async () => {
    mockGms.statusError = 'GMS down for the status read';
    mockPut.mockImplementation(async () => null); // putGmsUserRoles returns null on 404
    await save(['host'], 2);
    expect(sorted(mockDb.grant)).toEqual(['host']);
    expect(mockPut).toHaveBeenCalledTimes(1);
  });

  it('GMS answering 404 although it had just reported the account is NOT success (an older GMS without the endpoint): SSO is put back', async () => {
    mockDb.grant = ['host'];
    mockDb.entitled = true;
    mockPut.mockImplementation(async () => null);
    const err = await save(['host', 'admin'], 2).catch((e) => e);
    expect(err).toBeInstanceOf(GmsInternalApiError);
    expect(err.status).toBe(502);
    expect(err.code).toBe('ERR-GMS-ROLES-ENDPOINT');
    expect(mockDb.grant).toEqual(['host']);
  });

  it('GMS push FAILS (unreachable): the snapshot is restored exactly, a typed error is thrown, nothing is audited, no one is signed out', async () => {
    mockDb.grant = [];
    mockDb.mapping = ['super_admin'];
    mockDb.entitled = true;
    mockDb.office = 2;
    mockPut.mockRejectedValue(new GmsInternalApiError('Could not reach GMS', 503, 'ERR-GMS-UNREACHABLE'));
    const err = await save(['host', 'admin'], 3).catch((e) => e);
    expect(err).toBeInstanceOf(GmsInternalApiError);
    expect(err.status).toBe(503);
    expect(err.message).toMatch(/not applied/i);
    expect(err.message).toMatch(/Could not reach GMS/);
    expect(mockDb).toMatchObject({ grant: [], mapping: ['super_admin'], entitled: true, office: 2 });
    expect(auditActions()).not.toContain('user.gms_roles.set');
    expect(mockRevoke).not.toHaveBeenCalled();
  });

  it('GMS refuses with 422 (unknown role / office-scoped role with no office): its message comes through and SSO is restored', async () => {
    mockDb.grant = ['host'];
    mockDb.entitled = true;
    mockPut.mockRejectedValue(new GmsInternalApiError('Role "admin" needs an office', 422, 'ERR-VALIDATION'));
    const err = await save(['host', 'admin']).catch((e) => e);
    expect(err).toBeInstanceOf(GmsInternalApiError);
    expect(err.status).toBe(422);
    expect(err.message).toMatch(/needs an office/);
    expect(mockDb.grant).toEqual(['host']);
  });

  it('a push that TIMES OUT but was applied is read back and treated as success (no restore, no error)', async () => {
    mockDb.grant = ['host'];
    mockDb.entitled = true;
    let reads = 0;
    mockGetStatus.mockImplementation(async () => {
      reads += 1;
      return { exists: true, id: '157', roles: reads === 1 ? ['host'] : ['host', 'reception'], officeId: null, active: true };
    });
    mockPut.mockRejectedValue(new GmsInternalApiError('no answer in time', 503, 'ERR-GMS-TIMEOUT'));
    await save(['host', 'reception'], 2);
    expect(sorted(mockDb.grant)).toEqual(['host', 'reception']);
  });

  it('if the restore ALSO fails, a desync audit row is written and the person is signed out', async () => {
    mockDb.grant = ['host'];
    mockDb.entitled = true;
    mockPut.mockRejectedValue(new GmsInternalApiError('GMS is down', 503, 'ERR-GMS-UNREACHABLE'));
    let writes = 0;
    mockSetGranted.mockImplementation(async (_e: string, _c: string, roles: string[]) => {
      writes += 1;
      if (writes > 1) throw new Error('database went away during the restore'); // the 1st call is the save, every later one is the restore
      mockDb.grant = [...new Set(roles)];
    });
    await expect(save(['host', 'admin'])).rejects.toBeInstanceOf(GmsInternalApiError);
    expect(auditActions()).toContain('entitlement.desync');
    expect(mockRevoke).toHaveBeenCalled();
  }, 20_000);

  it('GMS_INTERNAL_API_KEY not configured: the roles are saved in SSO and nothing is pushed or refused', async () => {
    (IDP_CONFIG as any).gms.internalApiKey = '';
    await save(['host'], 2);
    expect(sorted(mockDb.grant)).toEqual(['host']);
    expect(mockGetStatus).not.toHaveBeenCalled();
    expect(mockPut).not.toHaveBeenCalled();
  });

  it('touchGms:false (the DMS-only scripts) leaves every GMS table and GMS itself alone', async () => {
    mockDb.grant = ['host'];
    mockDb.mapping = ['reception'];
    mockDb.entitled = true;
    mockDb.office = 2;
    await save([], null, { touchGms: false });
    expect(mockDb).toMatchObject({ grant: ['host'], mapping: ['reception'], entitled: true, office: 2 });
    expect(mockSetGranted).not.toHaveBeenCalled();
    expect(mockGetStatus).not.toHaveBeenCalled();
    expect(mockPut).not.toHaveBeenCalled();
  });
});

describe('getAccess: what the console shows for the GMS roles', () => {
  it('a person: SSO\'s assignment as an array, its source, and the old single gmsRole for older readers', async () => {
    mockResolveByEmail.mockResolvedValue({ roles: ['super_admin', 'host'], source: 'mapping' });
    mockDb.office = 2;
    const a = await getAccess(DN, EMAIL);
    expect(a.gmsRoles).toEqual(['super_admin', 'host']);
    expect(a.gmsRoleSource).toBe('mapping');
    expect(a.gmsRole).toBe('super_admin');
    expect(a.officeId).toBe(2);
  });

  it('an explicit grant says so', async () => {
    mockResolveByEmail.mockResolvedValue({ roles: ['host'], source: 'grant' });
    const a = await getAccess(DN, EMAIL);
    expect(a).toMatchObject({ gmsRoles: ['host'], gmsRoleSource: 'grant', gmsRole: 'host' });
  });

  it('only the guest fallback means NO assignment: empty array, null gmsRole, source default', async () => {
    mockResolveByEmail.mockResolvedValue({ roles: ['guest'], source: 'default' });
    const a = await getAccess(DN, EMAIL);
    expect(a).toMatchObject({ gmsRoles: [], gmsRoleSource: 'default', gmsRole: null });
  });

  it('a group (no email) keeps reading its own mapping rows', async () => {
    mockDb.mapping = ['host'];
    const a = await getAccess('CN=some-group,DC=example,DC=invalid');
    expect(a).toMatchObject({ gmsRoles: ['host'], gmsRoleSource: 'mapping', gmsRole: 'host' });
    expect(mockResolveByEmail).not.toHaveBeenCalled();
  });
});
