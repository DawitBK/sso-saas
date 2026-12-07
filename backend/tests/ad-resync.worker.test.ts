const mockQuery = jest.fn();
const mockIsAdEnabled = jest.fn(() => true);
const mockLookup = jest.fn();
const mockSyncGroups = jest.fn();
const mockRevoke = jest.fn();
const mockWarn = jest.fn();
const mockInfo = jest.fn();
const mockError = jest.fn();

jest.mock('../src/db/pool.js', () => ({
  pool: { query: (...args: unknown[]) => mockQuery(...args) },
}));
jest.mock('../src/logging/logger.js', () => ({
  logger: {
    info: (...args: unknown[]) => mockInfo(...args),
    warn: (...args: unknown[]) => mockWarn(...args),
    error: (...args: unknown[]) => mockError(...args),
  },
}));
jest.mock('../src/auth/ldap.service.js', () => ({
  isAdEnabled: () => mockIsAdEnabled(),
  lookupAdAccountStatusByEmail: (...args: unknown[]) => mockLookup(...args),
}));
jest.mock('../src/auth/local-users.js', () => ({
  syncAdGroupMembership: (...args: unknown[]) => mockSyncGroups(...args),
}));
jest.mock('../src/auth/revoke.js', () => ({
  revokeAllSessions: (...args: unknown[]) => mockRevoke(...args),
}));

import { resyncActiveAdSessions } from '../src/auth/ad-resync.worker.js';

describe('resyncActiveAdSessions', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockIsAdEnabled.mockReturnValue(true);
    mockRevoke.mockResolvedValue({
      oidcArtifacts: 1,
      portalSessions: 0,
      gatewaySessions: 0,
      pendingLogins: 0,
      gmsSessions: 0,
      dmsNotified: true,
    });
    mockSyncGroups.mockResolvedValue(false);
  });

  it('skips querying when AD is disabled', async () => {
    mockIsAdEnabled.mockReturnValue(false);
    await resyncActiveAdSessions();
    expect(mockQuery).not.toHaveBeenCalled();
  });

  it('excludes platform admin accounts from the active AD session sweep query', async () => {
    mockQuery.mockResolvedValueOnce({ rows: [] });
    await resyncActiveAdSessions();
    const sql = String(mockQuery.mock.calls[0]?.[0] ?? '');
    expect(sql).toContain('NOT u.is_platform_admin');
  });

  it('revokes live sessions immediately for an AD account the directory says is disabled, keeps the sessions of a person it cannot find, and does not let an error halt the sweep', async () => {
    mockQuery.mockResolvedValueOnce({
      rows: [
        { id: 'u-deleted', email: 'deleted@acme.org' },
        { id: 'u-disabled', email: 'disabled@acme.org' },
        { id: 'u-ldap-err', email: 'flaky@acme.org' },
        { id: 'u-active', email: 'active@acme.org' },
      ],
    });
    mockLookup
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({ enabled: false, groups: ['CN=Users'] })
      .mockRejectedValueOnce(new Error('LDAP connection timeout'))
      .mockResolvedValueOnce({ enabled: true, groups: ['CN=DMS'] });
    mockSyncGroups.mockResolvedValueOnce(true);

    await resyncActiveAdSessions();

    // Only the explicit signal revokes: "disabled". Not found (deleted, renamed, or simply not matched by the search) keeps the sessions.
    expect(mockRevoke).toHaveBeenCalledTimes(1);
    expect(mockRevoke).toHaveBeenCalledWith('u-disabled', 'disabled@acme.org');
    expect(mockRevoke).not.toHaveBeenCalledWith('u-deleted', 'deleted@acme.org');
    expect(mockSyncGroups).toHaveBeenCalledTimes(1);
    expect(mockSyncGroups).toHaveBeenCalledWith('u-active', 'active@acme.org', ['CN=DMS']);
    expect(mockError).toHaveBeenCalledTimes(1);
  });
});
