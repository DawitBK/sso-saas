/**
 * Where the SSO-to-GMS handoff (`/gms/__sso`, gateway/server.ts) sends a person, and which role it pre-selects.
 *
 * A session with more than one role must land on GMS's own chooser (`/select-role`, the page GMS's own sign-in sends such a session to),
 * and "more than one" is counted the way GMS's frontend counts it (`normalizeRoles`: trim, lower-case, `receptionist` = `reception`,
 * unknown names dropped, duplicates removed). Pure functions; nothing is started.
 */
jest.mock('../src/bridge/session.js', () => ({ takeGatewaySession: jest.fn() }));
jest.mock('http-proxy-middleware', () => ({ createProxyMiddleware: jest.fn(() => (_req: unknown, _res: unknown, next: () => void) => next()) }));

import { distinctGmsRoles, initialSelectedRole, portalPathForRoles } from '../src/gateway/server.js';

describe('portalPathForRoles', () => {
  for (const prefix of ['', '/gms']) {
    describe(`with prefix "${prefix}"`, () => {
      it('one role lands on that role\'s own page', () => {
        expect(portalPathForRoles(['admin'], prefix)).toBe(`${prefix}/admin`);
        expect(portalPathForRoles(['super_admin'], prefix)).toBe(`${prefix}/admin`);
        expect(portalPathForRoles(['reception'], prefix)).toBe(`${prefix}/reception`);
        expect(portalPathForRoles(['super_reception'], prefix)).toBe(`${prefix}/reception`);
        expect(portalPathForRoles(['host'], prefix)).toBe(`${prefix}/host`);
        expect(portalPathForRoles(['super_host'], prefix)).toBe(`${prefix}/host`);
        expect(portalPathForRoles(['guest'], prefix)).toBe(`${prefix}/dashboard`);
      });

      it('more than one role lands on the chooser, whichever roles they are (host + super_admin is the case that looped)', () => {
        expect(portalPathForRoles(['host', 'super_admin'], prefix)).toBe(`${prefix}/select-role`);
        expect(portalPathForRoles(['admin', 'super_admin'], prefix)).toBe(`${prefix}/select-role`);
        expect(portalPathForRoles(['guest', 'host'], prefix)).toBe(`${prefix}/select-role`);
        expect(portalPathForRoles(['reception', 'host', 'admin'], prefix)).toBe(`${prefix}/select-role`);
      });

      it('duplicates, case, spaces, the receptionist alias and unknown names are normalised like GMS does before counting', () => {
        expect(portalPathForRoles(['host', 'host'], prefix)).toBe(`${prefix}/host`);
        expect(portalPathForRoles([' Host '], prefix)).toBe(`${prefix}/host`);
        expect(portalPathForRoles(['receptionist'], prefix)).toBe(`${prefix}/reception`);
        expect(portalPathForRoles(['receptionist', 'reception'], prefix)).toBe(`${prefix}/reception`);
        expect(portalPathForRoles(['host', 'not-a-role'], prefix)).toBe(`${prefix}/host`);
      });

      it('no usable role lands on the GMS root', () => {
        expect(portalPathForRoles([], prefix)).toBe(prefix || '/');
        expect(portalPathForRoles(['not-a-role'], prefix)).toBe(prefix || '/');
      });
    });
  }

  it('the default prefix follows the environment (tests run outside production: no prefix)', () => {
    expect(portalPathForRoles(['host'])).toBe('/host');
  });
});

describe('initialSelectedRole', () => {
  it('pre-selects only when there is exactly one distinct role; otherwise the person chooses (null)', () => {
    expect(initialSelectedRole(['host'])).toBe('host');
    expect(initialSelectedRole(['host', 'host'])).toBe('host');
    expect(initialSelectedRole(['Receptionist'])).toBe('reception');
    expect(initialSelectedRole(['host', 'super_admin'])).toBeNull();
    expect(initialSelectedRole([])).toBeNull();
    expect(initialSelectedRole(['not-a-role'])).toBeNull();
  });

  it('agrees with the landing page: a person who lands on the chooser has nothing pre-selected', () => {
    for (const roles of [['host', 'super_admin'], ['guest', 'host'], ['admin', 'super_admin']]) {
      expect(portalPathForRoles(roles, '/gms')).toBe('/gms/select-role');
      expect(initialSelectedRole(roles)).toBeNull();
    }
  });
});

describe('distinctGmsRoles', () => {
  it('returns each known role once', () => {
    expect(distinctGmsRoles(['Host', 'host', 'super_admin', 'x', ''])).toEqual(['host', 'super_admin']);
  });
});
