/**
 * The platform administrator is invisible to every other administrator (owner requirement, restated 2026-12-03 after an ordinary IdP administrator
 * saw "Platform administrator" in the audit log and all over Settings).
 *
 * What is pinned here is the rule, in the one place each part of it lives:
 *  - the audit filter hides the rows the platform administrator's own actions are written under from everyone else, and only everyone else;
 *  - what an ordinary administrator is shown of a row or of an integrity check carries no position in the chain (a hidden row would be a gap in the
 *    ids and sequence numbers) and no counts or ranges that include hidden rows;
 *  - a "changed by" line reads as an ordinary administrator to everyone but the platform administrator.
 * The routes that use these (audit list, export, dashboard count, user history, settings, applications) are proved over real HTTP in the *-api tests,
 * and the screens in a real browser (frontend/e2e/platform-admin-invisible.spec.ts).
 */
jest.mock('../src/db/pool.js', () => ({ pool: { query: async () => ({ rows: [] }), connect: async () => ({ query: async () => ({ rows: [] }), release: () => undefined }) } }));

import { buildAuditFilter } from '../src/admin/services/audit-filters.js';
import { presentAuditRows, presentChainVerification, type AuditRow, type ChainVerification } from '../src/admin/audit.js';
import { ANONYMOUS_ACTOR, actorForViewer } from '../src/auth/platform-admin.js';

describe('the audit filter', () => {
  it('hides the anonymous actor from everyone but the platform administrator, whatever else is asked for', () => {
    const ordinary = buildAuditFilter({});
    expect(ordinary.where).toContain(`lower(actor_email) <> '${ANONYMOUS_ACTOR}'`);
    const owner = buildAuditFilter({}, true);
    expect(owner.where).not.toContain(`<> '${ANONYMOUS_ACTOR}'`);
    // The viewer cannot ask for it: filtering by that actor still carries the exclusion.
    const asked = buildAuditFilter({ actor: ANONYMOUS_ACTOR, q: ANONYMOUS_ACTOR });
    expect(asked.where).toContain(`lower(actor_email) <> '${ANONYMOUS_ACTOR}'`);
    // The exclusion is written into the text, so no filter changes the numbering of the values a person typed.
    expect(buildAuditFilter({ q: 'x', actor: 'a@b.c' }).params).toEqual(['x', 'a@b.c'.toLowerCase()]);
  });
});

describe('what a viewer is shown of an audit row', () => {
  const row = (i: number): AuditRow => ({
    id: String(100 + i), actor_email: 'admin@example.test', action: 'user.disable', target: 't', detail: {}, ip: '10.0.0.1', user_agent: 'x',
    sequence_number: String(500 + i), created_at: '2026-12-03T10:00:00.000Z',
  });

  it('is the row as stored for the platform administrator, with the label the server says for the actor', () => {
    expect(presentAuditRows([row(1), row(2)], true)).toEqual([{ ...row(1), actor_label: 'admin@example.test' }, { ...row(2), actor_label: 'admin@example.test' }]);
    // The platform administrator reads the anonymous actor as itself; the stored name never has to be known by a screen.
    expect(presentAuditRows([{ ...row(1), actor_email: ANONYMOUS_ACTOR }], true)[0]!.actor_label).toBe('Platform administrator');
  });

  it('labels every actor as itself for everyone else (and holds no row of the anonymous actor: the filter removed them)', () => {
    expect(presentAuditRows([row(1)], false)[0]!.actor_label).toBe('admin@example.test');
  });

  it('is the row without its place in the chain for everyone else: no sequence number, and an id that does not count', () => {
    const shown = presentAuditRows([row(1), row(3)], false); // row 2 is one a viewer must not see: the stored ids would show the gap
    expect(shown.map((r) => r.sequence_number)).toEqual(['', '']);
    expect(shown.map((r) => r.id)).not.toContain('101');
    for (const r of shown) expect(r.id).toMatch(/^[0-9a-f]{16}$/);
    // Opaque but stable: the same row is the same token every time, and two rows never share one.
    expect(presentAuditRows([row(1)], false)[0]!.id).toBe(shown[0]!.id);
    expect(new Set(shown.map((r) => r.id)).size).toBe(2);
    // Nothing else about the row is changed.
    expect(shown[0]).toMatchObject({ actor_email: 'admin@example.test', action: 'user.disable', ip: '10.0.0.1' });
  });
});

describe('what a viewer is shown of an integrity check', () => {
  const checked = (valid: boolean): ChainVerification => ({
    valid, checked: 812, fromSequence: '1', toSequence: '812', legacyCount: 3, brokenAtSequence: valid ? undefined : '77',
    breaks: valid ? [] : [{ sequenceNumber: '77', kind: 'hash', message: 'Entry 77 was modified', acknowledgeable: true, acknowledged: { by: ANONYMOUS_ACTOR, at: 'x', reason: 'y' } }],
    openBreaks: valid ? 0 : 1, acknowledgedBreaks: valid ? 0 : 1, truncated: false, message: 'full detail',
  });

  it('is everything for the platform administrator, with who acknowledged a problem said by the server', () => {
    const shown = presentChainVerification(checked(false), true);
    expect(shown).toMatchObject({ checked: 812, fromSequence: '1', toSequence: '812', brokenAtSequence: '77', openBreaks: 1, acknowledgedBreaks: 1 });
    expect(shown.breaks[0]).toMatchObject({ sequenceNumber: '77', kind: 'hash', acknowledged: { by: 'Platform administrator' } });
  });

  it('is only whether the log holds for everyone else: no count, range, entry number or acknowledgement', () => {
    for (const valid of [true, false]) {
      const shown = presentChainVerification(checked(valid), false);
      expect(shown.valid).toBe(valid);
      expect(shown).toMatchObject({ checked: 0, legacyCount: 0, breaks: [], acknowledgedBreaks: 0, truncated: false });
      expect(shown.fromSequence).toBeUndefined();
      expect(shown.toSequence).toBeUndefined();
      expect(shown.brokenAtSequence).toBeUndefined();
      expect(JSON.stringify(shown)).not.toMatch(/platform|812|77|full detail/i);
    }
    expect(presentChainVerification(checked(false), false).openBreaks).toBeGreaterThan(0);
  });
});

describe('who did it, as a viewer reads it', () => {
  it('reads as an ordinary administrator to everyone but the platform administrator', () => {
    expect(actorForViewer(ANONYMOUS_ACTOR, false)).toBe('An administrator');
    expect(actorForViewer('PLATFORM', false)).toBe('An administrator');
    expect(actorForViewer(ANONYMOUS_ACTOR, true)).toBe('Platform administrator');
  });

  it('leaves every other name, and no name, as it is', () => {
    expect(actorForViewer('melkamu@example.test', false)).toBe('melkamu@example.test');
    expect(actorForViewer(null, false)).toBeNull();
    expect(actorForViewer(undefined, true)).toBeNull();
    expect(actorForViewer('', false)).toBeNull();
  });
});
