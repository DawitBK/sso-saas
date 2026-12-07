import { expect, test } from '@playwright/test';
import {
  gmsSelectionChanged,
  initialGmsSelection,
  pendingInGms,
  removalWarning,
  removedGmsRoles,
  sourceNote,
  ssoAssignedGmsRoles,
} from '../../shared/lib/gmsRoles';

test.describe('what the GMS roles control ticks when it opens', () => {
  test('SSO super_admin (through a group) + GMS host: BOTH are ticked, so a first save cannot drop host', () => {
    // The three accounts amanuel.negatu, israel.degefa and melkamu.alamerew.
    const open = initialGmsSelection({ gmsRoles: ['super_admin'], gmsRoleSource: 'mapping', gmsLocalRoles: ['host'] });
    expect(open.sort()).toEqual(['host', 'super_admin']);
  });

  test('each role once, SSO\'s first, when both sides agree on some', () => {
    expect(initialGmsSelection({ gmsRoles: ['host', 'reception'], gmsLocalRoles: ['reception', 'host'] })).toEqual(['host', 'reception']);
  });

  test('GMS could not be read (null): only SSO\'s assignment is ticked', () => {
    expect(initialGmsSelection({ gmsRoles: ['host'], gmsLocalRoles: null })).toEqual(['host']);
    expect(initialGmsSelection({ gmsRoles: ['host'] })).toEqual(['host']);
  });

  test('no GMS account yet: only SSO\'s assignment', () => {
    expect(initialGmsSelection({ gmsRoles: ['reception'], gmsLocalRoles: [] })).toEqual(['reception']);
  });

  test('GMS\'s lone guest is its "no access" state: nothing is ticked for it', () => {
    expect(initialGmsSelection({ gmsRoles: [], gmsLocalRoles: ['guest'] })).toEqual([]);
    // ... but a guest next to a real role is ticked like any other role
    expect(initialGmsSelection({ gmsRoles: [], gmsLocalRoles: ['host', 'guest'] }).sort()).toEqual(['guest', 'host']);
  });

  test('an older server that only sends the single gmsRole still works', () => {
    expect(ssoAssignedGmsRoles({ gmsRole: 'host' })).toEqual(['host']);
    expect(ssoAssignedGmsRoles({ gmsRole: null })).toEqual([]);
    expect(initialGmsSelection({ gmsRole: 'host' })).toEqual(['host']);
  });

  test('nothing anywhere: nothing ticked', () => {
    expect(initialGmsSelection({ gmsRoles: [], gmsLocalRoles: [] })).toEqual([]);
  });
});

test.describe('what a save would take away', () => {
  test('unticking a role that was ticked on open is a removal; adding one is not', () => {
    const baseline = ['host', 'super_admin'];
    expect(removedGmsRoles(baseline, new Set(['super_admin']))).toEqual(['host']);
    expect(removedGmsRoles(baseline, new Set(['host', 'super_admin', 'reception']))).toEqual([]);
    expect(removedGmsRoles(baseline, new Set())).toEqual(['host', 'super_admin']);
  });

  test('a role that was never ticked can never be a removal', () => {
    expect(removedGmsRoles([], new Set(['host']))).toEqual([]);
  });

  test('the selection counts as changed only when the SET differs', () => {
    expect(gmsSelectionChanged(['host', 'reception'], new Set(['reception', 'host']))).toBe(false);
    expect(gmsSelectionChanged(['host'], new Set(['host', 'admin']))).toBe(true);
    expect(gmsSelectionChanged(['host', 'admin'], new Set(['host']))).toBe(true);
  });
});

test.describe('the confirmation and the notes, in plain words', () => {
  test('removing one of several roles says what stays', () => {
    const text = removalWarning(['host'], ['super_admin']);
    expect(text).toContain('removes the role host from this person in GMS and signs them out of GMS');
    expect(text).toContain('Their other GMS roles (super_admin) stay.');
  });

  test('removing every role says the person will have no GMS access', () => {
    const text = removalWarning(['host', 'reception'], []);
    expect(text).toContain('removes the roles host, reception from this person in GMS and signs them out of GMS');
    expect(text).toContain('no GMS access at all');
  });

  test('the source note says where SSO\'s assignment comes from, and warns that saving makes a group role direct', () => {
    expect(sourceNote('grant', ['host'])).toMatch(/directly/);
    expect(sourceNote('mapping', ['super_admin'])).toMatch(/through a group/);
    expect(sourceNote('mapping', ['super_admin'])).toMatch(/direct assignment/);
    expect(sourceNote('default', [])).toMatch(/no GMS role/);
    expect(sourceNote(undefined, [])).toMatch(/no GMS role/);
  });

  test('roles SSO assigns that GMS does not hold are listed as pending; unknown GMS state lists none', () => {
    expect(pendingInGms(['super_admin', 'host'], ['host'])).toEqual(['super_admin']);
    expect(pendingInGms(['host'], ['host'])).toEqual([]);
    expect(pendingInGms(['host'], null)).toEqual([]);
  });
});
