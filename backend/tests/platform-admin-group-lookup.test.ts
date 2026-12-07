/**
 * The platform administrator's per-person group (`CN=user:<id>,...`) must answer an ordinary administrator exactly like a group nobody holds,
 * for reading (`/groups/detail`) and for writing (entitlements, DMS role, GMS role): asking about it by name tells them nothing and changes nothing.
 * The platform administrator, and every other name, is looked up as typed.
 */
const OWNER_ID = '11111111-2222-3333-4444-555555555555';
jest.mock('../src/db/pool.js', () => ({
  pool: { query: async () => ({ rows: [{ id: '11111111-2222-3333-4444-555555555555', email: 'owner@example.test' }] }) },
}));

import { NOBODY_GROUP_DN, groupLookupDnFor, invalidatePlatformAdminCache } from '../src/auth/platform-admin.js';

const dnFor = (id: string) => `CN=user:${id},OU=Users,DC=examplecorp,DC=com`;

beforeEach(() => invalidatePlatformAdminCache());

describe('groupLookupDnFor', () => {
  it("an ordinary viewer asking about the owner's own group is sent to the empty stand-in, in any letter case", async () => {
    expect(await groupLookupDnFor(dnFor(OWNER_ID), false)).toBe(NOBODY_GROUP_DN);
    expect(await groupLookupDnFor(dnFor(OWNER_ID.toUpperCase()), false)).toBe(NOBODY_GROUP_DN);
  });

  it("the owner is looked up as typed, so the owner still sees and edits their own group", async () => {
    expect(await groupLookupDnFor(dnFor(OWNER_ID), true)).toBe(dnFor(OWNER_ID));
  });

  it('every other group, personal or directory, is looked up as typed for an ordinary viewer', async () => {
    const other = dnFor('99999999-2222-3333-4444-555555555555');
    expect(await groupLookupDnFor(other, false)).toBe(other);
    expect(await groupLookupDnFor('CN=EDAMS_Admins,OU=Groups,DC=examplecorp,DC=com', false)).toBe('CN=EDAMS_Admins,OU=Groups,DC=examplecorp,DC=com');
    expect(await groupLookupDnFor('', false)).toBe('');
  });
});
