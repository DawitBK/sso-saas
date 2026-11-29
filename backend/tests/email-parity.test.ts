/**
 * An address the console lets an administrator create must be one the person can actually sign in with.
 *
 * Found by running one list of addresses through every validator on the platform: account creation (and the table CHECK) accepted `first..last@x.com`, `.lead@x.com`,
 * `user@x.c`, `user@-x.com`, `user@x..com`, `üser@x.com` and `user@[10.0.0.1]`, but the sign-in form (zod `.email()`), DMS's user create and GMS's internal session API all
 * refuse them: the account existed and could never sign in. Creation now uses the form's own rule (admin/user-input.ts SIGN_IN_EMAIL). This test states the property
 * itself, not a list of cases: for every address, "creation accepts it" and "the sign-in form accepts it" must be the same answer.
 */
import { identityProblems } from '../src/admin/user-input.js';
import { LoginBodySchema } from '../src/interactions/schemas.js';
import { findIdentityProblems } from '../scripts/lib/identityQuality.js';

const ADDRESSES = [
  'a@b.co', 'first.last@x.com', 'o\'brien@x.com', 'a+tag@x.com', 'a_b@x-y.com', 'user@sub.example.co.uk', 'user@x-.com', 'USER@X.COM'.toLowerCase(),
  'first..last@x.com', '.lead@x.com', 'trail.@x.com', 'user@localhost', 'user@x', 'user@x.c', 'user@-x.com', 'üser@x.com', 'user@bücher.de', 'user@[192.168.0.1]',
  'user@x..com', '=?x?q?a?=@x.com', 'user%a@x.com', 'a@b@c.com', 'a b@x.com', '"quoted space"@x.com', '', 'plainaddress', '@x.com', 'a@',
  'a@' + 'x'.repeat(63) + '.com', 'a'.repeat(64) + '@x.com',
];

describe('creation and sign-in agree on what an address is', () => {
  it.each(ADDRESSES)('%j: created iff the sign-in form accepts it', (address) => {
    const created = !identityProblems({ email: address, givenName: 'A', familyName: 'B' }).some((p) => p.field === 'email');
    const canSignIn = LoginBodySchema.safeParse({ email: address, password: 'x' }).success;
    expect(created).toBe(canSignIn);
  });
});

describe('the data-quality report', () => {
  const identity = (email: string) => ({ email, givenName: 'A', familyName: 'B', active: true, source: 'local' });
  it('flags an existing account whose address the sign-in form refuses, and nothing else is changed about it', () => {
    const kinds = (e: string) => findIdentityProblems([identity(e)]).map((f) => f.kind);
    expect(kinds('first..last@examplecorp.com')).toContain('cannot-sign-in');
    expect(kinds('user@x.c')).toContain('cannot-sign-in');
    expect(kinds('ok.person@examplecorp.com')).not.toContain('cannot-sign-in');
    // a dotless domain keeps its own, more helpful finding and is not reported twice
    expect(kinds('habtamu.ayele@examplecorpcom')).toEqual(expect.arrayContaining(['no-domain-dot']));
    expect(kinds('habtamu.ayele@examplecorpcom')).not.toContain('cannot-sign-in');
  });
});
