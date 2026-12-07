/**
 * Active Directory / LDAP authentication (AD-primary).
 *
 * Real `ldapts` implementation: bind as a service account, search for the user,
 * then re-bind as the user to verify the password, returning identity + group DNs.
 * If LDAP_URL is unset, AD is considered unavailable and callers fall back to the
 * local user store (see authenticate.ts).
 */

import { Client } from 'ldapts';
import { IDP_CONFIG } from '../config.js';

export interface ADUser {
  dn: string;
  email: string;
  givenName: string;
  familyName: string;
  adGroups: string[];
  emailVerified: boolean;
}

/** Is AD configured at all? */
export function isAdEnabled(): boolean {
  return Boolean(IDP_CONFIG.ldap.url);
}

function esc(value: string): string {
  // RFC 4515 filter escaping to prevent LDAP injection.
  return value.replace(/[\\*()\0]/g, (c) => '\\' + c.charCodeAt(0).toString(16).padStart(2, '0'));
}

/**
 * Authenticate against AD. Returns the user on success, null on bad credentials
 * or unknown user. Throws only on infrastructure errors (AD unreachable) so the
 * caller can decide whether to fall back.
 */
export async function authenticateAD(username: string, password: string): Promise<ADUser | null> {
  const { url, bindDN, bindPassword, searchBase, usernameAttr, timeoutMs } = IDP_CONFIG.ldap;
  if (!url) return null;

  /**
   * An LDAP simple bind with an empty password is not a failed authentication —
   * it is an ANONYMOUS bind, and a great many directories (AD included, in some
   * configurations) answer it with success. Passing an empty password straight
   * through to client.bind() therefore risks reporting "authenticated" for a
   * user who supplied no credential at all.
   *
   * This was previously prevented only by LoginBodySchema's `z.string().min(1)`
   * at the HTTP form — one new caller, one refactor, or one non-form entry point
   * away from an authentication bypass, with the defence sitting in the wrong
   * layer entirely. Belt and braces with the schema, not instead of it.
   */
  if (!password) return null;

  // Same class of problem on the service-account bind: an empty bindPassword
  // would bind anonymously and then "successfully" search, so a misconfigured
  // (or unset) LDAP_BIND_PASSWORD would quietly run the whole AD path with no
  // service credential rather than failing.
  if (!bindDN || !bindPassword) {
    throw new Error(
      'LDAP is configured (LDAP_URL is set) but LDAP_BIND_DN/LDAP_BIND_PASSWORD is empty — refusing to attempt an anonymous service bind',
    );
  }

  const client = new Client({ url, timeout: timeoutMs, connectTimeout: timeoutMs });
  try {
    // 1) Bind as the service account to search.
    await client.bind(bindDN, bindPassword);

    const { searchEntries } = await client.search(searchBase, {
      scope: 'sub',
      filter: `(&(objectClass=user)(${usernameAttr}=${esc(username)}))`,
      attributes: ['dn', 'memberOf', 'mail', 'userPrincipalName', 'givenName', 'sn', 'displayName'],
    });
    const entry = searchEntries[0];
    if (!entry) return null;

    // 2) Verify the password by binding as the user.
    try {
      await client.bind(entry.dn as string, password);
    } catch {
      return null; // wrong password / disabled / locked
    }

    const asArray = (v: unknown): string[] =>
      Array.isArray(v) ? v.map(String) : v == null ? [] : [String(v)];

    return {
      dn: String(entry.dn),
      email: String(entry.mail ?? entry.userPrincipalName ?? username),
      givenName: String(entry.givenName ?? ''),
      familyName: String(entry.sn ?? ''),
      adGroups: asArray(entry.memberOf),
      emailVerified: true, // AD-provisioned accounts are treated as verified
    };
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

export interface AdAccountSnapshot {
  enabled: boolean;
  groups: string[];
}

/**
 * Look up a user's CURRENT AD account state and group membership by email, using
 * only the service account — no user password involved. For the periodic AD-group
 * re-sync sweep (ad-resync.worker.ts, platform audit finding 4.7), which has no
 * password to check and needs to know both whether the AD account is still enabled
 * and its current memberOf snapshot for someone who already holds a live session.
 * Returns null if the user is no longer in AD (deleted/moved out of searchBase).
 */
export async function lookupAdAccountStatusByEmail(email: string): Promise<AdAccountSnapshot | null> {
  const { url, bindDN, bindPassword, searchBase, timeoutMs } = IDP_CONFIG.ldap;
  if (!url) return null;

  const client = new Client({ url, timeout: timeoutMs, connectTimeout: timeoutMs });
  try {
    await client.bind(bindDN, bindPassword);

    const { searchEntries } = await client.search(searchBase, {
      scope: 'sub',
      filter: `(&(objectClass=user)(|(mail=${esc(email)})(userPrincipalName=${esc(email)})))`,
      attributes: ['memberOf', 'userAccountControl'],
    });
    const entry = searchEntries[0];
    if (!entry) return null;

    const uacRaw = entry.userAccountControl;
    const uac = uacRaw == null ? NaN : Number.parseInt(String(uacRaw), 10);
    // AD userAccountControl bit 0x2 (ACCOUNTDISABLE) marks a disabled AD account.
    // If userAccountControl is absent (non-AD LDAP), assume enabled.
    const enabled = Number.isFinite(uac) ? (uac & 0x2) === 0 : true;
    const asArray = (v: unknown): string[] =>
      Array.isArray(v) ? v.map(String) : v == null ? [] : [String(v)];
    return { enabled, groups: asArray(entry.memberOf) };
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

/** Group DNs only, or null if not found in AD. Delegates to lookupAdAccountStatusByEmail. */
export async function lookupAdGroupsByEmail(email: string): Promise<string[] | null> {
  const snapshot = await lookupAdAccountStatusByEmail(email);
  return snapshot ? snapshot.groups : null;
}
