/**
 * Pure logic behind the GMS roles control on a person's access panel (app/admin/users/[id]). Kept out of the page so it can be unit-tested
 * (tests/unit/gms-roles.spec.ts) and so the rules are written once.
 *
 * A person's GMS roles live in two places: what SSO assigns (`gmsRoles`: their explicit grant, else what their groups map to) and what GMS
 * itself holds (`gmsLocalRoles`, its own table, or null when GMS could not be read). The panel pre-ticks the UNION of the two, so a first
 * save cannot silently drop a role the person already has in GMS; unticking one of them is the only way a role is taken away, and the page
 * asks for confirmation first because it removes the role in GMS and signs the person out of GMS.
 */

export type GmsRoleSource = 'grant' | 'mapping' | 'default';

export interface GmsAccessView {
  gmsRoles?: string[] | null;
  gmsRole?: string | null;
  gmsRoleSource?: GmsRoleSource | null;
  gmsLocalRoles?: string[] | null;
}

/** GMS's own "no GMS access" state is the lone `guest` role: it is shown as nothing ticked, never as a role somebody chose. */
function withoutLoneGuest(roles: string[]): string[] {
  return roles.length === 1 && roles[0] === 'guest' ? [] : roles;
}

/** What SSO assigns, tolerating an older server that only sends the single `gmsRole`. */
export function ssoAssignedGmsRoles(access: GmsAccessView): string[] {
  if (Array.isArray(access.gmsRoles)) return access.gmsRoles;
  return access.gmsRole ? [access.gmsRole] : [];
}

/** The roles to tick when the panel opens: SSO's assignment plus what GMS holds, each once, in a stable order. */
export function initialGmsSelection(access: GmsAccessView): string[] {
  const local = Array.isArray(access.gmsLocalRoles) ? withoutLoneGuest(access.gmsLocalRoles) : [];
  return Array.from(new Set([...ssoAssignedGmsRoles(access), ...local]));
}

/** The roles that were ticked when the panel opened and are not ticked now: what a save would take away. */
export function removedGmsRoles(baseline: string[], selected: Iterable<string>): string[] {
  const keep = new Set(selected);
  return baseline.filter((r) => !keep.has(r));
}

/** True when the saved selection differs from what was ticked on open (order does not matter). */
export function gmsSelectionChanged(baseline: string[], selected: Iterable<string>): boolean {
  const a = [...new Set(baseline)].sort();
  const b = [...new Set(selected)].sort();
  return a.length !== b.length || a.some((v, i) => v !== b[i]);
}

/** The confirmation text for a save that takes roles away, in plain words. */
export function removalWarning(removed: string[], remaining: string[]): string {
  const list = removed.join(', ');
  const noun = removed.length === 1 ? 'the role' : 'the roles';
  const lead = `This removes ${noun} ${list} from this person in GMS and signs them out of GMS.`;
  return remaining.length === 0
    ? `${lead} They will have no GMS access at all. They can be given roles again here at any time.`
    : `${lead} Their other GMS roles (${remaining.join(', ')}) stay.`;
}

/** Where SSO's assignment comes from, for the line under the checkboxes. */
export function sourceNote(source: GmsRoleSource | null | undefined, ssoRoles: string[]): string {
  if (ssoRoles.length === 0) return 'SSO assigns no GMS role to this person.';
  if (source === 'grant') return 'SSO assigns these roles to this person directly.';
  if (source === 'mapping') return 'SSO assigns these roles through a group this person belongs to. Saving makes them this person’s own, direct assignment.';
  return 'SSO assigns no GMS role to this person.';
}

/** Roles SSO assigns that GMS does not hold yet: they reach GMS at the next save or sign-in. */
export function pendingInGms(ssoRoles: string[], gmsLocal: string[] | null | undefined): string[] {
  if (!Array.isArray(gmsLocal)) return [];
  const have = new Set(gmsLocal);
  return ssoRoles.filter((r) => !have.has(r));
}
