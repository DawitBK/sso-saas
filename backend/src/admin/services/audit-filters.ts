/**
 * The Audit page's filters, as SQL. Pure: builds text and parameters and touches nothing, so every combination is tested without a
 * database. The platform administrator exclusions are part of the base clause and no filter can remove them (the same three
 * predicates the unfiltered list has always carried: its own email as actor or target, and its id inside the detail), and so is a fourth:
 * the rows the platform administrator's own actions are written under (the anonymous actor). Only the platform administrator, looking at
 * the trail itself, sees those rows; for everyone else they do not exist.
 */
import { ANONYMOUS_ACTOR, AUDIT_DETAIL_NAMES_NO_PA_SQL, PA_EMAILS_SQL } from '../../auth/platform-admin.js';

export interface AuditFilterInput {
  /** Free text: matches the actor, the target or the action. */
  q?: string;
  /** An exact action (`user.disable`) or a family (`user.` matches everything that starts with it). */
  action?: string;
  /** The actor's email, exact (case-insensitive), or the literal `platform`. */
  actor?: string;
  /** YYYY-MM-DD, inclusive both ends, server time. */
  from?: string | null;
  to?: string | null;
}

export interface AuditFilter {
  where: string;
  params: unknown[];
}

const ACTION = /^[a-z_]+(\.[a-z_]+)*\.?$/;

export function buildAuditFilter(input: AuditFilterInput, viewerIsPlatformAdmin = false): AuditFilter {
  const params: unknown[] = [];
  const add = (v: unknown): string => {
    params.push(v);
    return `$${params.length}`;
  };
  // Everybody else never sees a row the platform administrator made, is the subject of, or is named in. The platform administrator sees the whole trail
  // (owner decision: it sees everything, as it does in DMS, GMS and DCC); its own anonymised acts read as "Platform administrator" to it (presentAuditRows).
  // The anonymous actor is a constant of ours, never a request value, so it is written into the text like the other platform administrator predicates.
  const clauses: string[] = viewerIsPlatformAdmin
    ? []
    : [`lower(actor_email) NOT IN ${PA_EMAILS_SQL}`, `lower(target) NOT IN ${PA_EMAILS_SQL}`, AUDIT_DETAIL_NAMES_NO_PA_SQL, `lower(actor_email) <> '${ANONYMOUS_ACTOR}'`];

  const q = (input.q ?? '').trim();
  if (q) {
    const p = add(q);
    clauses.push(`(actor_email ILIKE '%' || ${p} || '%' OR target ILIKE '%' || ${p} || '%' OR action ILIKE '%' || ${p} || '%')`);
  }

  const action = (input.action ?? '').trim().toLowerCase();
  if (action && ACTION.test(action)) {
    // A trailing dot is a family: `user.` -> LIKE 'user.%'. Underscores in an action are literal, so LIKE's `_` is escaped.
    clauses.push(action.endsWith('.') ? `action LIKE ${add(`${action.replace(/_/g, '\\_')}%`)}` : `action = ${add(action)}`);
  }

  const actor = (input.actor ?? '').trim();
  if (actor) clauses.push(`lower(actor_email) = ${add(actor.toLowerCase())}`);

  if (input.from) clauses.push(`created_at >= ${add(input.from)}::date`);
  if (input.to) clauses.push(`created_at < ${add(input.to)}::date + 1`);

  // The platform administrator's own view with no filter typed has no condition at all: a bare `WHERE` would be a syntax error.
  return { where: clauses.length ? `WHERE ${clauses.join('\n  AND ')}` : '', params };
}
