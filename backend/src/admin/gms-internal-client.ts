import { IDP_CONFIG } from '../config.js';
import { createInternalApiClient } from '../infrastructure/internalApiClient.js';

export interface GmsOffice {
  id: number;
  name: string;
}

export interface GmsLiveStatus {
  exists: boolean;
  id: string | null;
  roles: string[];
  officeId: number | null;
  active: boolean | null;
}

export class GmsInternalApiError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'GmsInternalApiError';
    this.status = status;
    this.code = code;
  }
}

// Shared factory (infrastructure/internalApiClient.ts) — see Finding 6/10 in
// /docs/audits/PHASE-02-10-14-CODE-REVIEW-FINDINGS.md: this client previously had NO
// timeout at all, unlike its dms-internal-client.ts/bridge/gms.ts siblings.
// IDP_CONFIG.gms.internalTimeoutMs (new) closes that gap.
const client = createInternalApiClient({
  serviceLabel: 'GMS',
  baseUrl: () => IDP_CONFIG.gms.apiBase,
  getApiKey: () => IDP_CONFIG.gms.internalApiKey,
  timeoutMs: IDP_CONFIG.gms.internalTimeoutMs,
  notConfiguredMessage: 'GMS_INTERNAL_API_KEY is not configured — set it in .env to manage GMS access here.',
  createError: (message, status, code) => new GmsInternalApiError(message, status, code),
});

export async function listGmsOffices(requestId?: string): Promise<GmsOffice[]> {
  const result = await client.request<{ offices: GmsOffice[] }>('/internal/sso/offices', undefined, requestId);
  return result.offices;
}

export async function getGmsUserStatus(email: string, requestId?: string): Promise<GmsLiveStatus> {
  const result = await client.request<{
    exists: boolean;
    id: number | null;
    roles: string[];
    officeId: number | null;
    active: boolean | null;
  }>(`/internal/sso/users/by-email/${encodeURIComponent(email)}/status`, undefined, requestId);

  return {
    exists: result.exists,
    id: result.id === null ? null : String(result.id),
    roles: result.roles,
    officeId: result.officeId,
    active: result.active,
  };
}

export interface GmsRoleWriteResult {
  userId: string;
  /** The person's LOCAL GMS roles after the write. */
  roles: string[];
  added: string[];
  removed: string[];
  /** GMS sessions GMS itself ended because a role was taken away. */
  sessionsRevoked: number;
}

/**
 * Replace the person's LOCAL GMS role set with exactly `roles` (GMS: PUT /internal/sso/users/by-email/:email/roles). This is what makes
 * a role taken away in SSO really gone in GMS: a union of "what GMS has" and "what SSO says" could never remove one.
 *
 * Returns `null` when GMS answers 404, meaning "no GMS account for this address yet" (the first sign-in provisions it with SSO's
 * grant, so that is not a failure). The caller decides whether a 404 is believable: it is not when GMS has just reported the account.
 * Any other refusal throws GmsInternalApiError carrying GMS's own status and message (422 = unknown role, or an office-scoped role
 * with no office).
 */
export async function putGmsUserRoles(
  email: string,
  roles: string[],
  actor: string,
  requestId?: string,
): Promise<GmsRoleWriteResult | null> {
  try {
    const result = await client.request<{
      userId: number | string;
      roles: string[];
      added: string[];
      removed: string[];
      sessionsRevoked: number;
    }>(
      `/internal/sso/users/by-email/${encodeURIComponent(email)}/roles`,
      { method: 'PUT', body: JSON.stringify({ roles, actor }) },
      requestId,
    );
    return {
      userId: String(result.userId),
      roles: result.roles ?? [],
      added: result.added ?? [],
      removed: result.removed ?? [],
      sessionsRevoked: Number(result.sessionsRevoked ?? 0),
    };
  } catch (err) {
    if (err instanceof GmsInternalApiError && err.status === 404) return null;
    throw err;
  }
}
