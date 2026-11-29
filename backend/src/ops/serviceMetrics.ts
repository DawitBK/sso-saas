/**
 * Counters for machine identity (KUP book 7.4 item 6). Labels are bounded on purpose: the client label is one of the service clients
 * configured on this deployment (a small fixed set), the reason label is one of the fixed words below. Never a raw address, scope or id.
 */
export type RefusalReason = 'bad_secret_or_client' | 'outside_allowed_addresses' | 'no_grant_on_resource' | 'unknown_resource' | 'scope_not_granted' | 'scope_missing' | 'resource_missing' | 'inactive_client';

const issued = new Map<string, number>();
const refused = new Map<string, number>();

export function recordServiceTokenIssued(clientId: string): void {
  issued.set(clientId, (issued.get(clientId) ?? 0) + 1);
}

export function recordServiceTokenRefused(reason: RefusalReason): void {
  refused.set(reason, (refused.get(reason) ?? 0) + 1);
}

export function snapshotServiceMetrics(): { issued: Array<{ client: string; value: number }>; refused: Array<{ reason: string; value: number }> } {
  return {
    issued: [...issued.entries()].map(([client, value]) => ({ client, value })).sort((a, b) => a.client.localeCompare(b.client)),
    refused: [...refused.entries()].map(([reason, value]) => ({ reason, value })).sort((a, b) => a.reason.localeCompare(b.reason)),
  };
}

/** Test hook. */
export function __resetServiceMetricsForTests(): void {
  issued.clear();
  refused.clear();
}
