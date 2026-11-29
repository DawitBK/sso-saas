/**
 * Machine identity inside oidc-provider (KUP book chapter 7, sections 7.3 and 7.4).
 *
 * A service client gets a token with the `client_credentials` grant, authenticated with its secret (client_secret_post). Everything that decides
 * whether it may have one is enforced HERE, through oidc-provider's own hooks, so no request body is re-parsed in front of the provider and the
 * user sign-in flows are not touched:
 *
 *   defaultResource       a service client must name the resource it wants; a user client is not affected (it returns nothing, as before)
 *   getResourceServerInfo the resource must exist and be active, the client must hold a grant on it, the request must come from an allowed
 *                         address, and the scopes asked for must all be granted. The token's scope is the granted set and nothing wider.
 *   grant.success         usage tracking (last token, count) and the issued-tokens metric
 *
 * Every refusal to a caller is `invalid_client` or `invalid_target` / `invalid_scope` with a fixed sentence, never the reason it failed in terms
 * that help a guesser (an address outside the allow-list reads exactly like a wrong secret). The reason goes to the log and a bounded metric.
 */
import { errors, type Configuration } from 'oidc-provider';
import { IDP_CONFIG } from '../config.js';
import { pool } from '../db/pool.js';
import { edgeAddressOf } from '../http/client-ip.js';
import { logger } from '../logging/logger.js';
import { recordServiceTokenIssued, recordServiceTokenRefused, type RefusalReason } from '../ops/serviceMetrics.js';
import { ipInCidrs } from './service-clients.js';

type ResourceIndicators = NonNullable<NonNullable<Configuration['features']>['resourceIndicators']>;
type GetInfo = NonNullable<ResourceIndicators['getResourceServerInfo']>;

interface KoaLike {
  req?: { socket?: { remoteAddress?: string }; headers?: Record<string, unknown> };
  oidc?: { params?: Record<string, unknown> };
}

/** The address a token request came from, by the platform's one rule (the edge header when the peer is the local proxy chain). */
export function callerAddress(ctx: KoaLike): string {
  return edgeAddressOf(ctx.req?.socket?.remoteAddress, ctx.req?.headers?.['x-kg-client-ip']);
}

// ---------------------------------------------------------------------------------------------------------------------
// Seeding (add-only)

/**
 * Registers the service clients, resources, scopes and grants declared in the environment.
 *   - a resource or scope already in the database is never changed;
 *   - a client row is created if missing and its secret is NEVER overwritten afterwards (the console rotates it);
 *   - grants are inserted add-only: one removed in the console is not put back at the next boot.
 * A grant that names a resource or scope that does not exist is logged and skipped, never a silent half-registration.
 */
export async function seedServiceIdentity(): Promise<void> {
  for (const r of IDP_CONFIG.resourceSeed) {
    await pool.query(
      `INSERT INTO idp_resources (resource_id, name, access_token_ttl_seconds) VALUES ($1, $2, $3) ON CONFLICT (resource_id) DO NOTHING`,
      [r.resource, r.name, r.ttl_seconds],
    );
    for (const s of r.scopes) {
      await pool.query(
        `INSERT INTO idp_resource_scopes (resource_id, scope, description) VALUES ($1, $2, $3) ON CONFLICT (resource_id, scope) DO NOTHING`,
        [r.resource, s.scope, s.description],
      );
    }
  }

  for (const c of IDP_CONFIG.serviceSeed) {
    await pool.query(
      `INSERT INTO idp_clients (client_id, client_secret, redirect_uris, post_logout_redirect_uris, grant_types, name, scope, kind, allowed_cidrs)
       VALUES ($1, $2, '{}', '{}', '{client_credentials}', $3, NULL, 'service', $4)
       ON CONFLICT (client_id) DO NOTHING`,
      [c.client_id, c.client_secret, c.name, c.allowed_cidrs],
    );
    // An id that is already a USER client must never be turned into a service client by a list entry.
    const { rows } = await pool.query<{ kind: string }>('SELECT kind FROM idp_clients WHERE client_id = $1', [c.client_id]);
    if (rows[0]?.kind !== 'service') {
      logger.error({ clientId: c.client_id }, '[idp:service:ALERT] PRODUCT_SERVICES_JSON names an id that already belongs to a user client; skipped');
      continue;
    }
    for (const g of c.grants) {
      for (const scope of g.scopes) {
        const { rows: exists } = await pool.query('SELECT 1 FROM idp_resource_scopes WHERE resource_id = $1 AND scope = $2', [g.resource, scope]);
        if (exists.length === 0) {
          logger.error({ clientId: c.client_id, resource: g.resource, scope }, '[idp:service:ALERT] a grant names a resource or scope that is not registered (PRODUCT_RESOURCES_JSON or migration 031); skipped');
          continue;
        }
        // Offered once, remembered: a grant an administrator later removed is NOT offered again, a grant new to the list is.
        const offered = await pool.query(
          'INSERT INTO idp_service_grants_seen (client_id, resource_id, scope) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING',
          [c.client_id, g.resource, scope],
        );
        if (offered.rowCount === 1) {
          await pool.query(
            "INSERT INTO idp_service_grants (client_id, resource_id, scope, granted_by) VALUES ($1, $2, $3, 'environment') ON CONFLICT DO NOTHING",
            [c.client_id, g.resource, scope],
          );
        }
      }
    }
    await pool.query('INSERT INTO idp_service_usage (client_id) VALUES ($1) ON CONFLICT DO NOTHING', [c.client_id]);
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Hooks

function refuse(reason: RefusalReason, error: Error, context: Record<string, unknown>): never {
  recordServiceTokenRefused(reason);
  logger.warn({ reason, ...context }, `[idp:service] token request refused (${reason})`);
  throw error;
}

/** A service client must say which resource it wants. Everyone else gets what they always got: no default. */
export const serviceDefaultResource: NonNullable<ResourceIndicators['defaultResource']> = (_ctx, client) => {
  if (client.grantTypeAllowed('client_credentials')) {
    refuse('resource_missing', new errors.InvalidTarget('a resource is required'), { clientId: client.clientId });
  }
  return undefined as unknown as string;
};

interface ClientFacts {
  kind: string;
  allowedCidrs: string[];
}

async function clientFacts(clientId: string): Promise<ClientFacts | null> {
  const { rows } = await pool.query<{ kind: string; allowed_cidrs: string[] }>('SELECT kind, allowed_cidrs FROM idp_clients WHERE client_id = $1 AND is_active = TRUE', [clientId]);
  return rows[0] ? { kind: rows[0].kind, allowedCidrs: rows[0].allowed_cidrs ?? [] } : null;
}

/**
 * The resource server description oidc-provider needs to issue a JWT access token for `resource`, or a refusal.
 * oidc-provider intersects the requested scope with the `scope` returned here, so a client can never obtain a scope it was not granted;
 * this hook also REFUSES a request that asks for one, which is clearer to the caller than a token with fewer scopes than it asked for.
 */
export const serviceResourceServerInfo: GetInfo = async (ctx, resource, client) => {
  const context = { clientId: client.clientId };
  const facts = await clientFacts(client.clientId);
  // Only service clients may ask for a resource. A user client asking gets what it always got (invalid_target); a client that is switched off
  // or unknown reads as a failed authentication.
  if (!facts) refuse('inactive_client', new errors.InvalidClientAuth('client is switched off'), context);
  if (facts.kind !== 'service') refuse('no_grant_on_resource', new errors.InvalidTarget('unknown or unavailable resource'), context);

  // An address outside the allow-list reads exactly like a wrong secret (same error), so it tells a thief of the secret nothing.
  if (IDP_CONFIG.isProd || facts.allowedCidrs.length > 0) {
    const address = callerAddress(ctx as unknown as KoaLike);
    if (!ipInCidrs(address, facts.allowedCidrs)) {
      logger.error({ clientId: client.clientId, address }, '[idp:service:ALERT] a service token was requested from an address outside allowed_cidrs');
      refuse('outside_allowed_addresses', new errors.InvalidClientAuth('address outside allowed_cidrs'), { ...context });
    }
  }

  // A token is for exactly one resource: more than one in the request is refused here, before anything else is weighed.
  const requested = (ctx as unknown as { oidc?: { params?: { resource?: unknown } } }).oidc?.params?.resource;
  if (Array.isArray(requested) && requested.length > 1) refuse('unknown_resource', new errors.InvalidTarget('only a single resource indicator value is supported'), context);

  const { rows: resources } = await pool.query<{ access_token_ttl_seconds: number }>(
    'SELECT access_token_ttl_seconds FROM idp_resources WHERE resource_id = $1 AND is_active = TRUE',
    [resource],
  );
  if (!resources[0]) refuse('unknown_resource', new errors.InvalidTarget('unknown or unavailable resource'), { ...context, resource });

  const { rows: grants } = await pool.query<{ scope: string }>(
    'SELECT scope FROM idp_service_grants WHERE client_id = $1 AND resource_id = $2 ORDER BY scope',
    [client.clientId, resource],
  );
  if (grants.length === 0) refuse('no_grant_on_resource', new errors.InvalidTarget('unknown or unavailable resource'), { ...context, resource });
  const granted = grants.map((g) => g.scope);

  const asked = String((ctx as unknown as KoaLike).oidc?.params?.scope ?? '').split(' ').filter(Boolean);
  if (asked.length === 0) refuse('scope_missing', new errors.InvalidScope('scope is required: ask for what you need', ''), { ...context, resource });
  const notGranted = asked.filter((s) => !granted.includes(s));
  if (notGranted.length > 0) refuse('scope_not_granted', new errors.InvalidScope('requested scope is not granted', notGranted[0]!), { ...context, resource, notGranted });

  return {
    scope: granted.join(' '),
    audience: resource,
    accessTokenFormat: 'jwt',
    accessTokenTTL: resources[0]!.access_token_ttl_seconds,
    jwt: { sign: { alg: 'RS256' } },
  };
};

/** Counts every successful client_credentials grant: the console's "last token" and "tokens" columns and the issued-tokens metric. */
export function onGrantSuccess(ctx: { oidc?: { params?: Record<string, unknown>; client?: { clientId?: string } } }): void {
  if (ctx.oidc?.params?.grant_type !== 'client_credentials') return;
  const clientId = ctx.oidc.client?.clientId;
  if (!clientId) return;
  recordServiceTokenIssued(clientId);
  pool
    .query(
      `INSERT INTO idp_service_usage (client_id, last_token_at, tokens_total) VALUES ($1, NOW(), 1)
       ON CONFLICT (client_id) DO UPDATE SET last_token_at = NOW(), tokens_total = idp_service_usage.tokens_total + 1`,
      [clientId],
    )
    .catch((err) => logger.error({ err, clientId }, '[idp:service] usage write failed (the token was still issued)'));
}
