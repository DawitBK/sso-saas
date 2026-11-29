/**
 * The IdP as a resource server and as a caller of service tokens (KUP book 7.6).
 *
 * As a resource server it verifies tokens issued for `urn:examplecorp:resource:idp` with the same SDK function every other system uses, against its
 * OWN published keys read from the database (no network call to itself). As a caller (to DMS or GMS, when their shared keys are replaced) it does
 * not make an HTTP call to its own /token: `mintInternalToken` signs a token with the active key using the same claims, and that token validates
 * against the same schema as every other service token.
 */
import { SignJWT, importJWK, type JSONWebKeySet, type JWK } from 'jose';
import crypto from 'node:crypto';
import { IDP_CONFIG } from '../config.js';
import { loadSigningJwks } from '../jwks.js';
import { createServiceTokenVerifier, requireScope, type ServiceTokenVerifier } from '../sdk/index.js';
import { logger } from '../logging/logger.js';
import type { RequestHandler } from 'express';

export const IDP_RESOURCE = 'urn:examplecorp:resource:idp';
export const IDP_SERVICE_ID = 'svc-idp';

/** Only the public part of a key may ever leave this module. */
function publicPart(jwk: Record<string, unknown>): JWK {
  const { kty, kid, alg, use, n, e, crv, x, y } = jwk as Record<string, string | undefined>;
  return Object.fromEntries(Object.entries({ kty, kid, alg, use, n, e, crv, x, y }).filter(([, v]) => v !== undefined)) as unknown as JWK;
}

let verifier: ServiceTokenVerifier | null = null;

/** The verifier for tokens addressed to the IdP. Keys come from the database, so a rotation is picked up within the SDK's cache window. */
export function idpServiceVerifier(): ServiceTokenVerifier {
  if (!verifier) {
    verifier = createServiceTokenVerifier({
      issuer: IDP_CONFIG.issuer,
      audience: IDP_RESOURCE,
      jwks: async (): Promise<JSONWebKeySet> => ({ keys: (await loadSigningJwks()).map((k) => publicPart(k as unknown as Record<string, unknown>)) }),
      onRefusal: (reason, detail) => logger.warn({ reason, detail }, '[idp:service] a service token for the IdP was refused'),
    });
  }
  return verifier;
}

/** Express middleware: a valid service token for the IdP carrying `scope`. Sets `req.service`. */
export function requireIdpScope(scope: string | string[]): RequestHandler {
  return requireScope(idpServiceVerifier(), scope);
}

/**
 * A token the IdP signs for ITSELF to present to another system (sub and client_id `svc-idp`). Short-lived (300 s by default, the IdP's own
 * resource lifetime) and for exactly one resource, like every other service token. Never cached here: signing is cheap and a cached token is
 * a thing that can leak.
 */
export async function mintInternalToken(resource: string, scopes: string[], ttlSeconds = 300): Promise<string> {
  if (!/^urn:examplecorp:resource:[a-z0-9-]+$/.test(resource)) throw new Error('mintInternalToken: resource must be a urn:examplecorp:resource:<system> identifier');
  if (scopes.length === 0) throw new Error('mintInternalToken: at least one scope is required');
  const keys = await loadSigningJwks();
  const jwk = keys[0] as unknown as (JWK & { kid?: string }) | undefined;
  if (!jwk?.kid) throw new Error('mintInternalToken: no active signing key');
  const key = await importJWK(jwk, 'RS256');
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ client_id: IDP_SERVICE_ID, scope: [...new Set(scopes)].sort().join(' ') })
    .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: jwk.kid })
    .setIssuer(IDP_CONFIG.issuer)
    .setSubject(IDP_SERVICE_ID)
    .setAudience(resource)
    .setIssuedAt(now)
    .setExpirationTime(now + ttlSeconds)
    .setJti(crypto.randomUUID())
    .sign(key);
}
