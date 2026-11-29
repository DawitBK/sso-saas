/**
 * service-auth: systems that authenticate as themselves (Chapter 7 of the KUP book, sections 7.1 and 7.7).
 *
 * Resource-server side:
 *   const verifier = createServiceTokenVerifier({ issuer, audience: 'urn:examplecorp:resource:dms', jwksUri });
 *   router.get('/documents', requireScope(verifier, 'dms:documents.read'), handler);   // sets req.service
 *
 * Caller side:
 *   const tokens = new ServiceTokenClient({ tokenUrl, clientId: 'svc-kup-hub', clientSecret });
 *   await tokens.fetch('urn:examplecorp:resource:dms', ['dms:documents.read'], url, { requestId });
 *
 * Verification order (any failure refuses; the reason is logged, never sent to the caller):
 *   1. header: typ is exactly `at+jwt`, alg is exactly `RS256`, kid is present (`none` and everything else is refused)
 *   2. signature against the cached key set (one forced refresh on an unknown kid, never more than one per 10 s)
 *   3. iss equals the configured issuer; aud is exactly this system's resource id (a single value, not a list)
 *   4. exp and iat, with 30 s of clock tolerance; jti present
 *   5. sub equals client_id (a service token, never a person)
 *   6. the required scope is in `scope`
 * `sub` is never trusted as a person. Calls are attributed as `actor = <client_id>`.
 */

import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JSONWebKeySet, type JWTPayload } from 'jose';
import type { NextFunction, Request, RequestHandler, Response as ExpressResponse } from 'express';
import { sendError } from '../errors/index.js';

export type RefusalReason =
  | 'missing_token'
  | 'malformed'
  | 'bad_header'
  | 'unknown_key'
  | 'bad_signature'
  | 'bad_issuer'
  | 'bad_audience'
  | 'expired'
  | 'not_yet_valid'
  | 'bad_claims'
  | 'insufficient_scope'
  | 'keys_unavailable';

export class ServiceAuthError extends Error {
  readonly reason: RefusalReason;
  readonly status: number;
  constructor(reason: RefusalReason, message?: string) {
    super(message ?? reason);
    this.name = 'ServiceAuthError';
    this.reason = reason;
    this.status = reason === 'insufficient_scope' ? 403 : reason === 'keys_unavailable' ? 503 : 401;
  }
}

/** Who is calling. Set on `req.service` by `requireScope`. */
export interface ServicePrincipal {
  clientId: string;
  scopes: string[];
  jti: string;
  issuedAt: number;
  expiresAt: number;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      service?: ServicePrincipal;
    }
  }
}

export interface VerifierOptions {
  issuer: string;
  /** This system's resource identifier, for example `urn:examplecorp:resource:dms`. */
  audience: string;
  /** Either an address to fetch the key set from, or a function returning it (the IdP verifying its own tokens, no network). */
  jwksUri?: string;
  jwks?: () => Promise<JSONWebKeySet>;
  fetchImpl?: typeof fetch;
  /** How long a fetched key set is used before it is fetched again. Default 300 000 (5 minutes). */
  cacheTtlMs?: number;
  /** Minimum gap between two forced refreshes for an unknown kid. Default 10 000. */
  minRefreshIntervalMs?: number;
  /** How long a stale key set may be used when the IdP cannot be reached. Default 3 600 000 (1 hour). */
  maxStaleMs?: number;
  /** Default 30. */
  clockToleranceSec?: number;
  now?: () => number;
  onRefusal?: (reason: RefusalReason, detail: string) => void;
}

export interface ServiceTokenVerifier {
  verify(token: string): Promise<ServicePrincipal>;
  readonly audience: string;
}

export function createServiceTokenVerifier(opts: VerifierOptions): ServiceTokenVerifier {
  if (!opts.jwksUri && !opts.jwks) throw new Error('service-auth: give jwksUri or jwks');
  const now = opts.now ?? Date.now;
  const cacheTtlMs = opts.cacheTtlMs ?? 300_000;
  const minRefreshIntervalMs = opts.minRefreshIntervalMs ?? 10_000;
  const maxStaleMs = opts.maxStaleMs ?? 3_600_000;
  const tolerance = opts.clockToleranceSec ?? 30;
  const doFetch = opts.fetchImpl ?? fetch;

  let cached: { set: JSONWebKeySet; kids: Set<string>; fetchedAt: number } | null = null;
  let lastRefreshAttempt = -Infinity;
  let inflight: Promise<void> | null = null;

  async function load(): Promise<JSONWebKeySet> {
    if (opts.jwks) return opts.jwks();
    const res = await doFetch(opts.jwksUri!, { signal: AbortSignal.timeout(5000), headers: { accept: 'application/json' } });
    if (!res.ok) throw new Error(`key set answered ${res.status}`);
    return (await res.json()) as JSONWebKeySet;
  }

  function refresh(): Promise<void> {
    // Single-flight: concurrent callers share one fetch.
    if (inflight) return inflight;
    lastRefreshAttempt = now();
    inflight = (async () => {
      try {
        const set = await load();
        if (!set || !Array.isArray(set.keys)) throw new Error('key set has no keys');
        const kids = new Set<string>();
        for (const k of set.keys) if (typeof k.kid === 'string') kids.add(k.kid);
        cached = { set, kids, fetchedAt: now() };
      } finally {
        inflight = null;
      }
    })();
    return inflight;
  }

  async function keysFor(kid: string): Promise<JSONWebKeySet> {
    const age = cached ? now() - cached.fetchedAt : Infinity;
    if (!cached || age > cacheTtlMs) {
      try {
        await refresh();
      } catch {
        // Keep serving a stale set for a while rather than failing every call the moment the IdP blinks.
        if (!cached || now() - cached.fetchedAt > maxStaleMs) throw new ServiceAuthError('keys_unavailable', 'key set cannot be fetched');
      }
    }
    if (cached && !cached.kids.has(kid) && now() - lastRefreshAttempt >= minRefreshIntervalMs) {
      try {
        await refresh();
      } catch {
        if (!cached) throw new ServiceAuthError('keys_unavailable', 'key set cannot be fetched');
      }
    }
    if (!cached || !cached.kids.has(kid)) throw new ServiceAuthError('unknown_key', `no key with kid ${kid.slice(0, 40)}`);
    return cached.set;
  }

  async function verify(token: string): Promise<ServicePrincipal> {
    if (typeof token !== 'string' || token.length === 0 || token.length > 8192) throw new ServiceAuthError('malformed');
    let header;
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw new ServiceAuthError('malformed');
    }
    if (header.typ !== 'at+jwt') throw new ServiceAuthError('bad_header', 'typ must be at+jwt');
    if (header.alg !== 'RS256') throw new ServiceAuthError('bad_header', 'alg must be RS256');
    if (typeof header.kid !== 'string' || header.kid.length === 0) throw new ServiceAuthError('bad_header', 'kid is required');

    const set = await keysFor(header.kid);

    let payload: JWTPayload;
    try {
      const result = await jwtVerify(token, createLocalJWKSet(set), {
        algorithms: ['RS256'],
        issuer: opts.issuer,
        audience: opts.audience,
        clockTolerance: tolerance,
        currentDate: new Date(now()),
        requiredClaims: ['exp', 'iat', 'jti'],
      });
      payload = result.payload;
    } catch (err) {
      throw translate(err);
    }

    // aud must be exactly this resource, as one value: a token is for exactly one resource.
    if (payload.aud !== opts.audience) throw new ServiceAuthError('bad_audience', 'aud must be exactly this resource');
    const nowSec = Math.floor(now() / 1000);
    if (typeof payload.iat !== 'number' || payload.iat > nowSec + tolerance) throw new ServiceAuthError('not_yet_valid', 'iat is in the future');
    const clientId = (payload as Record<string, unknown>).client_id;
    if (typeof clientId !== 'string' || clientId.length === 0) throw new ServiceAuthError('bad_claims', 'client_id missing');
    if (payload.sub !== clientId) throw new ServiceAuthError('bad_claims', 'sub must equal client_id');
    const scope = (payload as Record<string, unknown>).scope;
    if (typeof scope !== 'string') throw new ServiceAuthError('bad_claims', 'scope missing');
    if (typeof payload.jti !== 'string' || payload.jti.length === 0) throw new ServiceAuthError('bad_claims', 'jti missing');

    return {
      clientId,
      scopes: scope.split(' ').filter(Boolean),
      jti: payload.jti,
      issuedAt: payload.iat,
      expiresAt: payload.exp as number,
    };
  }

  return {
    audience: opts.audience,
    async verify(token: string) {
      try {
        return await verify(token);
      } catch (err) {
        const e = err instanceof ServiceAuthError ? err : new ServiceAuthError('malformed', 'unexpected verification error');
        opts.onRefusal?.(e.reason, e.message);
        throw e;
      }
    },
  };
}

function translate(err: unknown): ServiceAuthError {
  const code = (err as { code?: string } | null)?.code;
  switch (code) {
    case 'ERR_JWT_EXPIRED':
      return new ServiceAuthError('expired');
    case 'ERR_JWT_CLAIM_VALIDATION_FAILED': {
      const claim = (err as { claim?: string }).claim;
      if (claim === 'iss') return new ServiceAuthError('bad_issuer');
      if (claim === 'aud') return new ServiceAuthError('bad_audience');
      if (claim === 'nbf') return new ServiceAuthError('not_yet_valid');
      return new ServiceAuthError('bad_claims', `claim ${String(claim)}`);
    }
    case 'ERR_JWT_INVALID':
      return new ServiceAuthError('bad_claims', 'required claim missing');
    case 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED':
    case 'ERR_JWKS_NO_MATCHING_KEY':
    case 'ERR_JWKS_MULTIPLE_MATCHING_KEYS':
      return new ServiceAuthError('bad_signature');
    default:
      return new ServiceAuthError('malformed');
  }
}

function bearerOf(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header) return null;
  const match = /^Bearer +([A-Za-z0-9._~+/=-]+)$/i.exec(header.trim());
  return match ? match[1]! : null;
}

/**
 * Express middleware: require a valid service token carrying every named scope. Sets `req.service`.
 * 401 `ERR-UNAUTHENTICATED` for a missing or invalid token, 403 `ERR-FORBIDDEN` for a missing scope, 503 when the
 * key set cannot be had at all. The answer never says which check failed.
 */
export function requireScope(verifier: ServiceTokenVerifier, scope: string | string[]): RequestHandler {
  const required = Array.isArray(scope) ? scope : [scope];
  return async (req: Request, res: ExpressResponse, next: NextFunction) => {
    const token = bearerOf(req);
    if (!token) {
      sendError(res, 401, 'ERR-UNAUTHENTICATED', 'A service token is required.', undefined, { 'WWW-Authenticate': 'Bearer' });
      return;
    }
    try {
      const principal = await verifier.verify(token);
      const missing = required.filter((s) => !principal.scopes.includes(s));
      if (missing.length) {
        verifierRefusal(verifier, 'insufficient_scope', `${principal.clientId} lacks ${missing.join(' ')}`);
        sendError(res, 403, 'ERR-FORBIDDEN', 'This service token does not allow that.', undefined, {
          'WWW-Authenticate': `Bearer error="insufficient_scope", scope="${required.join(' ')}"`,
        });
        return;
      }
      req.service = principal;
      next();
    } catch (err) {
      const reason = err instanceof ServiceAuthError ? err.reason : 'malformed';
      if (reason === 'keys_unavailable') {
        sendError(res, 503, 'ERR-UNAVAILABLE', 'Cannot verify service tokens right now. Try again shortly.');
        return;
      }
      sendError(res, 401, 'ERR-UNAUTHENTICATED', 'The service token is not valid.', undefined, {
        'WWW-Authenticate': 'Bearer error="invalid_token"',
      });
    }
  };
}

function verifierRefusal(_verifier: ServiceTokenVerifier, _reason: RefusalReason, _detail: string): void {
  // Scope refusals are reported by the caller's own audit; the verifier's onRefusal covers token faults only.
}

// ---------------------------------------------------------------------------------------------------------------------
// Caller side

export class ServiceTokenError extends Error {
  readonly status: number | null;
  readonly oauthError: string | null;
  constructor(message: string, status: number | null, oauthError: string | null) {
    super(message);
    this.name = 'ServiceTokenError';
    this.status = status;
    this.oauthError = oauthError;
  }
}

export interface TokenClientOptions {
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
  /** Tokens are renewed this long before they expire. Default 30 000 (30 s). */
  skewMs?: number;
  timeoutMs?: number;
}

interface CachedToken {
  token: string;
  renewAt: number;
}

/** Fetches and caches service tokens until 30 s before `exp`, with one request in flight per (resource, scopes). */
export class ServiceTokenClient {
  private readonly cache = new Map<string, CachedToken>();
  private readonly inflight = new Map<string, Promise<string>>();
  private readonly doFetch: typeof fetch;
  private readonly now: () => number;
  private readonly skewMs: number;
  private readonly timeoutMs: number;

  constructor(private readonly opts: TokenClientOptions) {
    if (!opts.tokenUrl || !opts.clientId || !opts.clientSecret) throw new Error('ServiceTokenClient: tokenUrl, clientId and clientSecret are required');
    this.doFetch = opts.fetchImpl ?? fetch;
    this.now = opts.now ?? Date.now;
    this.skewMs = opts.skewMs ?? 30_000;
    this.timeoutMs = opts.timeoutMs ?? 5000;
  }

  private key(resource: string, scopes: string[]): string {
    return `${resource}|${[...new Set(scopes)].sort().join(' ')}`;
  }

  invalidate(resource: string, scopes: string[]): void {
    this.cache.delete(this.key(resource, scopes));
  }

  async getToken(resource: string, scopes: string[]): Promise<string> {
    const key = this.key(resource, scopes);
    const hit = this.cache.get(key);
    if (hit && this.now() < hit.renewAt) return hit.token;
    const running = this.inflight.get(key);
    if (running) return running;
    const request = this.request(resource, scopes, key).finally(() => this.inflight.delete(key));
    this.inflight.set(key, request);
    return request;
  }

  private async request(resource: string, scopes: string[], key: string): Promise<string> {
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: this.opts.clientId,
      client_secret: this.opts.clientSecret,
      resource,
      scope: [...new Set(scopes)].sort().join(' '),
    });
    let res: Response;
    try {
      res = await this.doFetch(this.opts.tokenUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      // The secret is in the request body, never in this message.
      throw new ServiceTokenError('The identity provider could not be reached.', null, null);
    }
    let json: Record<string, unknown> = {};
    try {
      json = (await res.json()) as Record<string, unknown>;
    } catch {
      /* keep {} */
    }
    if (!res.ok) {
      const oauth = typeof json.error === 'string' ? json.error : null;
      throw new ServiceTokenError(`The identity provider refused the token request (${res.status}${oauth ? ` ${oauth}` : ''}).`, res.status, oauth);
    }
    const token = json.access_token;
    const expiresIn = json.expires_in;
    const type = json.token_type;
    if (typeof token !== 'string' || typeof expiresIn !== 'number' || !(expiresIn > 0) || typeof type !== 'string' || type.toLowerCase() !== 'bearer') {
      throw new ServiceTokenError('The identity provider answered a token request with an unexpected shape.', res.status, null);
    }
    const renewAt = this.now() + expiresIn * 1000 - this.skewMs;
    if (renewAt > this.now()) this.cache.set(key, { token, renewAt });
    return token;
  }

  /**
   * `fetch` with a bearer token for `resource` and an `X-Request-Id`. A 401 means the token was refused (for example the
   * signing key was withdrawn), so the cached token is dropped and the call is retried once with a fresh one.
   */
  async fetch(resource: string, scopes: string[], url: string, init: RequestInit & { requestId?: string } = {}): Promise<Response> {
    const { requestId, ...rest } = init;
    const attempt = async (): Promise<Response> => {
      const token = await this.getToken(resource, scopes);
      const headers = new Headers(rest.headers);
      headers.set('authorization', `Bearer ${token}`);
      if (requestId) headers.set('x-request-id', requestId);
      return this.doFetch(url, { ...rest, headers });
    };
    const first = await attempt();
    if (first.status !== 401) return first;
    this.invalidate(resource, scopes);
    return attempt();
  }
}
