import { ipKeyGenerator, type RateLimitRequestHandler } from 'express-rate-limit';
import type { Request } from 'express';
import { createLimiter } from './rateLimiter.js';
import { isInternalServiceCall } from '../http/client-ip.js';

/**
 * The limiter in front of `POST /token` (the OIDC code exchange).
 *
 * It used to be one bucket of 60 a minute per address. But the callers of /token are not browsers: they are this platform's own backends (the portal
 * callback, the GMS bridge, DMS's OIDC callback), all connecting from loopback, so the whole company shared ONE bucket of 60 code exchanges a minute. Each
 * person signing in costs about three of them (the portal, plus one per application they open), so about twenty people signing in within the same minute
 * started to see "Token exchange failed" (measured: 90 exchanges in a minute from loopback -> 60 answered, 30 refused 429). A morning rush looks exactly like that.
 *
 * Two buckets now, told apart by something a remote caller cannot fake through the edge proxy:
 *   - a request carrying the edge header (Apache sets X-Edge-Client-IP on everything from outside) is counted per real client address, strictly (default 60/min);
 *   - a request from a loopback peer WITHOUT that header is one of our own backends, which already authenticates with its client secret and PKCE verifier. It gets
 *     a high shared ceiling (default 3000/min): still a ceiling, so a runaway loop is bounded, but real sign-in volume never touches it.
 */
export interface TokenLimits { external: number; internal: number }

export function createTokenLimiter(limits: TokenLimits): RateLimitRequestHandler {
  return createLimiter('token', {
    windowMs: 60_000,
    limit: (req) => (isInternalServiceCall(req as Request) ? limits.internal : limits.external),
    keyGenerator: (req) => (isInternalServiceCall(req as Request) ? 'internal-service' : ipKeyGenerator(req.ip ?? '')),
  });
}
