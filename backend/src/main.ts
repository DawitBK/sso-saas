/**
 * Example Corp Identity Provider — production entry point.
 *
 * Central OIDC provider + SSO portal + gateway relay for DMS, GMS, and future
 * apps. Built on oidc-provider (Panva) with a Postgres store. See config.ts /
 * README for the architecture.
 *
 * Endpoints:
 *   /.well-known/openid-configuration   discovery (served by oidc-provider)
 *   /jwks                               JWKS
 *   /auth /token /me /session/end       OIDC (oidc-provider)
 *   /interaction/:uid                   our login + consent screens
 *   /portal                             SSO app launcher
 *   /bridge/gms/*                       GMS token bridge (no GMS changes)
 *   /internal/gms/users/:email/roles    inbound: GMS manages its per-user SSO role grants
 *   /health                             liveness
 *
 * (An earlier `/gms/api/*` relay attempt here was dead code — 401ing on every
 * request, gated on a cookie nothing ever set. The gateway's own GMS API relay
 * lives entirely in gateway/server.ts on its own port; this one was removed.)
 */

import fs from 'node:fs';
import path from 'node:path';
import { edgeClientIp } from './http/client-ip.js';
import express from 'express';
import helmet from 'helmet';
import { createLimiter } from './infrastructure/rateLimiter.js';
import { createTokenLimiter } from './infrastructure/tokenLimiter.js';
import crypto from 'node:crypto';
import http from 'node:http';
import { IDP_CONFIG } from './config.js';
import { loginEventRetentionDays } from './ops/retention.js';
import { runMigrations } from './db/migrate.js';
import { pool } from './db/pool.js';
import { assertTotpEncryptionUsable } from './auth/totp.js';
import { collectPlatformMetrics, metricsAccessAllowed } from './ops/metrics.js';
import { PROMETHEUS_CONTENT_TYPE, collectPrometheus, wantsPrometheus } from './ops/prometheus.js';
import { httpStatsMiddleware } from './ops/httpStats.js';
import { collectReadiness, httpStatusFor, publicView } from './ops/readiness.js';
import { startPeerProbes, stopPeerProbes } from './ops/peers.js';
import { declareJob, runExclusive, trackJob } from './ops/jobs.js';
import { runAuditChainCheck } from './ops/auditChain.js';
import { purgeResetRequests } from './auth/reset-requests.js';
import { purgeOldEvents } from './ops/eventsRetention.js';
import { lastStopErrorHandler } from './http/api-errors.js';
import { processDueNotifications, purgeFinishedNotifications } from './ops/notificationOutbox.js';
import { notifyAppLogout, notifyDmsLogout } from './auth/logout-notify.js';
import { revokeGmsSessionsByEmail } from './bridge/gms.js';
import { sweepWebSessions } from './db/web-sessions.js';
import { buildProvider } from './oidc/provider.js';
import { loadSigningJwks, startSigningKeyRefresh, stopSigningKeyRefresh } from './jwks.js';
import { loadSettings, setAppIdsProvider, startSettingsRefresh, stopSettingsRefresh } from './settings/store.js';
import { APP_REGISTRY } from './portal/catalog.js';
import { interactionRouter } from './interactions/router.js';
import { gmsBridgeRouter } from './bridge/router.js';
import { startGateway } from './gateway/server.js';
import { portalRouter } from './portal/router.js';
import { gmsRoleGrantsRouter } from './admin/gms-role-grants.routes.js';
import { apiV1Router } from './api/v1/index.js';
import { openApiSpec } from './api/v1/openapi.js';
import swaggerUi from 'swagger-ui-express';
import { viewModelMiddleware } from './http/view-model.js';
import { cspMiddleware } from './http/csp.js';
import { logger } from './logging/logger.js';
import { resyncActiveAdSessions } from './auth/ad-resync.worker.js';
import { licenseReadOnlyGuard } from './licenses/guard.js';
import { incidentReadOnlyGuard } from './ops/incidentGuard.js';
import { startIncidentResponse } from './ops/incidents.js';
import { scanPrivilegeChanges } from './ops/privilegeWatch.js';

/** Sweep tables with no other purge path: oidc-provider's own artifacts (full
 *  claims payloads incl. ad_groups), the sign-in event log, and expired
 *  web-sessions — all have an expiry/age but nothing was ever deleting past it.
 *  idp_web_sessions joined this job rather than sweeping itself on every write;
 *  see the note on sweepWebSessions() for why that mattered. */
function startPurgeJob(): void {
  declareJob('purge', 3600);
  const run = async (): Promise<void> => {
    try {
      // runExclusive: with a second SSO process on the same database only one of them sweeps at a time.
      await runExclusive('purge', () =>
        trackJob('purge', async () => {
          await pool.query(`DELETE FROM oidc_artifacts WHERE expires_at IS NOT NULL AND expires_at < NOW()`);
          await pool.query('DELETE FROM idp_login_events WHERE created_at < NOW() - make_interval(days => $1::int)', [loginEventRetentionDays()]);
          await sweepWebSessions();
          await purgeFinishedNotifications();
          await purgeResetRequests();
          await purgeOldEvents();
        }),
      );
    } catch (err) {
      logger.error({ err }, '[idp:purge] sweep failed');
    }
  };
  run();
  setInterval(run, 60 * 60_000).unref();
}

/**
 * Retries the "tell DMS / GMS this person was signed out" notifications that did not get through the first time (see
 * ops/notificationOutbox.ts for why). Every 30 seconds; each pass works only what is due, so it is almost always a single cheap query.
 */
function startNotificationJob(): void {
  declareJob('notifications', 30);
  const handlers = {
    // queueOnFailure false: this job already owns the row, a failure here must not create a second one.
    'dms-logout': (accountId: string) => notifyDmsLogout(accountId, { queueOnFailure: false }),
    'app-logout': (clientId: string, accountId: string) => notifyAppLogout(clientId, accountId, { queueOnFailure: false }),
    'gms-revoke': (email: string) => revokeGmsSessionsByEmail(email),
  };
  const run = (): void => {
    trackJob('notifications', async () => { await processDueNotifications(handlers); }).catch((err) => {
      logger.error({ err }, '[idp:notify-outbox] retry pass failed');
    });
  };
  setInterval(run, 30_000).unref();
}

/** Platform audit finding 4.7: AD group membership was only ever rechecked
 *  at login, leaving a mid-session AD group removal in effect until the
 *  session naturally expired (14 days) or the user logged in again. Runs
 *  every 30 minutes, scoped to only AD users with a live session right now
 *  — a no-op entirely when LDAP isn't configured (resyncActiveAdSessions
 *  checks isAdEnabled() itself). See ad-resync.worker.ts. */
function startAdResyncJob(): void {
  declareJob('ad-resync', 1800);
  const run = (): void => {
    runExclusive('ad-resync', () => trackJob('ad-resync', resyncActiveAdSessions)).catch((err) => {
      logger.error({ err }, '[idp:ad-resync] sweep failed');
    });
  };
  run();
  setInterval(run, 30 * 60_000).unref();
}

/**
 * Verifies the admin audit chain in the background (ops/auditChain.ts), so tampering raises the System page's and the health check's alarm
 * without anyone opening the Audit page. The first pass waits a minute so it does not compete with start-up.
 */
function startAuditChainJob(): void {
  const EVERY_MS = 6 * 3600_000;
  declareJob('audit-chain', EVERY_MS / 1000);
  const run = (): void => {
    trackJob('audit-chain', async () => { await runAuditChainCheck(); }).catch((err) => {
      logger.error({ err }, '[idp:audit] chain verification could not run');
    });
  };
  setTimeout(run, 60_000).unref();
  setInterval(run, EVERY_MS).unref();
}

/** Compares who is an IdP administrator with what the owner's audit rows explain (ops/privilegeWatch.ts); every five minutes and shortly after start. */
function startPrivilegeWatchJob(): void {
  const EVERY_MS = 5 * 60_000;
  declareJob('privilege-watch', EVERY_MS / 1000);
  const run = (): void => {
    trackJob('privilege-watch', async () => { await scanPrivilegeChanges(); }).catch((err) => {
      logger.error({ err }, '[idp:incident] privilege watch could not run');
    });
  };
  setTimeout(run, 90_000).unref();
  setInterval(run, EVERY_MS).unref();
}

async function main(): Promise<void> {
  // Apply schema before anything touches the DB (dev convenience; in prod run
  // `npm run db:migrate` as a deploy step).
  if (!IDP_CONFIG.isProd) {
    await runMigrations();
  }

  // Platform settings first: token lifetimes, lockout and the password rules read them. Never throws (defaults apply if the table is unreadable).
  setAppIdsProvider(() => APP_REGISTRY.map((a) => a.rp));
  await loadSettings();
  startSettingsRefresh();

  if (IDP_CONFIG.licenseEnforcementInvalid) {
    logger.warn({ value: process.env.LICENSE_ENFORCEMENT }, '[idp:license] LICENSE_ENFORCEMENT is not enforce, warn or off; using the default (enforce)');
  } else if (IDP_CONFIG.licenseEnforcement !== 'enforce') {
    logger.warn({ mode: IDP_CONFIG.licenseEnforcement }, '[idp:license] LICENSE_ENFORCEMENT is not "enforce": SSO’s own licence will not make it read-only');
  }
  // Per-application entitlement (docs/operations/PLATFORM-LICENSING.md section 9). Each of these is a way a production SSO ends up serving without a licence.
  if (IDP_CONFIG.isProd && !IDP_CONFIG.licenseRequired) {
    logger.error({ explicit: IDP_CONFIG.licenseRequiredExplicit }, '[idp:license:ALERT] LICENSE_REQUIRED is false in a production process: SSO and the systems behind it can be used without a licence');
  }
  if (IDP_CONFIG.licenseRequired && IDP_CONFIG.licenseEnforcement !== 'enforce') {
    logger.error({ mode: IDP_CONFIG.licenseEnforcement }, '[idp:license:ALERT] LICENSE_REQUIRED is true but LICENSE_ENFORCEMENT is not "enforce": the licence requirement is not being applied');
  }
  if (IDP_CONFIG.licenseSigningKeyFile && !fs.existsSync(IDP_CONFIG.licenseSigningKeyFile)) {
    logger.error({ file: path.basename(IDP_CONFIG.licenseSigningKeyFile) }, '[idp:license:ALERT] LICENSE_SIGNING_KEY_FILE does not exist: licence tokens cannot be signed, systems keep their last token');
  }

  const provider = await buildProvider();
  // Follow the signing-key table (another process rotating, or a retired key's overlap ending) without a restart.
  startSigningKeyRefresh(provider, await loadSigningJwks());

  const app = express();
  app.set('trust proxy', IDP_CONFIG.trustProxyHops);
  app.use(edgeClientIp); // the browser's real address from the edge header (see http/client-ip.ts)

  // Platform-wide request tracing and baseline browser/API hardening. OIDC's
  // own response handling remains untouched; these headers are additive.
  // Only accept an inbound correlation id that actually looks like one (the
  // typical UUID/request-id charset) — this value is later relayed verbatim
  // as a header on SSO's internal call to GMS (bridge/gms.ts's gmsRequest()),
  // so an unsanitized client-supplied value would let a crafted header inject
  // arbitrary content into GMS's logs (log forging). A length check alone
  // isn't enough; anything outside the safe charset is discarded in favor of
  // a freshly generated id rather than rejecting the request outright.
  const CORRELATION_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
  app.use((req, res, next) => {
    const incoming = req.header('x-correlation-id') || req.header('x-request-id');
    const requestId = incoming && CORRELATION_ID_PATTERN.test(incoming) ? incoming : crypto.randomUUID();
    res.locals.requestId = requestId;
    res.setHeader('x-request-id', requestId);
    res.setHeader('x-correlation-id', requestId);
    next();
  });

  // Request counts and latency for the Prometheus endpoint (ops/httpStats.ts).
  app.use(httpStatsMiddleware);

  // SSO's own licence: read-only once it has expired and its grace period is over (licenses/guard.ts; no licence row, no effect).
  app.use(licenseReadOnlyGuard());

  // Read-only containment while an incident lock is in force (ops/incidentGuard.ts; INCIDENT_LOCK_FILE unset and no in-process lock: no effect).
  app.use(incidentReadOnlyGuard());

  // Canonical-host guard: deliberately NOT here.
  //
  // A backend-level version of this guard was tried and reverted the same
  // session it was added (2026-09-21) — it caused a live redirect loop. The
  // frontend (Next.js, SSO/frontend/proxy.ts) reverse-proxies EVERY browser-
  // facing path (`/authorize`, `/interaction`, `/portal`, ...) to this
  // backend server-side (see next.config.ts's `rewrites().fallback`, and
  // this app's own binding: only 127.0.0.1, never reachable directly by a
  // real browser — checklist C5). That proxy hop's own X-Forwarded-Host is
  // the FRONTEND's host (e.g. 127.0.0.1:9301), not the original browser's —
  // confirmed live via this guard's own log line, `fromHost: "127.0.0.1:9301"`
  // on requests that had correctly arrived via https://localhost:8090 — so a
  // host check here cannot distinguish "browser really is on the wrong host"
  // from "the frontend's own same-origin proxy, working exactly as designed"
  // and redirected EVERY request in an infinite loop (backend → frontend →
  // backend → ...). The frontend-level guard is both necessary and
  // sufficient: it is the only hop a real browser ever reaches directly, and
  // it already stops a stray 127.0.0.1 hit before a single request reaches
  // this process. See SSO/frontend/proxy.ts for the guard itself.

  // Serve-under-a-subpath fix. This service's routers emit ROOT-relative
  // locations (29 `res.redirect('/portal...')` / `'/interaction/...'` call
  // sites) because SSO was originally written to sit at a domain root. When
  // it's served at https://portal.examplecorp.com/sso those send the browser to
  // /portal — which Apache has no rule for, so it 404s from the docroot.
  //
  // Patches the raw http.ServerResponse PROTOTYPE, not just this app's res
  // instances, because oidc-provider is Koa-based internally: provider.
  // callback() adapts a Koa context onto this same raw response object, and
  // Koa's ctx.redirect()/ctx.set('Location', ...) call
  // res.setHeader('Location', ...) DIRECTLY — never Express's res.redirect
  // method. A res.redirect-only patch (what this used to be) missed
  // oidc-provider's own internal redirects entirely, e.g. the "resume the
  // authorization request" hop issued by provider.interactionFinished()
  // after a successful login, which came back as a bare /authorize/{uid}
  // with no /sso prefix — a 404 at Apache.
  //
  // A per-request INSTANCE override (`res.setHeader = ...`, what this used
  // to be) is not enough either — confirmed in prod (2026-08) via the
  // [idp:redirect-fix] diagnostic logs never firing for oidc-provider's own
  // `_interaction`/`_interaction_resume` cookies at all. Root cause: those
  // cookies are written through the `cookies` npm package (used internally
  // by Koa/oidc-provider's ctx.cookies), and that package's `set()`
  // deliberately does `res.set ? http.OutgoingMessage.prototype.setHeader :
  // res.setHeader` before writing Set-Cookie — i.e. on an Express response
  // (which always has `res.set`) it grabs the RAW PROTOTYPE method to
  // bypass exactly this kind of instance-level monkeypatch. That left the
  // resume cookie's Path stuck at the unprefixed `/authorize/{uid}` (see the
  // mountPath note below) while the matching Location header — set via a
  // plain res.setHeader call, which the cookies package does NOT route
  // through — correctly became `/sso/authorize/{uid}`. The browser then
  // never sends the Path-mismatched cookie back on the follow-up request,
  // and oidc-provider's resume.js throws exactly "authorization request has
  // expired" when it finds the cookie missing. Patching the prototype
  // method itself closes this: the cookies package still calls the same
  // (now-patched) function via `.call(res, ...)`, it just can't skip past it
  // anymore.
  //
  // Scoped via a per-request marker (set below) rather than applying to
  // every response in the process, because this same process also runs the
  // gateway's own Express app (gateway/server.ts, port 4200) proxying GMS —
  // whose Location/Set-Cookie headers must NOT get a /sso prefix.
  if (IDP_CONFIG.publicBasePath) {
    const base = IDP_CONFIG.publicBasePath;
    // oidc-provider's post-login "resume authorization" redirect is NOT
    // root-relative — it's an ABSOLUTE url built from just the issuer's
    // ORIGIN plus routes.authorization (oidc-provider's urlFor() derives its
    // mountPath from req.originalUrl/req.baseUrl, both empty here since
    // Apache strips /sso before the request ever reaches this process), e.g.
    // "https://portal.examplecorp.com/authorize/{uid}", silently dropping the
    // issuer's own /sso path entirely. Handle both shapes: a root-relative
    // path, or an absolute URL on our OWN origin whose pathname is missing
    // the prefix.
    const ownOrigin = new URL(IDP_CONFIG.issuer).origin;

    /**
     * Top-level path segments THIS service owns. Everything else on the same
     * origin belongs to a SIBLING system behind the shared Apache vhost
     * (/gms, /dms, /Identity, /strapi, ...).
     *
     * This allowlist is load-bearing, not defensive tidiness. Every relying
     * party's redirect_uri is an absolute URL on this very origin —
     * https://portal.examplecorp.com/dms/auth/callback, .../gms/login — and so
     * is the GMS bridge's own handoff hop (bridge/router.ts's
     * `${gateway.publicUrl}/__sso`, i.e. .../gms/__sso). An origin-only check
     * rewrote all of those to /sso/dms/..., /sso/gms/... — paths Apache has no
     * rule for — so login *into* SSO succeeded and then every downstream app
     * 404'd on the final hop back. Only prefix paths that are actually ours.
     */
    const OWN_PATH_SEGMENTS = new Set([
      'authorize', 'token', 'me', 'jwks', 'session', '.well-known',
      'interaction', 'portal', 'admin', 'bridge', 'api', 'health',
      'introspection', 'revocation', 'device',
    ]);
    // Strip any query/fragment before reading the first segment: root-relative
    // Location values arrive as a raw target, not a parsed pathname, so a
    // single-segment redirect like "/portal?x=1" would otherwise be read as the
    // segment "portal?x=1" and fail to match.
    const ownsPath = (pathname: string): boolean =>
      OWN_PATH_SEGMENTS.has((pathname.split(/[?#]/)[0] ?? '').split('/')[1] ?? '');

    const prefixPath = (p: string): string =>
      p === base || p.startsWith(`${base}/`) ? p : `${base}${p}`;

    /** Location-header rewrite — prefixes ONLY this service's own paths. */
    const prefixed = (url: string): string => {
      if (url.startsWith('/') && !url.startsWith('//')) {
        return ownsPath(url) ? prefixPath(url) : url;
      }
      try {
        const u = new URL(url);
        if (u.origin !== ownOrigin) return url;
        if (u.pathname === base || u.pathname.startsWith(`${base}/`)) return url;
        if (!ownsPath(u.pathname)) return url;
        u.pathname = `${base}${u.pathname}`;
        return u.toString();
      } catch {
        // Not a parseable absolute URL — leave it alone.
      }
      return url;
    };

    // A cookie's Path attribute rewrite. Deliberately NOT allowlisted the way
    // Location is: every cookie this backend sets is its own and is only ever
    // read back by this backend, so all root-relative paths get the prefix —
    // including a bare "/" (the idp_portal session cookie), which must become
    // "/sso/" so it is still sent on /sso/portal and /sso/admin.
    const prefixCookiePath = (cookieStr: string): string =>
      cookieStr.replace(/(;\s*Path=)([^;]+)/i, (_m, p1: string, p2: string) => {
        const p = p2.trim();
        if (!p.startsWith('/') || p.startsWith('//')) return `${p1}${p}`;
        return `${p1}${prefixPath(p)}`;
      });

    const REWRITE_FLAG = Symbol('sso-prefix-rewrite');
    app.use((_req, res, next) => {
      (res as unknown as Record<symbol, boolean>)[REWRITE_FLAG] = true;
      next();
    });

    const originalSetHeader = http.OutgoingMessage.prototype.setHeader;
    http.OutgoingMessage.prototype.setHeader = function patchedSetHeader(
      this: InstanceType<typeof http.ServerResponse>,
      name: string,
      value: number | string | readonly string[],
    ) {
      if (!(this as unknown as Record<symbol, boolean>)[REWRITE_FLAG]) {
        return originalSetHeader.call(this, name, value);
      }
      const reqPath = (this as unknown as { req?: { originalUrl?: string } }).req?.originalUrl;
      if (typeof name === 'string' && name.toLowerCase() === 'location' && typeof value === 'string') {
        const out = prefixed(value);
        // debug, not info: a Location header on a login/logout redirect carries a
        // raw authorization code, state, and (on some hops) an id_token JWT whose
        // claims include email/name/role — same "must not sit in the production
        // log by default" reasoning as the Set-Cookie case just below.
        logger.debug({ path: reqPath, via: 'setHeader', original: value, rewritten: out }, '[idp:redirect-fix] Location seen');
        return originalSetHeader.call(this, name, out);
      }
      if (typeof name === 'string' && name.toLowerCase() === 'set-cookie') {
        const rewrite = (v: string) => prefixCookiePath(v);
        const out = Array.isArray(value) ? value.map(rewrite) : rewrite(value as string);
        // debug, not info: these lines carry raw cookie VALUES (CSRF tokens,
        // session keys). Useful while diagnosing the subpath cookie-Path bug,
        // but they must not sit in the production log by default — raise
        // LOG_LEVEL to debug to turn them back on.
        logger.debug({ path: reqPath, via: 'setHeader', original: value, rewritten: out }, '[idp:redirect-fix] Set-Cookie seen');
        return originalSetHeader.call(this, name, out as string | readonly string[]);
      }
      return originalSetHeader.call(this, name, value);
    } as typeof http.OutgoingMessage.prototype.setHeader;

    // Belt-and-suspenders: the setHeader patch alone did NOT fix the
    // oidc-provider post-login "resume" redirect in practice (still landed
    // on a bare /authorize/{uid}), so this also covers the case where
    // Location is baked directly into a writeHead(status, headersObject)
    // call instead of a separate setHeader call. writeHead has three
    // overloads — (status), (status, headers), (status, reason, headers).
    const originalWriteHead = http.ServerResponse.prototype.writeHead;
    http.ServerResponse.prototype.writeHead = function patchedWriteHead(
      this: InstanceType<typeof http.ServerResponse>,
      ...args: unknown[]
    ) {
      if (!(this as unknown as Record<symbol, boolean>)[REWRITE_FLAG]) {
        return (originalWriteHead as (...a: unknown[]) => typeof this).apply(this, args);
      }
      const reqPath = (this as unknown as { req?: { originalUrl?: string } }).req?.originalUrl;
      const headersArg = typeof args[1] === 'object' ? args[1] : args[2];
      if (headersArg && typeof headersArg === 'object') {
        for (const key of Object.keys(headersArg as Record<string, unknown>)) {
          if (key.toLowerCase() !== 'location') continue;
          const val = (headersArg as Record<string, unknown>)[key];
          if (typeof val === 'string') {
            const out = prefixed(val);
            // debug, not info — same reasoning as the setHeader Location case
            // above: this carries raw authorization codes/state/id_token JWTs.
            logger.debug({ path: reqPath, via: 'writeHead', original: val, rewritten: out }, '[idp:redirect-fix] Location seen');
            (headersArg as Record<string, unknown>)[key] = out;
          }
        }
      }
      return (originalWriteHead as (...a: unknown[]) => typeof this).apply(this, args);
    } as typeof http.ServerResponse.prototype.writeHead;
  }

  /**
   * Security headers (Directive §6.9).
   *
   * P2-8: CSP was off entirely, justified by "oidc-provider renders some of its
   * own HTML ... hasn't been page-by-page audited". That audit is now written down
   * in http/csp.ts, which enumerates every HTML response this process can produce
   * (there are two, one of which has a single inline script) and applies a strict
   * nonce-based policy. helmet's own contentSecurityPolicy stays disabled because
   * cspMiddleware sets the header itself — helmet has no per-request nonce hook.
   */
  app.use(cspMiddleware);
  app.use(helmet({
    contentSecurityPolicy: false,
    hsts: IDP_CONFIG.isProd ? undefined : false,
    frameguard: { action: 'deny' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  }));

  // Rate limiting (Directive §7.5) — SSO previously had none at all, unlike
  // DMS/GMS. Store is Redis-backed when REDIS_URL is configured, in-memory
  // otherwise (SSO has no Redis dependency by default; this was the
  // documented "revisit if SSO ever runs more than one process" item — see
  // infrastructure/rateLimitStore.ts). Scoped to the actual credential-entry
  // surfaces: the login/MFA/password-change form submissions and the OIDC
  // token endpoint, not a blanket global limiter that could throttle
  // legitimate SSO-wide traffic without first tuning a safe ceiling.
  // Credential attempts (POST) are limited tightly. Page loads (GET) used to share that bucket, so ordinary navigation
  // ate the allowance meant for guesses; they get their own, looser one.
  const authLimiter = createLimiter('auth', { windowMs: 60_000, limit: 20, skip: (req) => req.method === 'GET' });
  const pageLimiter = createLimiter('page', { windowMs: 60_000, limit: 120 });
  // Starting a sign-in writes a web-session row with no credentials needed; cap how fast one address can create them.
  const sessionStartLimiter = createLimiter('session-start', { windowMs: 60_000, limit: 30 });
  // Two buckets (infrastructure/tokenLimiter.ts): real client addresses strictly, the platform's own backends against a high shared ceiling.
  const tokenLimiter = createTokenLimiter(IDP_CONFIG.tokenRateLimit);

  // When the 7301 frontend asks for a view model (X-SSO-UI: 1), res.render
  // returns JSON instead of HTML so EJS can run in the frontend process.
  app.use(viewModelMiddleware);

  // Versioned application API. OIDC discovery, authorization, token and JWKS
  // endpoints intentionally remain at their protocol-defined paths.
  // A coarse per-address ceiling (20 requests a second) so an unauthenticated flood of the cheap endpoints (session check, branding)
  // cannot become database load; health probes are exempt. Generous on purpose: a whole office can sit behind one address.
  const apiLimiter = createLimiter('api', { windowMs: 60_000, limit: 1200, skip: (req) => req.path.startsWith('/health') });
  app.use('/api/v1', apiLimiter, express.json({ limit: '1mb' }), apiV1Router(provider));

  // OpenAPI docs for SSO's own custom API surface (Directive §6.11, §7.2) -
  // matches GMS's own /api-docs + /api-docs.json pattern. Enabled by default
  // outside production; requires an explicit opt-in env var in production,
  // same posture as GMS's ENABLE_API_DOCS.
  const apiDocsEnabled = !IDP_CONFIG.isProd || process.env.ENABLE_API_DOCS === 'true';
  if (apiDocsEnabled) {
    app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(openApiSpec, {
      customSiteTitle: 'SSO Platform API Docs',
    }));
    app.get('/api-docs.json', (_req, res) => {
      res.setHeader('Content-Type', 'application/json');
      res.send(openApiSpec);
    });
  }

  // ── Health / operability ──────────────────────────────────────────────────
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', issuer: IDP_CONFIG.issuer, gmsBridge: IDP_CONFIG.gms.enabled });
  });

  // Readiness: the database and the signing keys must work (503 otherwise); everything else around SSO (Redis, DMS, GMS, a pending
  // migration) only DEGRADES it and still answers 200, so a monitor or load balancer keeps sending traffic. See ops/readiness.ts.
  // The body is state words only: a raw error names the host, database and role, and this endpoint takes no authentication.
  app.get('/health/ready', async (_req, res) => {
    try {
      const readiness = await collectReadiness();
      res.set('cache-control', 'no-store').status(httpStatusFor(readiness)).json(publicView(readiness));
    } catch (err) {
      logger.error({ err }, '[idp:health] readiness probe failed');
      res.status(503).json({ status: 'not_ready', db: 'unreachable' });
    }
  });

  /**
   * Operational counters (JSON; totals only — no user data), but NOT public:
   * see ops/metrics.ts for what these numbers tell an attacker and who is
   * allowed to read them (P1-20).
   *
   * This is a thin alias over the same collector /api/v1/metrics uses. It used to
   * be a second copy of the SQL, and the two copies had already drifted — the
   * versioned one was still leaking raw Postgres errors after this one stopped.
   */
  app.get('/metrics', async (req, res) => {
    if (!(await metricsAccessAllowed(req))) {
      res.status(401).json({ error: 'authentication required' });
      return;
    }
    try {
      res.set('cache-control', 'no-store');
      if (wantsPrometheus(req)) {
        res.type(PROMETHEUS_CONTENT_TYPE).send(await collectPrometheus());
        return;
      }
      res.json(await collectPlatformMetrics());
    } catch (err) {
      logger.error({ err }, '[idp:metrics] query failed');
      res.status(503).json({ error: 'metrics unavailable' });
    }
  });

  // Root → the SSO portal (friendly landing instead of oidc-provider's 404).
  app.get('/', (_req, res) => res.redirect('/portal'));

  // ── Our routes (scoped body parsers so oidc-provider gets raw bodies) ──────
  app.use('/portal/login', sessionStartLimiter);
  app.use('/portal', portalRouter());
  app.use('/interaction', pageLimiter, authLimiter, express.urlencoded({ extended: false }), interactionRouter(provider));
  app.use('/bridge/gms/start', sessionStartLimiter);
  app.use('/bridge', gmsBridgeRouter());
  app.use('/token', tokenLimiter);
  // Inbound: GMS calling into SSO to manage per-user role grants (directive §6.3).
  // Versioned mount is the standard path (matches GMS's own /api/v1/internal/sso
  // convention, per directive §5); the unversioned mount is kept live alongside it
  // as the backward-compatible prior version during the migration window, not as
  // an oversight — remove once no caller depends on it (PLATFORM-GAP-010).
  // Rate limiting and the source-address allowlist for these two mounts live
  // inside gmsRoleGrantsRouter() itself (admin/gms-role-grants.routes.ts), so
  // both mounts get them without a second, divergent copy here.
  app.use('/api/v1/internal/gms', express.json({ limit: '256kb' }), gmsRoleGrantsRouter());
  app.use('/internal/gms', express.json({ limit: '256kb' }), gmsRoleGrantsRouter());

  // Teach oidc-provider's OWN internal ctx.oidc.urlFor() about the /sso
  // mount point. oidc_context.js derives urlFor's mountPath by (in order):
  //   1. req.originalUrl vs. the koa-internal request.url (always empty here
  //      -- Apache strips /sso before the request ever reaches this process,
  //      so originalUrl never contains it)
  //   2. ctx.mountPath (koa-mount convention -- not applicable, this is Express)
  //   3. req.baseUrl (Express convention for `app.use('/prefix', subApp)`)
  // We can't literally do `app.use('/sso', provider.callback())` -- Apache
  // already stripped /sso, so Express would never match that prefix against
  // the incoming (already-unprefixed) path and every oidc-provider route
  // would 404. Setting req.baseUrl directly hits fallback #3 without
  // requiring Express to have actually consumed a /sso path segment.
  //
  // WHY THIS MATTERS BEYOND THE ALREADY-FIXED interaction-resume REDIRECT:
  // urlFor() backs EVERY endpoint URL oidc-provider emits, including ones
  // that live in a response BODY rather than a Location/Set-Cookie header --
  // which the prefixed()/prefixCookiePath() patch below can never reach, no
  // matter how it's extended, since it only rewrites headers. Confirmed live
  // (2026-08-02) both were wrong before this fix:
  //   - GET /.well-known/openid-configuration: every endpoint except `issuer`
  //     (authorization_endpoint, token_endpoint, jwks_uri, end_session_endpoint,
  //     revocation_endpoint, introspection_endpoint, userinfo_endpoint) pointed
  //     at the bare domain root instead of /sso/... -- spec-non-compliant, and
  //     would break any future OIDC client that does real discovery instead of
  //     hardcoding endpoint URLs (DMS/GMS/MRS all hardcode theirs today, which
  //     is the only reason this hasn't broken a real login).
  //   - RP-initiated logout's confirmation page (oidc/provider.ts's
  //     logoutSource): the auto-submitted <form action="..."> is built from
  //     `ctx.oidc.urlFor('end_session_confirm')` and baked straight into the
  //     HTML body. It posted to bare /session/end/confirm, which Apache has
  //     no rule for -- every sign-out 404'd on Apache's own docroot (not even
  //     Next.js's styled 404) right after the portal's "Sign out" button.
  // This single middleware fixes both, and any other urlFor()-based body
  // content we haven't hit yet, instead of patching each one individually.
  if (IDP_CONFIG.publicBasePath) {
    app.use((req, _res, next) => {
      (req as unknown as { baseUrl: string }).baseUrl = IDP_CONFIG.publicBasePath;
      next();
    });
  }

  // Last stop for an error thrown by any route above (typed answers; see http/api-errors.ts).
  app.use(lastStopErrorHandler());

  // ── Everything else → oidc-provider (auth, token, jwks, userinfo, discovery)
  app.use(provider.callback());

  // Loopback-only by default — see IDP_CONFIG.host and DEPLOYMENT-GUIDE.md C5.
  if (IDP_CONFIG.isProd && IDP_CONFIG.host === '0.0.0.0') {
    logger.error(
      { host: IDP_CONFIG.host, port: IDP_CONFIG.port },
      '[idp:ALERT] HOST is 0.0.0.0 in production — this exposes the IdP directly on every network interface, bypassing the Apache edge and TLS. DEPLOYMENT-GUIDE.md C5 requires loopback-only. Unset HOST unless this is a deliberate multi-host topology.',
    );
  }
  const server = app.listen(IDP_CONFIG.port, IDP_CONFIG.host, () => {
    logger.info(
      { issuer: IDP_CONFIG.issuer, gmsBridge: IDP_CONFIG.gms.enabled, host: IDP_CONFIG.host, port: IDP_CONFIG.port },
      'Example Corp Identity Provider listening',
    );
  });

  // Same-origin gateway for the GMS SPA (separate port, shared process/memory).
  const gatewayServer = IDP_CONFIG.gms.enabled ? startGateway() : null;

  // Reachability of DMS and GMS for the readiness report (cached; never on a request path).
  startPeerProbes();

  // P1-4: refuse to start if the configured TOTP key cannot round-trip its own
  // output. Cheap, and it turns one class of MFA-wide outage into a boot failure.
  assertTotpEncryptionUsable();

  startPurgeJob();
  startAdResyncJob();
  startNotificationJob();
  startAuditChainJob();
  startIncidentResponse();
  if (IDP_CONFIG.incidentResponse !== 'off') startPrivilegeWatchJob();

  // Let in-flight /token and /interaction requests finish instead of a hard kill on every rolling deploy. Both listeners close
  // (the gateway used to be left open); idle keep-alive sockets are dropped at once and anything still running after 8 s is cut,
  // so the process is gone inside the 10 s hard limit rather than hanging on a browser's open connection.
  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, '[idp] shutting down');
    stopPeerProbes();
    stopSettingsRefresh();
    stopSigningKeyRefresh();
    const closing = [server, gatewayServer].filter((s): s is http.Server => s !== null).map(
      (s) => new Promise<void>((resolve) => { s.close(() => resolve()); s.closeIdleConnections(); }),
    );
    setTimeout(() => { server.closeAllConnections(); gatewayServer?.closeAllConnections(); }, 8_000).unref();
    void Promise.all(closing).then(() => pool.end().finally(() => process.exit(0)));
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  /**
   * P2-9 item 5: log and EXIT, rather than log and continue.
   *
   * This handler used to swallow the condition, overriding Node's own default of
   * terminating the process. For an identity provider that is the wrong trade: an
   * unhandled rejection means some invariant has already failed, and an IdP that
   * keeps issuing tokens from an unknown internal state is strictly worse than one
   * that dies and is restarted. Exiting non-zero is also what makes PM2/systemd
   * restart it at all — with the old handler a wedged process stayed "up" forever.
   */
  process.on('unhandledRejection', (err) => {
    logger.error({ err }, '[idp:FATAL] unhandled rejection — exiting so the supervisor restarts a clean process');
    // Give pino a tick to flush before the process disappears.
    setTimeout(() => process.exit(1), 100).unref();
  });

  process.on('uncaughtException', (err) => {
    logger.error({ err }, '[idp:FATAL] uncaught exception — exiting so the supervisor restarts a clean process');
    setTimeout(() => process.exit(1), 100).unref();
  });
}

main().catch((err) => {
  logger.error({ err }, '[idp] fatal startup error');
  process.exit(1);
});
