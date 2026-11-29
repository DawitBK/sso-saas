/**
 * A real oidc-provider on a real HTTP port, for tests that must prove the actual token endpoint (not a mock of it).
 *
 * The test file mocks `../src/db/pool.js` to a scratch database (see tests/owner-verification.test.ts for the pattern), sets the
 * environment it needs, and then calls `startProvider()`, which imports the application modules dynamically so the environment is read
 * at that moment. Nothing here is mocked: the provider, its Postgres adapter, the signing keys, `findAccount`, the claims map and the
 * client lookup are the production code.
 *
 * `issueCode()` writes the artifacts the authorize endpoint would have written (a grant and a PKCE-bound authorization code) straight
 * through the provider's own models, so a test can then call the real `/token` endpoint with the real client secret. The login screens
 * are covered by their own tests; what these tests protect is what comes OUT of the token endpoint.
 */
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import { createRemoteJWKSet, decodeJwt, jwtVerify, type JWTPayload } from 'jose';
import type Provider from 'oidc-provider';

// Must be set before anything imports src/config.ts (the harness imports it only dynamically, inside startProvider/useScratchDatabase): the environment each
// test declares must beat the developer's local .env.development, which would otherwise overwrite it (see the note in src/config.ts).
process.env.IDP_TEST_ENV_WINS = 'true';

export interface Harness {
  provider: Provider;
  base: string;
  issuer: string;
  stop: () => Promise<void>;
  /** Issue an authorization code for `accountId` as `clientId` and exchange it at the real /token endpoint. */
  signIn(opts: { accountId: string; clientId: string; clientSecret: string; redirectUri: string; scope: string; extra?: Record<string, unknown> }): Promise<{
    status: number;
    body: Record<string, any>;
    idToken?: JWTPayload;
    idTokenHeader?: Record<string, unknown>;
  }>;
  /** Verify an id_token against the provider's own published keys. */
  verifyIdToken(idToken: string, audience: string): Promise<JWTPayload>;
}

export async function startProvider(opts: { interactions?: boolean; mount?: (app: express.Express) => void | Promise<void> } = {}): Promise<Harness> {
  const { buildProvider } = await import('../src/oidc/provider.js');
  const { IDP_CONFIG } = await import('../src/config.js');
  const provider = await buildProvider();
  provider.proxy = false;
  const app = express();
  if (opts.interactions) {
    // The real sign-in screens' router, exactly as main.ts mounts it (the view-model middleware turns each render into JSON).
    const { viewModelMiddleware } = await import('../src/http/view-model.js');
    const { interactionRouter } = await import('../src/interactions/router.js');
    app.use(viewModelMiddleware);
    app.use('/interaction', express.urlencoded({ extended: false }), interactionRouter(provider));
  }
  // Extra routes the test needs next to the provider (the directory and the event feed), mounted exactly as the application mounts them.
  if (opts.mount) await opts.mount(app);
  app.use(provider.callback());
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const issuer = IDP_CONFIG.issuer;

  const harness: Harness = {
    provider,
    base,
    issuer,
    stop: () => new Promise<void>((resolve) => server.close(() => resolve())),

    async signIn({ accountId, clientId, clientSecret, redirectUri, scope, extra }) {
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
      const grant = new provider.Grant({ accountId, clientId });
      grant.addOIDCScope(scope);
      const grantId = await grant.save();
      // The client is read through the same adapter the real endpoints use.
      const client = await provider.Client.find(clientId);
      if (!client) throw new Error(`harness: client ${clientId} is not served by the provider`);
      const code = new provider.AuthorizationCode({
        accountId,
        grantId,
        client,
        redirectUri,
        scope,
        codeChallenge: challenge,
        codeChallengeMethod: 'S256',
        authTime: Math.floor(Date.now() / 1000),
        gty: 'authorization_code',
        ...extra,
      });
      const codeValue = await code.save();
      const res = await fetch(`${base}/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: codeValue,
          redirect_uri: redirectUri,
          code_verifier: verifier,
          client_id: clientId,
          client_secret: clientSecret,
        }),
      });
      const body = (await res.json()) as Record<string, any>;
      const idToken = typeof body.id_token === 'string' ? decodeJwt(body.id_token) : undefined;
      const idTokenHeader =
        typeof body.id_token === 'string' ? (JSON.parse(Buffer.from(body.id_token.split('.')[0]!, 'base64url').toString('utf8')) as Record<string, unknown>) : undefined;
      return { status: res.status, body, idToken, idTokenHeader };
    },

    async verifyIdToken(idToken, audience) {
      const jwks = createRemoteJWKSet(new URL(`${base}/jwks`));
      const { payload } = await jwtVerify(idToken, jwks, { issuer, audience });
      return payload;
    },
  };
  return harness;
}

/**
 * Points the application at a throw-away database BEFORE any module that opens a pool is loaded: creates it, applies every migration,
 * and aims `IDP_CONFIG.databaseUrl` at it (db/pool.ts reads that value when it is first imported). Call this first, then `startProvider()`.
 * The development `idp` database is never touched. `drop()` removes the scratch database.
 */
export async function useScratchDatabase(name: string): Promise<{ url: string; drop: () => Promise<void> }> {
  const { IDP_CONFIG } = await import('../src/config.js');
  const { createScratchDb, dropScratchDb, scratchUrl } = await import('../tests/helpers/ownerHelpers.js');
  const devUrl = IDP_CONFIG.databaseUrl;
  await createScratchDb(devUrl, name);
  (IDP_CONFIG as { databaseUrl: string }).databaseUrl = scratchUrl(devUrl, name);
  return {
    url: IDP_CONFIG.databaseUrl,
    drop: async () => {
      const { pool } = await import('../src/db/pool.js');
      await pool.end().catch(() => undefined);
      await dropScratchDb(devUrl, name);
    },
  };
}

/** What a drive of the authorize flow ends in. */
export type Outcome =
  | { kind: 'code'; code: string; state: string | null }
  | { kind: 'view'; view: string; locals: Record<string, any>; status: number; uid: string }
  | { kind: 'error'; status: number; text: string };

/**
 * A browser, as far as the sign-in flow can tell: it keeps cookies, follows redirects by hand, and rewrites the issuer's address
 * (which is what the provider writes into Location headers) to the harness's real port. It never renders anything.
 */
export class Browser {
  private jar = new Map<string, string>();
  constructor(
    private readonly base: string,
    private readonly issuer: string,
    private readonly redirectUris: string[],
  ) {}

  clearCookies(): void {
    this.jar.clear();
  }

  private cookieHeader(): string {
    return [...this.jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  private store(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(';');
      const eq = pair!.indexOf('=');
      const name = pair!.slice(0, eq).trim();
      const value = pair!.slice(eq + 1).trim();
      if (value === '' || /;s*expires=thu, 01 jan 1970/i.test(line)) this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }

  private localise(location: string): string {
    if (location.startsWith(this.issuer)) return this.base + location.slice(this.issuer.length);
    if (location.startsWith('/')) return this.base + location;
    return location;
  }

  /** Request, then follow redirects until a code is issued, a screen is shown, or something fails. */
  async go(url: string, init: { method?: string; form?: Record<string, string> } = {}): Promise<Outcome> {
    let current = url.startsWith('http') ? url : this.base + url;
    let method = init.method ?? 'GET';
    let form = init.form;
    for (let hop = 0; hop < 20; hop++) {
      const res = await fetch(current, {
        method,
        redirect: 'manual',
        headers: {
          cookie: this.cookieHeader(),
          ...(form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
        },
        body: form ? new URLSearchParams(form) : undefined,
      });
      this.store(res);
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location') ?? '';
        const hit = this.redirectUris.find((u) => location.startsWith(u));
        if (hit) {
          const u = new URL(location);
          const err = u.searchParams.get('error');
          if (err) return { kind: 'error', status: res.status, text: `${err}: ${u.searchParams.get('error_description') ?? ''}` };
          return { kind: 'code', code: u.searchParams.get('code')!, state: u.searchParams.get('state') };
        }
        current = this.localise(location);
        method = 'GET';
        form = undefined;
        continue;
      }
      const text = await res.text();
      if (res.headers.get('content-type')?.includes('vnd.sso.view+json')) {
        const model = JSON.parse(text) as { view: string; locals: Record<string, any> };
        return { kind: 'view', view: model.view, locals: model.locals, status: res.status, uid: String(model.locals.uid ?? '') };
      }
      return { kind: 'error', status: res.status, text };
    }
    return { kind: 'error', status: 0, text: 'too many redirects' };
  }

  authorizeUrl(p: { clientId: string; redirectUri: string; scope: string; challenge: string; extra?: Record<string, string> }): string {
    const q = new URLSearchParams({
      client_id: p.clientId,
      redirect_uri: p.redirectUri,
      response_type: 'code',
      scope: p.scope,
      state: 'st-' + crypto.randomBytes(4).toString('hex'),
      code_challenge: p.challenge,
      code_challenge_method: 'S256',
      ...p.extra,
    });
    return `/authorize?${q.toString()}`;
  }

  /** Submit one of the sign-in screens' forms (csrf comes from the screen's own locals). */
  submit(uid: string, action: 'login' | 'totp' | 'password', fields: Record<string, string>, csrf: string): Promise<Outcome> {
    return this.go(`/interaction/${uid}/${action}`, { method: 'POST', form: { ...fields, csrf } });
  }
}
