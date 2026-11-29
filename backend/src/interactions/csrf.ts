/**
 * Double-submit CSRF for the login/consent forms. On render we set a random
 * value in a SameSite=Lax cookie AND embed it in a hidden field; on POST the two
 * must match. A cross-site forged POST can neither read nor set the cookie.
 */

import type { Request, Response } from 'express';
import crypto from 'node:crypto';
import { IDP_CONFIG } from '../config.js';
import { reuseOrIssueCsrf } from '../http/csrf-token.js';
import { cookieValuesFromHeader } from '../http/cookies.js';

const COOKIE = 'idp_csrf';

/** Issue a CSRF token, set the cookie, return the value for the template. */
export function issueCsrf(res: Response, isProd: boolean): string {
  // Reused while the browser already holds one (see http/csrf-token.ts): re-rendering must not invalidate the form already on screen.
  return reuseOrIssueCsrf(res, COOKIE, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProd,
    // Prefixed with publicBasePath (empty in dev): the browser only attaches a
    // cookie when the request path matches Path as a PREFIX. Under
    // https://portal.examplecorp.com/sso the login page is served at
    // /sso/interaction/{uid}, which does not start with a bare '/interaction' —
    // so the cookie was silently never sent back on submit, and every login
    // failed with "Session expired, please try again."
    path: `${IDP_CONFIG.publicBasePath}/interaction`,
  });
}

/** Validate the submitted token against the cookie. */
export function validateCsrf(req: Request): boolean {
  // The last value sent wins, as before; a malformed cookie anywhere in the header is ignored, never an error.
  const cookie = cookieValuesFromHeader(req.headers.cookie, COOKIE).pop();
  const submitted = (req.body?.csrf as string) ?? '';
  if (!cookie || !submitted || cookie.length !== submitted.length) return false;
  return crypto.timingSafeEqual(Buffer.from(cookie), Buffer.from(submitted));
}
