/**
 * The one place a `Cookie` request header is read.
 *
 * Every reader used to be its own copy of `decodeURIComponent(part)`, and `decodeURIComponent` THROWS on a malformed escape ("%", "%E0%A4%A", a
 * lone surrogate). A browser sends every cookie for the host on every request, so one bad value, even a cookie that belongs to another application
 * on the same host (this platform shares `portal.examplecorp.com` with GMS, DMS and the cafeteria system, and a developer's `localhost` with dozens of
 * apps), turned the portal, the console, the sign-in form and the owner screens into `500 ERR-INTERNAL` until the person cleared their cookies.
 *
 * A value that cannot be decoded is returned exactly as it was sent. It can never equal a session key or a CSRF token (those are hex), so it is
 * simply "not our cookie"; it must never be an error.
 */

/** Percent-decode `raw`; a malformed escape leaves the text as sent instead of throwing. */
export function safeDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/** Every `name=value` pair of a Cookie header, in the order sent, values decoded (never throws). */
export function parseCookiePairs(header: string | undefined): Array<[string, string]> {
  if (!header) return [];
  const out: Array<[string, string]> = [];
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const name = part.slice(0, i).trim();
    if (!name) continue;
    out.push([name, safeDecode(part.slice(i + 1).trim())]);
  }
  return out;
}

/** All values sent for `name`, in order. A browser can hold several same-name cookies at different paths, so callers try each. */
export function cookieValuesFromHeader(header: string | undefined, name: string): string[] {
  return parseCookiePairs(header)
    .filter(([n]) => n === name)
    .map(([, v]) => v);
}

/** All values sent for `name` on a request. */
export function cookieValues(req: { headers: { cookie?: string } }, name: string): string[] {
  return cookieValuesFromHeader(req.headers.cookie, name);
}

/** The first value sent for `name`, or undefined. */
export function firstCookie(req: { headers: { cookie?: string } }, name: string): string | undefined {
  return cookieValues(req, name)[0];
}
