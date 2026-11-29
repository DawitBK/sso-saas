/**
 * The limiter in front of POST /token must not turn the platform's own backends into one shared 60-a-minute bucket.
 *
 * Measured on the dev SSO: 90 code exchanges from loopback in one minute -> 60 answered, 30 refused 429. The callers of /token are the portal callback, the GMS
 * bridge and DMS, all from loopback, so everyone signing in shared that single bucket (about three exchanges per person). A real Express app with the real edge-address
 * middleware and the real limiter, driven over HTTP. Ceilings are small here (the production ones are 60 and 3000) so the test stays fast.
 */
import type { AddressInfo } from 'node:net';
import http from 'node:http';
import express from 'express';
import { createTokenLimiter } from '../src/infrastructure/tokenLimiter.js';
import { edgeClientIp, isInternalServiceCall } from '../src/http/client-ip.js';

let server: http.Server;
let base = '';

beforeAll(async () => {
  const app = express();
  app.use(edgeClientIp);
  app.post('/token', createTokenLimiter({ external: 5, internal: 50 }), (_req, res) => void res.status(200).json({ ok: true }));
  await new Promise<void>((r) => { server = app.listen(0, '127.0.0.1', () => r()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

const call = (edgeIp?: string) => fetch(`${base}/token`, { method: 'POST', headers: edgeIp ? { 'x-kg-client-ip': edgeIp } : {} }).then((r) => r.status);
const tally = (xs: number[]) => xs.reduce<Record<number, number>>((a, s) => ({ ...a, [s]: (a[s] ?? 0) + 1 }), {});

describe('POST /token limiter', () => {
  it('the platform\'s own backends (loopback, no edge header) are not held to the per-address ceiling', async () => {
    const out = await Promise.all(Array.from({ length: 40 }, () => call()));
    expect(tally(out)).toEqual({ 200: 40 }); // would have been {200: 5, 429: 35} under the old single bucket
  });

  it('a real client address (edge header) keeps the strict ceiling, per address', async () => {
    const a = await Promise.all(Array.from({ length: 9 }, () => call('203.0.113.10')));
    expect(tally(a)).toEqual({ 200: 5, 429: 4 });
    expect(await call('203.0.113.11')).toBe(200); // another address is untouched
  });

  it('the two buckets are independent: an exhausted external client does not starve the backends, and the reverse', async () => {
    await Promise.all(Array.from({ length: 10 }, () => call('203.0.113.12')));
    expect(await call('203.0.113.12')).toBe(429);
    expect(await call()).toBe(200);
  });

  it('the internal bucket is still a ceiling: a runaway loop is bounded', async () => {
    const out = await Promise.all(Array.from({ length: 80 }, () => call()));
    expect(out.filter((s) => s === 429).length).toBeGreaterThan(0);
  });
});

describe('isInternalServiceCall', () => {
  const req = (peer: string, header?: unknown) => ({ socket: { remoteAddress: peer }, headers: header === undefined ? {} : { 'x-kg-client-ip': header } });
  it('loopback peer without the edge header is internal', () => {
    expect(isInternalServiceCall(req('127.0.0.1'))).toBe(true);
    expect(isInternalServiceCall(req('::1'))).toBe(true);
    expect(isInternalServiceCall(req('::ffff:127.0.0.1'))).toBe(true);
  });
  it('the same call made through Apache on this machine (edge address is loopback) is internal too', () => {
    expect(isInternalServiceCall(req('127.0.0.1', '127.0.0.1'))).toBe(true);
    expect(isInternalServiceCall(req('127.0.0.1', '::1'))).toBe(true);
  });
  it('anything carrying a valid REMOTE edge address is external', () => {
    expect(isInternalServiceCall(req('127.0.0.1', '198.51.100.7'))).toBe(false);
    expect(isInternalServiceCall(req('127.0.0.1', ['198.51.100.7']))).toBe(false);
  });
  it('a non-loopback peer is never internal, whatever it sends', () => {
    expect(isInternalServiceCall(req('10.1.2.3'))).toBe(false);
    expect(isInternalServiceCall(req('10.1.2.3', '198.51.100.7'))).toBe(false);
  });
  it('a junk header value does not make a remote caller internal (the peer check comes first)', () => {
    expect(isInternalServiceCall(req('203.0.113.5', 'garbage'))).toBe(false);
  });
});
