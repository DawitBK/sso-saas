/**
 * Service clients and the resources they call (KUP book chapter 7, sections 7.2 and 7.3).
 *
 * Both lists come from the environment as JSON and are EMPTY unless set, exactly like PRODUCT_CLIENTS_JSON: a deployment that sets nothing
 * registers nothing, every secret is explicit, a malformed list is a startup error, and the production safety check covers them.
 *
 *   PRODUCT_SERVICES_JSON  [{ "client_id": "svc-kup-hub", "client_secret": "<32+ characters>", "name": "KUP Hub (service)",
 *                             "allowed_cidrs": ["127.0.0.1/32"],
 *                             "grants": [{ "resource": "urn:examplecorp:resource:dms", "scopes": ["dms:documents.read"] }] }]
 *   PRODUCT_RESOURCES_JSON [{ "resource": "urn:examplecorp:resource:dcc", "name": "DCC", "ttl_seconds": 600,
 *                             "scopes": [{ "scope": "dcc:events.read", "description": "Read the DCC event feed" }] }]
 *
 * The built-in resources (idp, dms, gms, kup-hub, notify) and their scopes are in migration 031. A new system declares its own resource and
 * scopes through PRODUCT_RESOURCES_JSON, so adding one needs no IdP code. Everything is seeded ADD-ONLY: a grant removed in the console is not
 * put back at the next boot, and a resource or scope already in the database is never changed.
 */
import net from 'node:net';

export interface ServiceGrantSeed {
  resource: string;
  scopes: string[];
}

export interface ServiceClientSeed {
  client_id: string;
  client_secret: string;
  name: string;
  allowed_cidrs: string[];
  grants: ServiceGrantSeed[];
}

export interface ResourceSeed {
  resource: string;
  name: string;
  ttl_seconds: number;
  scopes: Array<{ scope: string; description: string }>;
}

export const SERVICE_ID_RE = /^svc-[a-z0-9]+(-[a-z0-9]+)*$/;
export const RESOURCE_RE = /^urn:examplecorp:resource:[a-z0-9-]+$/;
export const SCOPE_RE = /^[a-z0-9-]+:[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]+$/;
export const MIN_SERVICE_SECRET_LENGTH = 32;

function parseList(raw: string | undefined, variable: string): unknown[] {
  if (raw === undefined || raw.trim() === '') return [];
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error(`${variable} is not valid JSON`);
  }
  if (!Array.isArray(value)) throw new Error(`${variable} must be a JSON list`);
  return value;
}

const isText = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';
const asObject = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

// ---------------------------------------------------------------------------------------------------------------------
// Addresses

export interface Cidr {
  address: string;
  prefix: number;
  family: 'ipv4' | 'ipv6';
}

/** `10.1.2.0/24`, `127.0.0.1/32`, `::1/128`. A bare address is NOT accepted: say /32 or /128 on purpose. */
export function parseCidr(text: string): Cidr | null {
  const m = /^([^/]+)\/(\d{1,3})$/.exec(text.trim());
  if (!m) return null;
  const address = m[1]!;
  const prefix = Number(m[2]);
  const kind = net.isIP(address);
  if (kind === 4 && prefix >= 0 && prefix <= 32) return { address, prefix, family: 'ipv4' };
  if (kind === 6 && prefix >= 0 && prefix <= 128) return { address, prefix, family: 'ipv6' };
  return null;
}

/** True for a block that would allow (almost) everyone: /0, or anything shorter than /8 for IPv4 or /16 for IPv6. */
export function isOverBroad(cidr: Cidr): boolean {
  return cidr.family === 'ipv4' ? cidr.prefix < 8 : cidr.prefix < 16;
}

/** Whether `ip` (any common spelling, including ::ffff:a.b.c.d) is inside one of the blocks. A malformed address is never inside. */
export function ipInCidrs(ip: string, cidrs: readonly string[]): boolean {
  let address = ip.trim();
  if (/^::ffff:\d{1,3}(\.\d{1,3}){3}$/i.test(address)) address = address.slice(7);
  const kind = net.isIP(address);
  if (!kind) return false;
  const list = new net.BlockList();
  for (const text of cidrs) {
    const c = parseCidr(text);
    if (c) list.addSubnet(c.address, c.prefix, c.family);
  }
  return list.check(address, kind === 4 ? 'ipv4' : 'ipv6');
}

// ---------------------------------------------------------------------------------------------------------------------
// Parsers

export function parseServiceClients(raw: string | undefined): ServiceClientSeed[] {
  const seen = new Set<string>();
  return parseList(raw, 'PRODUCT_SERVICES_JSON').map((entry, i) => {
    const where = `PRODUCT_SERVICES_JSON[${i}]`;
    const c = asObject(entry);
    if (!isText(c.client_id) || !SERVICE_ID_RE.test(c.client_id) || c.client_id.length > 64) {
      throw new Error(`${where}: client_id must start with "svc-" followed by lower-case letters, digits and "-" (at most 64 characters)`);
    }
    if (seen.has(c.client_id)) throw new Error(`${where}: client_id "${c.client_id}" is listed twice`);
    seen.add(c.client_id);
    if (!isText(c.client_secret) || c.client_secret.length < MIN_SERVICE_SECRET_LENGTH) {
      throw new Error(`${where}: client_secret is required (at least ${MIN_SERVICE_SECRET_LENGTH} characters)`);
    }
    if (!isText(c.name)) throw new Error(`${where}: name is required`);

    const cidrs = c.allowed_cidrs === undefined ? [] : c.allowed_cidrs;
    if (!Array.isArray(cidrs) || cidrs.some((x) => !isText(x) || parseCidr(x) === null)) {
      throw new Error(`${where}: allowed_cidrs must be a list of blocks such as "10.1.2.0/24" or "127.0.0.1/32"`);
    }

    const grantsRaw = c.grants === undefined ? [] : c.grants;
    if (!Array.isArray(grantsRaw)) throw new Error(`${where}: grants must be a list of { resource, scopes }`);
    const grants = grantsRaw.map((g, j) => {
      const at = `${where}.grants[${j}]`;
      const o = asObject(g);
      if (!isText(o.resource) || !RESOURCE_RE.test(o.resource)) throw new Error(`${at}: resource must look like urn:examplecorp:resource:<system>`);
      if (!Array.isArray(o.scopes) || o.scopes.length === 0 || o.scopes.some((s) => !isText(s) || !SCOPE_RE.test(s))) {
        throw new Error(`${at}: scopes must be a non-empty list like "dms:documents.read"`);
      }
      const scopes = [...new Set(o.scopes as string[])];
      // A scope belongs to a resource: dms:… on …:dms. Catching the slip here is cheaper than a grant that can never match.
      const system = o.resource.slice('urn:examplecorp:resource:'.length);
      for (const s of scopes) {
        if (!s.startsWith(`${system}:`)) throw new Error(`${at}: scope "${s}" does not belong to resource "${o.resource}"`);
      }
      return { resource: o.resource, scopes };
    });

    return { client_id: c.client_id, client_secret: c.client_secret, name: c.name, allowed_cidrs: cidrs as string[], grants };
  });
}

export function parseResources(raw: string | undefined): ResourceSeed[] {
  const seen = new Set<string>();
  return parseList(raw, 'PRODUCT_RESOURCES_JSON').map((entry, i) => {
    const where = `PRODUCT_RESOURCES_JSON[${i}]`;
    const r = asObject(entry);
    if (!isText(r.resource) || !RESOURCE_RE.test(r.resource)) throw new Error(`${where}: resource must look like urn:examplecorp:resource:<system>`);
    if (seen.has(r.resource)) throw new Error(`${where}: resource "${r.resource}" is listed twice`);
    seen.add(r.resource);
    if (!isText(r.name) || r.name.length > 120) throw new Error(`${where}: name is required (at most 120 characters)`);
    const ttl = r.ttl_seconds === undefined ? 600 : r.ttl_seconds;
    if (typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 60 || ttl > 3600) throw new Error(`${where}: ttl_seconds must be a whole number from 60 to 3600`);
    const scopesRaw = r.scopes === undefined ? [] : r.scopes;
    if (!Array.isArray(scopesRaw)) throw new Error(`${where}: scopes must be a list of { scope, description }`);
    const system = r.resource.slice('urn:examplecorp:resource:'.length);
    const seenScopes = new Set<string>();
    const scopes = scopesRaw.map((s, j) => {
      const at = `${where}.scopes[${j}]`;
      const o = asObject(s);
      if (!isText(o.scope) || !SCOPE_RE.test(o.scope)) throw new Error(`${at}: scope must look like "${system}:<thing>.<action>"`);
      if (!o.scope.startsWith(`${system}:`)) throw new Error(`${at}: scope "${o.scope}" does not belong to resource "${r.resource}"`);
      if (seenScopes.has(o.scope)) throw new Error(`${at}: scope "${o.scope}" is listed twice`);
      seenScopes.add(o.scope);
      const description = o.description === undefined ? '' : o.description;
      if (typeof description !== 'string' || description.length > 300) throw new Error(`${at}: description must be text of at most 300 characters`);
      return { scope: o.scope, description };
    });
    return { resource: r.resource, name: r.name, ttl_seconds: ttl, scopes };
  });
}
