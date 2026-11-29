-- Machine identity: systems that authenticate as themselves (KUP book chapter 7, decision B3).
--
-- A service client is a row in idp_clients with kind = 'service'. It holds no redirect addresses and only the client_credentials grant.
-- What it may do is a set of grants: (client, resource, scope). A resource is a system that verifies service tokens, named
-- urn:examplecorp:resource:<system>; a scope is <system>:<resource>.<action>. A token is for exactly one resource, is a signed JWT, and carries
-- only scopes the client was granted on that resource. Nothing here changes how people sign in.

ALTER TABLE idp_clients ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'app';
ALTER TABLE idp_clients DROP CONSTRAINT IF EXISTS idp_clients_kind_check;
ALTER TABLE idp_clients ADD CONSTRAINT idp_clients_kind_check CHECK (kind IN ('app', 'service'));

-- Where a service client may ask for tokens from (CIDR blocks). Empty = nowhere in production (the boot guard refuses that), anywhere in development.
ALTER TABLE idp_clients ADD COLUMN IF NOT EXISTS allowed_cidrs TEXT[] NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS idp_resources (
  resource_id              TEXT PRIMARY KEY CHECK (resource_id ~ '^urn:examplecorp:resource:[a-z0-9-]+$'),
  name                     TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  access_token_ttl_seconds INT  NOT NULL DEFAULT 600 CHECK (access_token_ttl_seconds BETWEEN 60 AND 3600),
  is_active                BOOLEAN NOT NULL DEFAULT TRUE,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS idp_resource_scopes (
  resource_id TEXT NOT NULL REFERENCES idp_resources (resource_id) ON DELETE CASCADE,
  scope       TEXT NOT NULL CHECK (scope ~ '^[a-z0-9-]+:[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]+$'),
  description TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (resource_id, scope)
);

CREATE TABLE IF NOT EXISTS idp_service_grants (
  client_id   TEXT NOT NULL REFERENCES idp_clients (client_id) ON DELETE CASCADE,
  resource_id TEXT NOT NULL,
  scope       TEXT NOT NULL,
  granted_by  TEXT NOT NULL DEFAULT '',
  granted_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (client_id, resource_id, scope),
  FOREIGN KEY (resource_id, scope) REFERENCES idp_resource_scopes (resource_id, scope) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idp_service_grants_client_idx ON idp_service_grants (client_id, resource_id);

-- Which grants the environment lists have ever offered. Seeding is add-only in the strict sense: a grant an administrator removed in the console
-- stays removed (it was offered once and is remembered here), while a NEW grant added to the environment list is still applied.
CREATE TABLE IF NOT EXISTS idp_service_grants_seen (
  client_id   TEXT NOT NULL REFERENCES idp_clients (client_id) ON DELETE CASCADE,
  resource_id TEXT NOT NULL,
  scope       TEXT NOT NULL,
  seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (client_id, resource_id, scope)
);

-- One row per service client: when it last obtained a token and how many it has obtained (the console's "is this client alive" column).
CREATE TABLE IF NOT EXISTS idp_service_usage (
  client_id     TEXT PRIMARY KEY REFERENCES idp_clients (client_id) ON DELETE CASCADE,
  last_token_at TIMESTAMPTZ,
  tokens_total  BIGINT NOT NULL DEFAULT 0
);

-- Built-in resources and scopes, add-only. The IdP and the Hub answer for 300 s (the most sensitive resources); the rest 600 s.
INSERT INTO idp_resources (resource_id, name, access_token_ttl_seconds) VALUES
  ('urn:examplecorp:resource:idp',     'Identity provider (internal directory and roles)', 300),
  ('urn:examplecorp:resource:dms',     'Document management', 600),
  ('urn:examplecorp:resource:gms',     'Gate and visitor management', 600),
  ('urn:examplecorp:resource:kup-hub', 'KUP Hub (ERP gateway)', 300),
  ('urn:examplecorp:resource:notify',  'Central notification system', 600)
ON CONFLICT (resource_id) DO NOTHING;

INSERT INTO idp_resource_scopes (resource_id, scope, description) VALUES
  ('urn:examplecorp:resource:idp',     'idp:client-roles.write',   'Grant and revoke application roles for people'),
  ('urn:examplecorp:resource:idp',     'idp:directory.read',       'Read the directory facts a system needs about a person'),
  ('urn:examplecorp:resource:idp',     'idp:directory.disable',    'Disable a person (offboarding)'),
  ('urn:examplecorp:resource:idp',     'idp:events.read',          'Read the identity event feed (user created, disabled, roles changed)'),
  ('urn:examplecorp:resource:idp',     'idp:events.personal.read', 'Read identity events that carry personal data (none today; reserved by the event contract)'),
  ('urn:examplecorp:resource:dms',     'dms:roles.resolve',        'Resolve directory groups to document-management roles'),
  ('urn:examplecorp:resource:dms',     'dms:documents.read',       'Read documents and their metadata'),
  ('urn:examplecorp:resource:dms',     'dms:documents.write',      'Create and update documents'),
  ('urn:examplecorp:resource:dms',     'dms:events.read',          'Read the document event feed'),
  ('urn:examplecorp:resource:gms',     'gms:sessions.mint',        'Start a gate-system session for a person'),
  ('urn:examplecorp:resource:gms',     'gms:sessions.revoke',      'End a gate-system session'),
  ('urn:examplecorp:resource:gms',     'gms:users.read',           'Read gate-system users'),
  ('urn:examplecorp:resource:gms',     'gms:visits.read',          'Read visits'),
  ('urn:examplecorp:resource:gms',     'gms:events.read',          'Read the visit event feed'),
  ('urn:examplecorp:resource:kup-hub', 'kup-hub:master-data.read', 'Read master data published by the Hub'),
  ('urn:examplecorp:resource:kup-hub', 'kup-hub:events.read',      'Read the Hub event feed'),
  ('urn:examplecorp:resource:kup-hub', 'kup-hub:erp.write',        'Ask the Hub to write to the ERP'),
  ('urn:examplecorp:resource:notify',  'notify:messages.send',     'Send a message through the notification system')
ON CONFLICT (resource_id, scope) DO NOTHING;
