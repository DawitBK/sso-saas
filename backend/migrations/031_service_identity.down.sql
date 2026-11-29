DROP TABLE IF EXISTS idp_service_usage;
DROP TABLE IF EXISTS idp_service_grants_seen;
DROP TABLE IF EXISTS idp_service_grants;
DROP TABLE IF EXISTS idp_resource_scopes;
DROP TABLE IF EXISTS idp_resources;
-- Service clients are rows of idp_clients; take them out before the columns that describe them.
DELETE FROM idp_clients WHERE kind = 'service';
ALTER TABLE idp_clients DROP COLUMN IF EXISTS allowed_cidrs;
ALTER TABLE idp_clients DROP CONSTRAINT IF EXISTS idp_clients_kind_check;
ALTER TABLE idp_clients DROP COLUMN IF EXISTS kind;
