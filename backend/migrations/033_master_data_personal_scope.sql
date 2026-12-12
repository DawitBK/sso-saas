-- KUP master data (kup/docs/standards/MASTER-DATA.md, book 8.3 and chapter 7 section 7.2): the personal fields of an employee record (today `mobile`
-- and `dateOfBirth`) are served only to a caller whose token holds kup-hub:master-data.personal.read IN ADDITION to kup-hub:master-data.read.
-- Migration 031 seeded the read scope but not this one, so no service client could ever be granted it. Add-only; nothing is granted to anyone by this
-- migration (a grant is an explicit act on a service client).
INSERT INTO idp_resource_scopes (resource_id, scope, description) VALUES
  ('urn:examplecorp:resource:kup-hub', 'kup-hub:master-data.personal.read', 'Read the personal fields of master data (needs kup-hub:master-data.read as well)')
ON CONFLICT (resource_id, scope) DO NOTHING;
