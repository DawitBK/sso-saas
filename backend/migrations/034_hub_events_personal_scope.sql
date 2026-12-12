-- KUP event feed (kup/docs/standards/EVENT-CONTRACT.md, book chapter 7 section 7.2 and chapter 8): an event whose dataClass is not `internal`
-- (for example employee.changed naming `mobile` or `dateOfBirth`) is served by the producer's feed (the SDK's eventFeedRouter) only to a caller
-- whose token holds `<producer>:events.personal.read` IN ADDITION to `<producer>:events.read`. For the Hub the producer is `kup-hub`.
-- Migration 031 seeded `kup-hub:events.read` but not the personal scope (migration 033 closed the same gap for master data), so no service client
-- could ever be granted it. Add-only and idempotent; nothing is granted to anyone by this migration (a grant is an explicit act on a service client).
INSERT INTO idp_resource_scopes (resource_id, scope, description) VALUES
  ('urn:examplecorp:resource:kup-hub', 'kup-hub:events.personal.read', 'Read Hub events that carry personal data (needs kup-hub:events.read as well)')
ON CONFLICT (resource_id, scope) DO NOTHING;
