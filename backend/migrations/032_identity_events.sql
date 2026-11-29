-- Identity event feed (KUP book chapters 8 and 11, decision B4): the IdP tells the other systems what changed about people, through the pull feed
-- GET /api/v1/events (scope idp:events.read). The events are written by triggers, in the SAME transaction as the change, so an event exists if
-- and only if the change committed, for every code path that changes a person: the console, bulk actions, directory sync, a script, a SQL prompt.
--
-- Events (all `internal`: a person is named by their opaque `sub`, never by email or name, so a consumer needs no personal-data scope):
--   user.created              {sub, source, active}
--   user.disabled | enabled   {sub}
--   user.roles_changed        {sub, clientId}          per-person application roles changed (idp_client_user_roles)
--   app_roles.mapping_changed {clientId}               the directory-group -> role mapping of an application changed
--   session.revoked           {sub}                    written by the application code that ends a person's sessions
-- The platform administrator never appears here: no trigger writes an event for that account.
--
-- event_log is the same table as kup/sdk/migrations-template/001_event_log.sql (read it for why ids must appear in commit order: every writer takes
-- the one advisory lock below before taking an id, so commit order equals id order and a consumer that has read up to N has seen everything).

CREATE TABLE IF NOT EXISTS event_log (
  id             BIGSERIAL   PRIMARY KEY,
  event_id       UUID        NOT NULL UNIQUE,
  type           TEXT        NOT NULL CHECK (type ~ '^[a-z]+(_[a-z]+)*\.[a-z]+(_[a-z]+)*$'),
  subject        TEXT        NOT NULL CHECK (subject ~ '^[a-z]+(_[a-z]+)*/.+$' AND length(subject) <= 300),
  occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  version        INT         NOT NULL DEFAULT 1 CHECK (version >= 1),
  data_class     TEXT        NOT NULL CHECK (data_class IN ('internal', 'personal', 'confidential')),
  correlation_id TEXT        CHECK (correlation_id IS NULL OR length(correlation_id) <= 200),
  data           JSONB       NOT NULL CHECK (pg_column_size(data) <= 65536)
);
CREATE INDEX IF NOT EXISTS event_log_type_idx ON event_log (type, id);
CREATE INDEX IF NOT EXISTS event_log_occurred_idx ON event_log (occurred_at);

-- UUID version 7 (time-ordered) for event ids; PostgreSQL has no built-in one before version 18.
CREATE OR REPLACE FUNCTION idp_uuidv7() RETURNS uuid LANGUAGE sql VOLATILE AS $$
  SELECT encode(
    set_bit(set_bit(
      overlay(uuid_send(gen_random_uuid()) placing substring(int8send(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint) FROM 3) FROM 1 FOR 6),
      52, 1), 53, 1),
    'hex')::uuid
$$;

-- The one writer: takes the event-log lock, then inserts. Identical in effect to writeEvent in the SDK (same lock key).
CREATE OR REPLACE FUNCTION idp_emit_event(p_type text, p_subject text, p_data jsonb) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('kup:event_log')::bigint);
  INSERT INTO event_log (event_id, type, subject, data_class, data) VALUES (idp_uuidv7(), p_type, p_subject, 'internal', p_data);
END;
$$;

-- People: created, disabled, enabled.
CREATE OR REPLACE FUNCTION idp_users_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.is_platform_admin THEN RETURN NULL; END IF;
  IF TG_OP = 'INSERT' THEN
    PERFORM idp_emit_event('user.created', 'user/' || NEW.id, jsonb_build_object('sub', NEW.id, 'source', NEW.source, 'active', NEW.is_active));
  ELSIF OLD.is_active IS DISTINCT FROM NEW.is_active THEN
    PERFORM idp_emit_event(CASE WHEN NEW.is_active THEN 'user.enabled' ELSE 'user.disabled' END, 'user/' || NEW.id, jsonb_build_object('sub', NEW.id));
  END IF;
  RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS idp_users_events_t ON idp_users;
CREATE TRIGGER idp_users_events_t AFTER INSERT OR UPDATE OF is_active ON idp_users FOR EACH ROW EXECUTE FUNCTION idp_users_events();

-- Per-person application roles. Statement-level with transition tables: replacing a person's roles (a DELETE then INSERTs) is one event per
-- person and application per statement, not one per row.
CREATE OR REPLACE FUNCTION idp_user_roles_ins_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM idp_emit_event('user.roles_changed', 'user/' || u.id, jsonb_build_object('sub', u.id, 'clientId', n.client_id))
    FROM (SELECT DISTINCT email, client_id FROM new_rows) n JOIN idp_users u ON lower(u.email) = n.email WHERE NOT u.is_platform_admin;
  RETURN NULL;
END;
$$;
CREATE OR REPLACE FUNCTION idp_user_roles_del_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM idp_emit_event('user.roles_changed', 'user/' || u.id, jsonb_build_object('sub', u.id, 'clientId', o.client_id))
    FROM (SELECT DISTINCT email, client_id FROM old_rows) o JOIN idp_users u ON lower(u.email) = o.email WHERE NOT u.is_platform_admin;
  RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS idp_user_roles_ins_events_t ON idp_client_user_roles;
DROP TRIGGER IF EXISTS idp_user_roles_del_events_t ON idp_client_user_roles;
CREATE TRIGGER idp_user_roles_ins_events_t AFTER INSERT ON idp_client_user_roles REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION idp_user_roles_ins_events();
CREATE TRIGGER idp_user_roles_del_events_t AFTER DELETE ON idp_client_user_roles REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION idp_user_roles_del_events();

-- Group -> role mapping of an application (affects everyone in the group at their next sign-in).
CREATE OR REPLACE FUNCTION idp_group_roles_ins_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM idp_emit_event('app_roles.mapping_changed', 'client/' || c.client_id, jsonb_build_object('clientId', c.client_id)) FROM (SELECT DISTINCT client_id FROM new_rows) c;
  RETURN NULL;
END;
$$;
CREATE OR REPLACE FUNCTION idp_group_roles_del_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM idp_emit_event('app_roles.mapping_changed', 'client/' || c.client_id, jsonb_build_object('clientId', c.client_id)) FROM (SELECT DISTINCT client_id FROM old_rows) c;
  RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS idp_group_roles_ins_events_t ON idp_client_group_roles;
DROP TRIGGER IF EXISTS idp_group_roles_del_events_t ON idp_client_group_roles;
CREATE TRIGGER idp_group_roles_ins_events_t AFTER INSERT ON idp_client_group_roles REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION idp_group_roles_ins_events();
CREATE TRIGGER idp_group_roles_del_events_t AFTER DELETE ON idp_client_group_roles REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION idp_group_roles_del_events();
