-- Per-client roles for any product client (KUP book section 7.9, decision B9).
--
-- idp_client_roles (catalog) and idp_client_user_roles (per-person grants) are already generic by client_id. What a new
-- system still lacked was the group route: "everyone in this directory group gets this role in that application".
-- This table is that mapping, one row per (client, group, role). The role must exist in the client's catalog.
--
-- Resolution for the app_roles claim: explicit per-user grants first; else the roles mapped from the person's groups;
-- else an empty list, which means "no role" (the application gives the lowest role or refuses, as it chooses).

CREATE TABLE IF NOT EXISTS idp_client_group_roles (
  client_id   TEXT NOT NULL,
  group_dn    TEXT NOT NULL CHECK (length(group_dn) BETWEEN 1 AND 512),
  role_name   TEXT NOT NULL,
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (client_id, group_dn, role_name),
  FOREIGN KEY (client_id, role_name) REFERENCES idp_client_roles (client_id, role_name) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idp_client_group_roles_group_idx
  ON idp_client_group_roles (client_id, group_dn);

