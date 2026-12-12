-- Removes the scope and, by the foreign key, any grant of it. A rollback script: no command runs it.
DELETE FROM idp_resource_scopes WHERE resource_id = 'urn:examplecorp:resource:kup-hub' AND scope = 'kup-hub:master-data.personal.read';
