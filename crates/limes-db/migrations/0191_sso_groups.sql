-- Rights given by the identity provider's groups claim. The mapping takes back only what it gave, so rights set by
-- hand (false) are never touched.
ALTER TABLE users ADD COLUMN global_admin_from_sso boolean NOT NULL DEFAULT false;
ALTER TABLE project_members ADD COLUMN from_sso boolean NOT NULL DEFAULT false;
