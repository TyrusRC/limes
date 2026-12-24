-- The OpenID Connect provider set up in the web pages. There is at most one (id = 1); while its row exists it
-- replaces the LIMES_OIDC_* variables, enabled or not. The client secret is SecretBox ciphertext.
CREATE SEQUENCE oidc_provider_version;

CREATE TABLE oidc_providers (
    id                     smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    -- Changes on every save, so that a server notices; a sequence, so that removing and adding never repeats one.
    version                bigint      NOT NULL DEFAULT nextval('oidc_provider_version'),
    enabled                boolean     NOT NULL,
    display_name           text        NOT NULL CHECK (length(display_name) BETWEEN 1 AND 100),
    issuer_url             text        NOT NULL CHECK (length(issuer_url) BETWEEN 1 AND 500),
    client_id              text        NOT NULL CHECK (length(client_id) BETWEEN 1 AND 255),
    client_secret_sealed   text        CHECK (length(client_secret_sealed) <= 4000),
    redirect_url           text        NOT NULL CHECK (length(redirect_url) BETWEEN 1 AND 500),
    scopes                 text        NOT NULL DEFAULT '' CHECK (length(scopes) <= 1000),
    email_claim            text        NOT NULL DEFAULT '' CHECK (length(email_claim) <= 200),
    name_claim             text        NOT NULL DEFAULT '' CHECK (length(name_claim) <= 200),
    groups_claim           text        NOT NULL DEFAULT '' CHECK (length(groups_claim) <= 200),
    trust_email_claim      boolean     NOT NULL DEFAULT false,
    admin_groups           text        NOT NULL DEFAULT '' CHECK (length(admin_groups) <= 4000),
    project_groups         text        NOT NULL DEFAULT '' CHECK (length(project_groups) <= 4000),
    allowed_email_domains  text        NOT NULL DEFAULT '' CHECK (length(allowed_email_domains) <= 2000),
    link_by_email          boolean     NOT NULL DEFAULT false,
    auto_provision         boolean     NOT NULL DEFAULT false,
    -- What discovery found when the settings were saved, shown to the administrator.
    authorization_endpoint text        NOT NULL,
    token_endpoint         text        NOT NULL,
    jwks_uri               text        NOT NULL,
    userinfo_endpoint      text,
    updated_at             timestamptz NOT NULL DEFAULT now()
);

-- The name the identity provider gave, for display only.
ALTER TABLE users ADD COLUMN display_name text CHECK (length(display_name) <= 200);
