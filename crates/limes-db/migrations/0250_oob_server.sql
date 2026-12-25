-- The project's own out-of-band (interactsh) server, which maximum and custom scans use for templates that wait for a
-- callback. NULL (the default) means those templates do not run. The token is SecretBox ciphertext.
ALTER TABLE projects
    ADD COLUMN oob_server_url text CHECK (length(oob_server_url) <= 300),
    ADD COLUMN oob_token_sealed text CHECK (length(oob_token_sealed) <= 2000),
    ADD CHECK (oob_token_sealed IS NULL OR oob_server_url IS NOT NULL);
