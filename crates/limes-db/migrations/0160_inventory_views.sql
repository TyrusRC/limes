-- The inventory views read the facts of a whole project by kind. Crawled `url:` facts can outnumber all others and
-- are never shown there, so they stay out of the index.
CREATE INDEX asset_facts_inventory ON asset_facts (project_id, kind) WHERE key NOT LIKE 'url:%';
