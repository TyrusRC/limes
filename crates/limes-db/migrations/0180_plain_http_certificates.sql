-- The web probe follows a redirect from http to https and used to store the certificate of the https end under the
-- plain http port as well, so one certificate and its findings were counted twice. A `tls` fact on a port that
-- answered plain http and not https is such a copy.
CREATE TEMPORARY TABLE plain_http_certificates ON COMMIT DROP AS
SELECT t.id, t.project_id, t.asset_id, t.key
FROM asset_facts t
WHERE t.kind = 'tls'
  AND EXISTS (SELECT 1 FROM asset_facts h
              WHERE h.asset_id = t.asset_id AND h.kind = 'http' AND h.key = 'http:' || t.key)
  AND NOT EXISTS (SELECT 1 FROM asset_facts h
                  WHERE h.asset_id = t.asset_id AND h.kind = 'http' AND h.key = 'https:' || t.key);

-- A finding that people worked on is closed instead of deleted, so their notes, waivers and requests stay.
CREATE TEMPORARY TABLE plain_http_findings ON COMMIT DROP AS
SELECT f.id,
       EXISTS (SELECT 1 FROM waivers w WHERE w.finding_id = f.id)
           OR EXISTS (SELECT 1 FROM notes n WHERE n.finding_id = f.id)
           OR EXISTS (SELECT 1 FROM remediation_items r WHERE r.finding_id = f.id) AS has_records
FROM findings f
JOIN plain_http_certificates c
  ON c.project_id = f.project_id AND c.asset_id = f.asset_id AND f.location = 'tcp:' || c.key
JOIN finding_definitions d ON d.id = f.definition_id
WHERE d.source = 'check' AND d.id LIKE 'tls.%';

UPDATE findings SET status = 'fixed', fixed_at = now()
WHERE status IN ('open', 'regressed') AND id IN (SELECT id FROM plain_http_findings WHERE has_records);
DELETE FROM findings WHERE id IN (SELECT id FROM plain_http_findings WHERE NOT has_records);

DELETE FROM asset_fact_history h USING plain_http_certificates c
WHERE h.asset_id = c.asset_id AND h.kind = 'tls' AND h.key = c.key;
DELETE FROM asset_facts WHERE id IN (SELECT id FROM plain_http_certificates);
