-- groma, the network scanner that replaced naabu, is a finding source. It also reports CVEs that vigil/nuclei can
-- report for the same host and port; those share one `cve:` definition (see limes-pipeline's finding sink).
ALTER TABLE finding_definitions DROP CONSTRAINT finding_definitions_source_check;
ALTER TABLE finding_definitions ADD CONSTRAINT finding_definitions_source_check
    CHECK (source IN ('check', 'nuclei', 'vigil', 'nmap', 'graph', 'groma'));
