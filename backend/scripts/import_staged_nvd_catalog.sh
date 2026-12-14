#!/usr/bin/env bash
# Apply an integrity-checked NVD catalog CSV using a single database transaction.
# This does not replace existing records or invoke enrichment, RAG, or scanning.
set -euo pipefail
if [[ $# != 3 || ( $1 != --check && $1 != --apply ) ]]; then
  echo "Usage: $0 (--check|--apply) POSTGRES_CONTAINER STAGED_CSV" >&2
  exit 2
fi
mode=$1 container=$2 data=$3
test -s "$data"
if grep -Fxq '\.' "$data"; then
  echo 'Unexpected COPY terminator inside the staged file.' >&2
  exit 3
fi
{
  cat <<'SQL'
BEGIN;
SET LOCAL statement_timeout = '10min';
SET LOCAL lock_timeout = '20s';
CREATE TEMP TABLE nvd_stage (
  seq bigint GENERATED ALWAYS AS IDENTITY,
  cve_id varchar(32) NOT NULL, description text NOT NULL, published varchar(50),
  last_modified varchar(50), vuln_status varchar(80) NOT NULL,
  cvss_version varchar(20) NOT NULL, cvss_score varchar(20) NOT NULL,
  cvss_severity varchar(30) NOT NULL, cvss_vector varchar(255) NOT NULL,
  cwe_ids jsonb NOT NULL, cpe_matches jsonb NOT NULL,
  "references" jsonb NOT NULL, tags jsonb NOT NULL, raw jsonb NOT NULL
) ON COMMIT DROP;
COPY nvd_stage(cve_id,description,published,last_modified,vuln_status,cvss_version,
  cvss_score,cvss_severity,cvss_vector,cwe_ids,cpe_matches,"references",tags,raw)
  FROM STDIN WITH (FORMAT csv);
SQL
  cat "$data"
  printf '\\.\n'
  cat <<'SQL'
CREATE TEMP TABLE nvd_latest ON COMMIT DROP AS
  SELECT DISTINCT ON (cve_id) * FROM nvd_stage
  ORDER BY cve_id, NULLIF(last_modified,'') DESC NULLS LAST, seq DESC;
ALTER TABLE nvd_latest ADD PRIMARY KEY (cve_id);
ANALYZE nvd_latest;
DO $$
BEGIN
  IF (SELECT count(*) FROM nvd_latest) < 280000 THEN
    RAISE EXCEPTION 'Staged catalog is incomplete; refusing to import.';
  END IF;
  IF EXISTS (SELECT 1 FROM nvd_latest WHERE cve_id !~ '^CVE-[0-9]{4}-[0-9]{4,}$') THEN
    RAISE EXCEPTION 'Staged catalog contains invalid CVE IDs.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM cve_sources WHERE source_id='nvd-cve-2.0') THEN
    RAISE EXCEPTION 'The destination is missing the NVD CVE source.';
  END IF;
END $$;
SELECT 'Staged unique CVEs', COUNT(*) FROM nvd_latest;
SELECT 'Staged missing descriptions', COUNT(*) FROM nvd_latest WHERE description='';
SELECT 'Catalog already has', COUNT(*) FROM cve_records;
SELECT 'Catalog records to add', COUNT(*) FROM nvd_latest n WHERE NOT EXISTS (
  SELECT 1 FROM cve_records c WHERE c.cve_id=n.cve_id
);
SQL
  if [[ $mode == --apply ]]; then
    cat <<'SQL'
CREATE TEMP TABLE nvd_added_ids (cve_id varchar(32) PRIMARY KEY) ON COMMIT DROP;
WITH added AS (
  INSERT INTO cve_records (
    cve_id,source_id,description,published,last_modified,vuln_status,cvss_version,
    cvss_score,cvss_severity,cvss_vector,cwe_ids,cpe_matches,"references",tags,
    known_exploited,kev_due_date,kev_required_action,raw
  )
  SELECT cve_id,'nvd-cve-2.0',description,NULLIF(published,''),NULLIF(last_modified,''),
    vuln_status,cvss_version,cvss_score,cvss_severity,cvss_vector,cwe_ids,cpe_matches,
    "references",tags,false,'','',raw FROM nvd_latest
  ON CONFLICT (cve_id) DO NOTHING
  RETURNING cve_id
)
INSERT INTO nvd_added_ids SELECT cve_id FROM added;
ANALYZE nvd_added_ids;
SELECT 'Added CVEs',COUNT(*) FROM nvd_added_ids;

-- Link only explicit CVE mentions in existing local IOC records. This is an
-- evidence association, not a claim that the IOC exploited the vulnerability.
WITH new_links AS (
  INSERT INTO cve_ioc_links (cve_id,indicator_id,source_id,relationship_type,confidence,evidence)
  SELECT DISTINCT new.cve_id, i.id, COALESCE(NULLIF(i.source_id,''),'local-ioc'),
    'referenced-by-ioc', 80, 'The existing IOC record explicitly references this CVE ID.'
  FROM ioc_indicators i
  CROSS JOIN LATERAL regexp_matches(
    concat_ws(' ', i.value, i.description, i.source_url, i.tags::text),
    '\m(CVE-[0-9]{4}-[0-9]{4,})\M','gi'
  ) AS m(parts)
  JOIN nvd_added_ids new ON new.cve_id = upper(m.parts[1])
  ON CONFLICT (cve_id,indicator_id,source_id) DO NOTHING
  RETURNING id
)
SELECT 'New evidence-linked IOC relationships',COUNT(*) FROM new_links;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM nvd_latest n WHERE NOT EXISTS (
    SELECT 1 FROM cve_records c WHERE c.cve_id = n.cve_id
  )) THEN
    RAISE EXCEPTION 'Catalog is missing at least one verified feed record.';
  END IF;
END $$;
SELECT 'Final catalog rows',COUNT(*) FROM cve_records;
COMMIT;
SQL
  else
    printf 'ROLLBACK;\n'
  fi
} | docker exec -i "$container" sh -c 'psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
