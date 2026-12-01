-- Migration 0002: Managed Ruleset Catalog + OWASP Additive Paranoia Score Breakdown
-- Maps every Cloudflare Managed / OWASP Core / Exposed Credentials rule_id to its parent
-- ruleset and (for OWASP) its paranoia level (PL1..PL4) and score increment (+2..+5).

CREATE TABLE IF NOT EXISTS managed_rule_catalog (
  rule_id          TEXT PRIMARY KEY,
  ruleset_id       TEXT NOT NULL,
  ruleset_name     TEXT NOT NULL,
  description      TEXT,
  paranoia_level   INTEGER,
  owasp_increment  INTEGER,
  categories_json  TEXT,
  updated_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_managed_catalog_ruleset ON managed_rule_catalog (ruleset_id);

ALTER TABLE incidents ADD COLUMN ruleset_name TEXT;
ALTER TABLE incidents ADD COLUMN owasp_score_total INTEGER;
ALTER TABLE incidents ADD COLUMN owasp_breakdown_json TEXT;
