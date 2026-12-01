-- WAF Analyzer Operational Hot Store (D1)
-- Retains 1h–7d hot operational state; full 30d+ immutable history lives in Basin (waf.* Iceberg tables).

CREATE TABLE IF NOT EXISTS hot_ray_context (
  ray_id                 TEXT PRIMARY KEY,
  dedup_key              TEXT NOT NULL,
  account_id             TEXT NOT NULL,
  zone_name              TEXT NOT NULL,
  rule_id                TEXT NOT NULL,
  client_ip              TEXT NOT NULL,
  event_ts               TEXT NOT NULL,
  bot_score              INTEGER,
  bot_score_src          TEXT,
  bot_detection_ids_json TEXT,
  bot_detection_tags_json TEXT,
  bot_tags_json          TEXT,
  verified_bot_category  TEXT,
  ja3_hash               TEXT,
  ja4                    TEXT,
  ja4_signals_json       TEXT,
  js_detection_passed    TEXT,
  mtls_status            TEXT,
  waf_attack_score       INTEGER,
  edge_response_status   INTEGER,
  origin_response_status INTEGER,
  expires_at             INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hot_ray_dedup ON hot_ray_context (dedup_key);
CREATE INDEX IF NOT EXISTS idx_hot_ray_expires ON hot_ray_context (expires_at);

CREATE TABLE IF NOT EXISTS hot_canary_ips (
  client_ip              TEXT NOT NULL,
  canary_category        TEXT NOT NULL,
  max_severity           TEXT NOT NULL,
  hit_count              INTEGER NOT NULL DEFAULT 1,
  zones_json             TEXT NOT NULL DEFAULT '[]',
  last_rule_ref          TEXT,
  first_seen_ts          TEXT NOT NULL,
  last_seen_ts           TEXT NOT NULL,
  expires_at             INTEGER NOT NULL,
  PRIMARY KEY (client_ip, canary_category)
);

CREATE INDEX IF NOT EXISTS idx_hot_canary_ip ON hot_canary_ips (client_ip);
CREATE INDEX IF NOT EXISTS idx_hot_canary_expires ON hot_canary_ips (expires_at);

CREATE TABLE IF NOT EXISTS population_baseline (
  account_id             TEXT NOT NULL,
  zone_name              TEXT NOT NULL,
  rule_id                TEXT NOT NULL,
  path_template          TEXT NOT NULL,
  window_day             TEXT NOT NULL,
  event_count            INTEGER NOT NULL DEFAULT 0,
  distinct_ip_count      INTEGER NOT NULL DEFAULT 0,
  sample_ips_json        TEXT NOT NULL DEFAULT '[]',
  updated_at             TEXT NOT NULL,
  PRIMARY KEY (account_id, zone_name, rule_id, path_template, window_day)
);

CREATE INDEX IF NOT EXISTS idx_pop_zone_rule ON population_baseline (zone_name, rule_id, window_day);

CREATE TABLE IF NOT EXISTS incidents (
  incident_id            TEXT PRIMARY KEY,
  cluster_key            TEXT NOT NULL,
  account_id             TEXT NOT NULL,
  zone_name              TEXT NOT NULL,
  rule_id                TEXT NOT NULL,
  ruleset_id             TEXT,
  rule_description       TEXT,
  action                 TEXT NOT NULL,
  source                 TEXT NOT NULL,
  path_template          TEXT NOT NULL,
  sample_path            TEXT,
  sample_method          TEXT,
  sample_host            TEXT,
  sample_ray_id          TEXT NOT NULL,
  client_ip              TEXT NOT NULL,
  client_asn             INTEGER,
  client_country         TEXT,
  user_agent             TEXT,
  waf_attack_score       INTEGER,
  matched_data_decrypted TEXT,
  matched_locations_json TEXT,
  event_count            INTEGER NOT NULL DEFAULT 1,
  status                 TEXT NOT NULL DEFAULT 'pending',
  verdict                TEXT,
  decision_source        TEXT,
  tp_probability         REAL,
  confidence             REAL,
  conflict_kappa         REAL,
  prior_l0               REAL,
  exposure_risk          TEXT,
  analyst_email          TEXT,
  override_reason        TEXT,
  workflow_instance_id   TEXT,
  first_seen_ts          TEXT NOT NULL,
  last_seen_ts           TEXT NOT NULL,
  decided_at             TEXT,
  expires_at             INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_cluster ON incidents (cluster_key);
CREATE INDEX IF NOT EXISTS idx_incidents_status_ts ON incidents (status, last_seen_ts DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_verdict_ts ON incidents (verdict, last_seen_ts DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_zone_ts ON incidents (zone_name, last_seen_ts DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_expires ON incidents (expires_at);

CREATE TABLE IF NOT EXISTS judge_evidence (
  id                     INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id            TEXT NOT NULL,
  judge_group            TEXT NOT NULL,
  judge_name             TEXT NOT NULL,
  llr                    REAL NOT NULL,
  confidence             REAL NOT NULL,
  rationale              TEXT,
  evidence_json          TEXT,
  created_at             TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_judge_evidence_inc ON judge_evidence (incident_id);

CREATE TABLE IF NOT EXISTS cve_intel (
  cve_id                 TEXT PRIMARY KEY,
  kev_flag               INTEGER NOT NULL DEFAULT 0,
  epss_score             REAL,
  cvss_score             REAL,
  waf_rule_ids_json      TEXT NOT NULL DEFAULT '[]',
  affected_paths_json    TEXT NOT NULL DEFAULT '[]',
  summary                TEXT,
  published_at           TEXT,
  updated_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analyst_audit_log (
  id                     INTEGER PRIMARY KEY AUTOINCREMENT,
  analyst_email          TEXT NOT NULL,
  action                 TEXT NOT NULL,
  target_id              TEXT,
  details_json           TEXT,
  created_at             TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON analyst_audit_log (created_at DESC);
