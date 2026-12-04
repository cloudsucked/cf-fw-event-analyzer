-- Optional Level-2 Split Hot-Cache D1 Schema (`HOT_CACHE_DB`)
-- Apply this schema to a dedicated D1 database when `central_account.hot_cache_d1_database_id`
-- is configured in your deployment manifest to isolate high-churn ingest writes from `OPS_DB`.

CREATE TABLE IF NOT EXISTS hot_ray_context (
  ray_id                  TEXT PRIMARY KEY,
  dedup_key               TEXT NOT NULL,
  account_id              TEXT NOT NULL,
  zone_name               TEXT NOT NULL,
  rule_id                 TEXT NOT NULL,
  client_ip               TEXT NOT NULL,
  event_ts                TEXT NOT NULL,
  bot_score               INTEGER,
  bot_score_src           TEXT,
  bot_detection_ids_json  TEXT,
  bot_detection_tags_json TEXT,
  bot_tags_json           TEXT,
  verified_bot_category   TEXT,
  ja3_hash                TEXT,
  ja4                     TEXT,
  ja4_signals_json        TEXT,
  js_detection_passed     TEXT,
  mtls_status             TEXT,
  waf_attack_score        INTEGER,
  edge_response_status    INTEGER,
  origin_response_status  INTEGER,
  expires_at              INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hot_ray_dedup ON hot_ray_context (dedup_key, event_ts DESC);
CREATE INDEX IF NOT EXISTS idx_hot_ray_expires ON hot_ray_context (expires_at);

CREATE TABLE IF NOT EXISTS hot_canary_ips (
  client_ip               TEXT NOT NULL,
  canary_category         TEXT NOT NULL,
  max_severity            TEXT NOT NULL,
  hit_count               INTEGER NOT NULL DEFAULT 1,
  zones_json              TEXT NOT NULL DEFAULT '[]',
  last_rule_ref           TEXT,
  first_seen_ts           TEXT NOT NULL,
  last_seen_ts            TEXT NOT NULL,
  expires_at              INTEGER NOT NULL,
  PRIMARY KEY (client_ip, canary_category)
);

CREATE INDEX IF NOT EXISTS idx_hot_canary_ip ON hot_canary_ips (client_ip);
CREATE INDEX IF NOT EXISTS idx_hot_canary_expires ON hot_canary_ips (expires_at);
