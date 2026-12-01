-- Migration 0003: Operational Telemetry Tables for Admin Health Console (admin.example.com)
-- Lightweight 1-minute bucketed rollups kept for 48h (ingest) / 7d (AI) to provide exact
-- 5m / 60m / 24h / 7d visibility across all organization Cloudflare accounts (control-plane and spoke).

CREATE TABLE IF NOT EXISTS ingest_metrics_1m (
  bucket_minute      TEXT NOT NULL,          -- YYYY-MM-DDTHH:MM (UTC)
  account_id         TEXT NOT NULL,
  zone_name          TEXT NOT NULL,
  dataset            TEXT NOT NULL,          -- firewall_events | http_requests
  batches            INTEGER NOT NULL DEFAULT 0,
  records            INTEGER NOT NULL DEFAULT 0,
  bytes_raw          INTEGER NOT NULL DEFAULT 0,
  bytes_uncompressed INTEGER NOT NULL DEFAULT 0,
  decrypted_ok       INTEGER NOT NULL DEFAULT 0,
  decrypted_fail     INTEGER NOT NULL DEFAULT 0,
  canary_hits        INTEGER NOT NULL DEFAULT 0,
  triage_queued      INTEGER NOT NULL DEFAULT 0,
  last_seen_ts       TEXT NOT NULL,
  expires_at         INTEGER NOT NULL,
  PRIMARY KEY (bucket_minute, account_id, zone_name, dataset)
);

CREATE INDEX IF NOT EXISTS idx_ingest_metrics_expires ON ingest_metrics_1m (expires_at);
CREATE INDEX IF NOT EXISTS idx_ingest_metrics_last_seen ON ingest_metrics_1m (last_seen_ts);

CREATE TABLE IF NOT EXISTS ai_metrics_1m (
  bucket_minute    TEXT NOT NULL,            -- YYYY-MM-DDTHH:MM (UTC)
  tier             TEXT NOT NULL,            -- tier1_clef | tier2_inkling
  model            TEXT NOT NULL,
  invocations      INTEGER NOT NULL DEFAULT 0,
  successes        INTEGER NOT NULL DEFAULT 0,
  errors           INTEGER NOT NULL DEFAULT 0,
  total_latency_ms INTEGER NOT NULL DEFAULT 0,
  input_tokens     INTEGER NOT NULL DEFAULT 0,
  output_tokens    INTEGER NOT NULL DEFAULT 0,
  tp_votes         INTEGER NOT NULL DEFAULT 0,
  fp_votes         INTEGER NOT NULL DEFAULT 0,
  uncertain_votes  INTEGER NOT NULL DEFAULT 0,
  last_seen_ts     TEXT NOT NULL,
  expires_at       INTEGER NOT NULL,
  PRIMARY KEY (bucket_minute, tier, model)
);

CREATE INDEX IF NOT EXISTS idx_ai_metrics_expires ON ai_metrics_1m (expires_at);
