-- Migration 0007: Non-expiring analyst override prior stats, enrichment hit-rate telemetry,
-- malformed NDJSON tracking, and ASN-aware population baseline covering index.

CREATE TABLE IF NOT EXISTS rule_override_stats (
  scope_key      TEXT PRIMARY KEY,        -- 'global|<rule_id>' | 'zone|<zone>|<rule_id>' | 'path|<zone>|<rule_id>|<path_template>'
  scope_type     TEXT NOT NULL,           -- 'global' | 'zone' | 'path'
  zone_name      TEXT,
  rule_id        TEXT NOT NULL,
  path_template  TEXT,
  tp_count       INTEGER NOT NULL DEFAULT 0,
  fp_count       INTEGER NOT NULL DEFAULT 0,
  updated_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rule_override_stats_rule
  ON rule_override_stats (rule_id, scope_type);

-- Track whether IncidentJudgementWorkflow found correlated hot_ray_context (1=hit, 0=miss, NULL=pending/legacy)
ALTER TABLE incidents ADD COLUMN ray_ctx_hit INTEGER;

-- Persist malformed NDJSON line counter in 1-minute ingest telemetry
ALTER TABLE ingest_metrics_1m ADD COLUMN malformed_lines INTEGER NOT NULL DEFAULT 0;

-- Covering index supporting exact 7-day distinct IPs + distinct ASNs population lookups
CREATE INDEX IF NOT EXISTS idx_incidents_pop_asn_lookup
  ON incidents (zone_name, rule_id, path_template, first_seen_ts, client_ip, client_asn, event_count);

-- Index supporting FP Tuning Workbench aggregation by (zone, rule_id, path_template, verdict)
CREATE INDEX IF NOT EXISTS idx_incidents_fp_tuning
  ON incidents (zone_name, rule_id, path_template, verdict, last_seen_ts DESC);
