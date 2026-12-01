-- Migration 0004: Structured Worker Error Ring Buffer (7-day TTL, pruned by ingest cron)
-- Captures exact root-cause context (worker, stage, route/dataset, error_name, error_message, metadata)
-- so admin.example.com always explains WHY an error occurred, even for caught/retried blips.

CREATE TABLE IF NOT EXISTS worker_errors (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at     TEXT NOT NULL,
  worker         TEXT NOT NULL,
  stage          TEXT NOT NULL,
  route          TEXT,
  http_status    INTEGER,
  ray_id         TEXT,
  error_name     TEXT NOT NULL,
  error_message  TEXT NOT NULL,
  recovered      INTEGER NOT NULL DEFAULT 0, -- 1 if retry succeeded, 0 if request failed
  metadata_json  TEXT,
  expires_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_worker_errors_created ON worker_errors (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_worker_errors_worker_created ON worker_errors (worker, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_worker_errors_expires ON worker_errors (expires_at);
