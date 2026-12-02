-- Migration 0006: Covering index for exact 7-day distinct-IP population baseline lookups
-- Replaces additive per-batch `distinct_ip_count` summing (which overcounted repeated IPs
-- across batches and days) with exact `COUNT(DISTINCT client_ip)` over the 7-day D1 incidents window.

CREATE INDEX IF NOT EXISTS idx_incidents_pop_lookup
  ON incidents (zone_name, rule_id, path_template, first_seen_ts, client_ip, event_count);

CREATE INDEX IF NOT EXISTS idx_incidents_pop_acct_lookup
  ON incidents (account_id, zone_name, rule_id, path_template, first_seen_ts, client_ip);
