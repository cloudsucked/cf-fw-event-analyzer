-- Basin Pipelines Fan-Out SQL (single SQL transform charge, 2 Iceberg sinks)
-- Writes all firewall events to waf.firewall_events and routes canary / high-signal
-- bad-actor events into the compact waf.canary_events table.

INSERT INTO firewall_events_sink
SELECT *
FROM firewall_events_stream;

INSERT INTO canary_events_sink
SELECT
  event_date,
  event_ts,
  account_id,
  zone_name,
  ray_id,
  source,
  rule_id,
  ref,
  canary_category,
  canary_severity,
  client_ip,
  client_asn,
  client_country,
  method,
  host,
  path,
  waf_attack_score,
  edge_response_status,
  origin_response_status
FROM firewall_events_stream
WHERE canary_severity IS NOT NULL
   OR LOWER(source) IN ('ratelimit', 'l7ddos')
   OR leaked_cred_result IN ('password_leaked', 'username_and_password_leaked');
