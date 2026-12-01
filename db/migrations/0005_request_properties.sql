-- Migration 0005: Persist rich HTTP request, client network, WAF sub-score, and edge/origin status
-- properties directly on `incidents` so full forensic context remains available in the
-- Incident Adjudication Detail modal even after `hot_ray_context` (1h TTL) expires.

ALTER TABLE incidents ADD COLUMN sample_query TEXT;
ALTER TABLE incidents ADD COLUMN client_asn_description TEXT;
ALTER TABLE incidents ADD COLUMN client_ip_class TEXT;
ALTER TABLE incidents ADD COLUMN waf_sqli_score INTEGER;
ALTER TABLE incidents ADD COLUMN waf_xss_score INTEGER;
ALTER TABLE incidents ADD COLUMN waf_rce_score INTEGER;
ALTER TABLE incidents ADD COLUMN ai_injection_score INTEGER;
ALTER TABLE incidents ADD COLUMN leaked_credential_result TEXT;
ALTER TABLE incidents ADD COLUMN edge_response_status INTEGER;
ALTER TABLE incidents ADD COLUMN origin_response_status INTEGER;
