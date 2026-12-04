-- Migration 0009: Scale indexes eliminating full-table scans in IncidentJudgementWorkflow
-- and speeding up pending-incident reconciliation and CVE intel prioritization.

-- 1. Partial covering index for analyst override history fallback queries
CREATE INDEX IF NOT EXISTS idx_incidents_analyst_override
  ON incidents (rule_id, zone_name, verdict)
  WHERE decision_source = 'analyst_override';

-- 2. Account-scoped 7-day population baseline covering index
CREATE INDEX IF NOT EXISTS idx_incidents_pop_acct_lookup
  ON incidents (account_id, zone_name, rule_id, path_template, first_seen_ts, client_ip, client_asn, event_count);

-- 3. Fast lookup for the periodic pending-incident reconciler
CREATE INDEX IF NOT EXISTS idx_incidents_pending_wf
  ON incidents (status, workflow_instance_id, last_seen_ts DESC)
  WHERE status = 'pending';

-- 4. Covering sort index for top-250 CVE/KEV intel lookup
CREATE INDEX IF NOT EXISTS idx_cve_intel_priority
  ON cve_intel (kev_flag DESC, epss_score DESC);
