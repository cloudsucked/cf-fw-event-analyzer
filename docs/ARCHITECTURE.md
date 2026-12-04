# Cloudflare WAF Analyzer Platform — Architecture & Design Blueprint

> **POC Account:** `My Org (POC)` (`<YOUR_CLOUDFLARE_ACCOUNT_ID>`)  
> **POC Zone:** `example.com` (`<YOUR_CONTROL_PLANE_ZONE_ID>`)  
> **Target Scale:** Single-zone POC to 50+ accounts / 2,000+ zones  
> **Last Verified Against Cloudflare Docs:** December 2026

---

## 1. Executive Summary

The **WAF Analyzer** is a multi-account security telemetry and automated True Positive / False Positive (TP/FP) triage platform built natively on the Cloudflare Developer Platform.

Source Enterprise accounts stream account-scoped `firewall_events` and filtered `http_requests` via Logpush to a central collector Worker (`logpush.<domain>`). The collector streams and decompresses NDJSON in bounded slices, decrypts HPKE WAF matched payloads, writes columnar Iceberg tables via **Basin Pipelines** into **Basin Catalog (R2)**, populates D1 hot caches, and routes Managed WAF events through a byte-bounded **Triage Queue** into `waf-analyzer-judge`, which clusters events into 60-minute D1 incident buckets and spawns durable **Cloudflare Workflows** (`IncidentJudgementWorkflow`).

Each clustered WAF incident is evaluated by an ensemble of 6 orthogonal deterministic judges (Attack Score, Payload Heuristics, Bot/JA4 Authenticity, Cross-Account Canary Reputation, CVE/IOC Intelligence, and Population Consensus) plus a conditional two-tier Workers AI judge (`@cf/cloudflare/clef` → `@cf/thinkingmachines/inkling-2-small`), producing calibrated TP/FP probabilities, epistemic confidence scores, explainable log-odds attribution, auto-drafted WAF Exception expressions, and a human override feedback loop via the **Analyzer Dashboard** (`analyzer.<domain>`).

---

## 2. Verified Cloudflare Platform Constraints

All architectural choices below are grounded in verified Cloudflare platform behavior:

1. **Account-Scoped Logpush (`firewall_events` & `http_requests`):** Both datasets support account-scoped Logpush jobs with `ZoneName` included, reducing job count from `2 × zones` (up to 4,000 jobs) down to **`2 × accounts`** (6 jobs for 3 accounts; 100 jobs for 50 accounts).
2. **Cross-Account `http_requests` → Basin Ingest:**
   - Logpush's native *Basin Pipelines* destination is single-account only and does not support cross-account fan-in for account-scoped `http_requests`.
   - Basin Pipelines HTTP endpoints require JSON arrays (`[...]`, max **5 MB** per request), whereas Logpush HTTP pushes **gzipped NDJSON** (plus an uncompressed `{"content":"tests"}` probe during job validation).
   - **Solution:** `logpush.<domain>` exposes both `POST /v1/firewall-events` and `POST /v1/http-requests`, streaming into Basin Pipeline Worker bindings (**1 GB/s per stream**).
3. **Signal Asymmetry (`firewall_events` vs `http_requests`):**
   - `firewall_events` includes `WAFAttackScore`, `WAFSQLiAttackScore`, `WAFXSSAttackScore`, `WAFRCEAttackScore`, `WAFRequestSignatureCategories`, `WAFRequestSignatureRefs`, `Action`, `Source`, `RuleID`, `Ref`, `MatchIndex`, `LeakedCredentialCheckResult`, and `Metadata.encrypted_matched_data`.
   - `firewall_events` **omits** `BotScore`, `BotScoreSrc`, `BotDetectionIDs`, `BotDetectionTags`, `BotTags`, `VerifiedBotCategory`, `JA3Hash`, `JA4`, `JA4Signals`, `JSDetectionPassed`, and `ClientMTLSAuthStatus` — all of which live exclusively in `http_requests` and are correlated by `RayID` / `ClientIP` / `JA4`.
4. **Basin Limits & Read-Only Semantics:**
   - Account quotas: **20 streams, 20 sinks, 20 pipelines max** → all source accounts share multi-tenant Iceberg tables (`account_id`, `zone_name`, `event_date`).
   - Basin Catalog Iceberg sinks enforce a **minimum 60-second `roll-interval`** (typical end-to-end availability ~90–150s).
   - Stream schemas and Pipeline SQL are **immutable after creation**; design top-level pruning columns and an `extra_json` escape hatch upfront.
   - **Basin SQL** is strictly **read-only** (`SELECT`/`WITH`/`EXPLAIN`/`SHOW`/`DESCRIBE`), bills `$0.0025/GB` compressed scanned with a **10 MB per-query floor**, and budget-gates exact `COUNT(DISTINCT)` / `MEDIAN` / unfiltered multi-way joins.
5. **Workflows Limits & Billing:**
   - Creation rate: **100/sec per Workflow** (300/sec account). Concurrency: **50,000 running**, **unlimited `waiting`** (`step.sleep` and `step.waitForEvent` consume **0** concurrency slots).
   - Billing: `$0.80 / 100k steps` (500k included) + `$0.20/GB-mo` state storage (set `default_retention: "24 hours"` since durable verdicts live in D1 + `waf.verdicts`).
   - **Solution:** Never create 1 Workflow per raw firewall event. Coalesce bursts into deterministic **60-minute incident clusters** in the `waf-analyzer-judge` Queue consumer via idempotent D1 `incidents` upserts (`ON CONFLICT(incident_id)`) + idempotent `createBatch` Workflow IDs + a 5-minute cron reconciler.

---

## 3. System Architecture Topology

```txt
  SOURCE ACCOUNTS (SINGLE ORG: 1 -> 50+ ACCOUNTS / 2,000 ZONES)   CENTRAL ACCOUNT (CONTROL PLANE)
┌────────────────────────────────────────────────────────┐   ┌────────────────────────────────────────────────────────────┐
│ Account-Level Canary Custom Ruleset    (action = log)  │   │          logpush.<domain> (Ingestion Worker)               │
│ Account-Level Canary Rate-Limit Ruleset(action = log)  │   │ • Shared Secrets Store Bearer token + X-Source-Account-Id  │
│ Managed Rulesets + Shared X25519 HPKE Payload Logging  │   │ • Streaming DecompressionStream("gzip") + sliced NDJSON    │
├────────────────────────────────────────────────────────┤   │ • Cached WebCrypto HPKE decrypt (encrypted_matched_data)   │
│ Account Logpush #1: firewall_events                    │   │ • Writes hot RayID (security rows) + hot Canary IPs -> D1  │
│  max_upload_bytes: 5,000,000 ──────────────────────────┼──►│ • Chunks <=4.2MB -> env.FIREWALL_STREAM / env.HTTP_STREAM  │
│ Account Logpush #2: http_requests                      │   └──────────┬─────────────────────────────────┬───────────────┘
│  Security-First Logpush Filter ────────────────────────┼──►           │                                 │ Managed WAF hits
└────────────────────────────────────────────────────────┘              ▼                                 ▼
                                                             ┌───────────────────────┐         ┌──────────────────────┐
                                                             │    Basin Pipelines    │         │     Triage Queue     │
                                                             │ (3 Streams, 4 Sinks,  │         │ (<=40 ev / <=60 KB   │
                                                             │  3 Pipelines total)   │         │  <=220 KB sendBatch) │
                                                             └──────────┬────────────┘         └──────────┬───────────┘
                                                                        ▼                                 ▼
                                                             ┌───────────────────────┐         ┌──────────────────────┐
                                                             │ Basin Catalog (R2)    │         │  waf-analyzer-judge  │
                                                             │ • waf.firewall_events │         │  Queue Consumer      │
                                                             │ • waf.canary_events   │         │  (60-min D1 clusters │
                                                             │ • waf.http_requests   │         │   + 5m reconciler)   │
                                                             │ • waf.verdicts        │         └──────────┬───────────┘
                                                             └──────────▲────────────┘                    │ Unique cluster
                                                                        │                                 ▼
                                                                        │ Basin SQL            ┌──────────────────────────────┐
                   ┌────────────────────────────────────────────────────┤ (Ad-Hoc Explorer &   │  IncidentJudgementWorkflow   │
                   │                                                    │  Retroactive Hunts)  │ 1. Load D1 Context & 7d IPs  │
         ┌─────────┴────────────┐                                       │                      │ 2. 6 Deterministic Judges    │
         │  CVEFeedSyncWorkflow │ (Cron every 4h: CISA KEV +            │                      │ 3. Tier-1 Clef (Conditional) │
         │                      │  Nuclei CVEs -> D1 cve_intel)         │                      │ 4. Tier-2 Inkling (Escalated)│
         └─────────┬────────────┘                                       │                      │ 5. Persist Verdict -> D1     │
                   │                                                    │                      │ 6. Emit Verdict -> Basin     │
                   ▼                                                    │                      └──────────────┬───────────────┘
         ┌──────────────────────┐                                       │                                     ▼
         │  D1 Operational DB   │◄──────────────────────────────────────┴─────────────────────────────────────┘
         │  • incidents (7d)    │   • Exact 7d distinct-IP population baseline (over incidents)
         │  • judge_evidence    │   • 1h hot RayID security cache (hot_ray_context)
         │  • cve_intel         │   • 6h hot Canary IP summary (hot_canary_ips)
         │  • managed_rule_cat. │   • 7d ingest/AI telemetry & worker_errors ring buffer
         └──────────▲───────────┘
                    │
         ┌──────────┴───────────┐
         │  analyzer.<domain>   │  (Dashboard SPA + API Worker behind Cloudflare Access RS256 JWT)
         │  admin.<domain>      │  (Admin Health Console + Customer Onboarding Kit)
         └──────────────────────┘
```

---

## 4. Source Account Configuration

### 4.1 Account-Scoped Logpush Jobs (2 per Source Account)
Use native **Logpush Filters (`filter`)** (free on Enterprise) instead of paid Logpush SQL Transformers (`$0.04/GB` raw input). Shipped job templates live in `onboarding/logpush/` and `onboarding/terraform/main.tf`:

1. **`firewall_events` → `https://logpush.<domain>/v1/firewall-events?header_Authorization=Bearer%20<URL_ENCODED_SECRET>&header_X-Source-Account-Id=<ACCOUNT_ID>`**
   - `max_upload_bytes: 5000000` (5 MB compressed), `max_upload_interval_seconds: 30`, `output_type: "ndjson"`, `timestamp_format: "rfc3339"`.
   - Includes `ZoneName`, `Metadata`, `Ref`, `MatchIndex`, `WAFAttackScore`, `WAFSQLiAttackScore`, `WAFXSSAttackScore`, `WAFRCEAttackScore`, `LeakedCredentialCheckResult`, `AISecurityInjectionScore`.

2. **`http_requests` → `https://logpush.<domain>/v1/http-requests?header_Authorization=Bearer%20<URL_ENCODED_SECRET>&header_X-Source-Account-Id=<ACCOUNT_ID>`**
   - `max_upload_bytes: 5000000`, `max_upload_interval_seconds: 30`, projected to the ~33 security/fingerprint fields in `onboarding/logpush/http-requests-security.json`.
   - **Recommended `security_first` Logpush Filter** (~95% volume reduction vs raw traffic, cutting Basin Pipelines costs by ~75% while capturing `log`-mode Managed WAF hits via `SecuritySources` and excluding unscored `0` rows):
     ```json
     {
       "where": {
         "or": [
           { "key": "SecurityAction", "operator": "!eq", "value": "" },
           { "key": "SecuritySources", "operator": "contains", "value": "firewallManaged" },
           { "key": "SecuritySources", "operator": "contains", "value": "waf" },
           { "and": [{ "key": "BotScore", "operator": "gt", "value": 0 }, { "key": "BotScore", "operator": "lt", "value": 30 }] },
           { "and": [{ "key": "WAFAttackScore", "operator": "gt", "value": 0 }, { "key": "WAFAttackScore", "operator": "leq", "value": 80 }] },
           { "key": "EdgeResponseStatus", "operator": "geq", "value": 400 }
         ]
       }
     }
     ```
   - *Note on `0` scores & `log`-only rules:* `WAFAttackScore == 0` and `BotScore == 0` indicate unscored traffic and **must** be excluded (`gt: 0`) so static/unscored `200 OK` traffic doesn't bypass the filter. Including `SecuritySources` contains `firewallManaged` / `waf` ensures Managed WAF rules running in non-terminating `log` mode still populate `hot_ray_context`.

### 4.2 Account-Level Canary Rulesets
Deployed once per Enterprise account (`cf.zone.plan eq "ENT"`) in `http_request_firewall_custom` and `http_ratelimit` — **all using `action = "log"`** (non-terminating so requests still reach WAF Attack Score & Managed Rulesets).

Full machine-readable expressions live in:
- `config/canaries/custom-rules.yaml` (16 rules covering Honeypot/Recon, Scanner Tooling, Evasion including split `7a` traversal/double-encoding `crit` vs `7b` single `%2f`/`%5c` in `raw.http.request.uri.path` `med`, Native ML/Bot signals, Cloudforce One `cf.intel.ip.*`, Managed IP Lists `$cf.malware`/`$cf.botnetcc`/`$cf.open_proxies`, and Rolling KEV/CVE signatures)
- `config/canaries/ratelimit-rules.yaml` (6 stateful velocity rules covering 404 dir-busting, 403 WAF probing, 401/429 stuffing, low-WAF-score velocity, `JA4` proxy-rotation fuzzing, and origin 5xx induction)

Rules declare `requires_entitlement` tags (`bot_management`, `cloudforce_one_intel`, `advanced_managed_lists`, `leaked_credentials`) so accounts without a specific add-on cleanly skip incompatible rules.

### 4.3 Shared WAF Payload Encryption Keypair (HPKE)
- Single X25519 HPKE keypair generated via `matched-data-cli` and configured across source accounts.
- Private key stored in **Cloudflare Secrets Store** as a JSON keyring (`{"current": "<b64>", "previous": "<b64>"}`) for zero-downtime key rotation across accounts.
- Decryption uses `@hpke/core`, `@hpke/dhkem-x25519` (X25519 via WebCrypto), and `@hpke/chacha20poly1305` (JS AEAD, since WebCrypto does not expose ChaCha20-Poly1305 natively), guarded by module-scoped `CryptoKey` caching, per-upload ciphertext deduplication, a per-slice unique decryption cap (`maxDecrypts = 400`), and `limits.cpuMs` headroom (`120s–180s`).

---

## 5. Ingestion Worker (`logpush.<domain>`)

1. **Zone WAF Protection on Collector Host:**
   - Custom rule on `logpush.<domain>` skips Managed WAF rules *(mandatory: log lines contain raw SQLi/XSS payloads that would otherwise trigger the collector's own WAF)* and rejects requests missing valid auth headers.
2. **Authentication & Probe Handling (Single-Org Shared Secret):**
   - Validates `Authorization: Bearer <SECRET>` (or `X-Ingest-Secret`) in constant time (`timingSafeEqualStr`) against `LOGPUSH_INGEST_SECRET` stored in **Cloudflare Secrets Store**, attributing events via `X-Source-Account-Id` (or `?account_id=` / `DEFAULT_ACCOUNT_ID`). *(If ever deployed across untrusted multi-tenant organizations, replace with per-account hashed tokens in D1.)*
   - Peeks the first 2 bytes of the stream for gzip magic (`0x1f 0x8b`) and responds `200 OK` immediately to Logpush's `{"content":"tests"}` (and `"test"` / empty-body) validation probes without buffering the body.
3. **Constant-Memory Streaming Pipeline (`< 35 MB` isolate RAM):**
   - `req.body` → gzip magic peek → optional `DecompressionStream("gzip")` → `TextDecoderStream` → incremental NDJSON line parser flushing in bounded micro-batches (`<= 1,000` records or `<= 2.5 MB` uncompressed per slice). Malformed NDJSON lines are counted, logged, and skipped without failing the batch.
   - Normalizes `event_date`, `path_template` (UUIDs/integers/tokens → `:uuid`/`:id`/`:token`), and `canary_category`/`canary_severity` from `Ref`.
   - Decrypts `Metadata.encrypted_matched_data` *only* when present and strips ciphertext from `extra_json` before persistence.
   - Flushes chunks of `<= 4.2 MB` (`chunkByJsonBytes`) to `env.FIREWALL_STREAM.send()` / `env.HTTP_STREAM.send()` (below Basin's 5 MB hard cap), with 1 transient retry and structured `worker_errors` logging.
4. **Hot-Path D1 Caches & Byte-Bounded Triage Fan-Out:**
   - Deduplicates security-tagged `http_requests` (`SecurityRuleID !== "" || SecurityRuleIDs?.length > 0 || WAFAttackScore in 1..50`) by `(account_id, zone_name, rule_id, client_ip)` within each slice before upserting D1's 1-hour TTL `hot_ray_context` table.
   - Aggregates `canary:*` / `ratelimit` / `l7ddos` / `leaked_cred` events per `(client_ip, canary_category)` within each slice before upserting D1's 6-hour rolling `hot_canary_ips` summary.
   - Packs Managed WAF events (excluding non-WAF managed rulesets like AI Crawl Control) into `env.TRIAGE_QUEUE.sendBatch()` with strict byte bounds: `<= 40` events and `<= 60 KB` per message (`<= 115 KB` hard ceiling with queue-copy payload truncation, well under Queues' 128 KB/message cap), and `<= 100` messages / `<= 220 KB` total per `sendBatch()` call (well under Queues' 256 KB batch cap).
   - **D1 Capacity, Read Replication & Level-2 Isolation:**
     - All read-only paths in `dashboard`, `admin-dashboard`, and `judge-engine` use the D1 Sessions API (`withSession("first-unconstrained")`), automatically leveraging Cloudflare D1 Global Read Replication at $0 extra cost once enabled on the database (`PUT /accounts/:id/d1/database/:db {"read_replication":{"mode":"auto"}}`).
     - A 30-minute cron prunes expired hot tables in bounded 2,000-row chunks (`chunkedDelete` via `rowid IN (SELECT ... LIMIT 2000)`) so sweeps stay well below D1's 30s query limit and 10 GB per-DB hard cap.
     - For 200–1,500+ zones, configure optional Level-2 bindings in your deployment manifest (`hot_cache_d1_database_id` using `db/hot-cache-schema.sql`, `admin_cache_kv_id` for cross-POP 60s health caching, and `analytics_engine_dataset` for high-cardinality telemetry) plus Basin Catalog compaction (`npx wrangler basin catalog compaction enable <BUCKET> --target-size 128 --token <TOKEN>`) and snapshot expiration (`npx wrangler basin catalog snapshot-expiration enable <BUCKET> --older-than-days 7 --retain-last 10 --token <TOKEN>`).

---

## 6. Basin Lakehouse & Operational D1 Architecture

### 6.1 Basin Resources (3 Streams · 4 Sinks · 3 Pipelines — 15–20% of Account Quota)
Schemas and SQL live in `config/basin/`:
- `firewall_events_stream` → **Single Fan-Out Pipeline (`firewall_fanout.sql`)** → `waf.firewall_events` + compact `waf.canary_events`
- `http_requests_stream` → `waf.http_requests`
- `verdicts_stream` → `waf.verdicts` (append-only automated verdicts + human overrides)
- **Catalog Maintenance:** Compaction `target-size = 256 MB` (`128 MB` on `canary_events` & `verdicts`); snapshot expiration `older-than-days = 30`, `retain-last = 20`; sink `--compression zstd --roll-interval 60 --roll-size 128`.

### 6.2 Verified Basin SQL Query Playbook
- **15-Min Population Baseline Rollup (Cron → D1):** Scans 15-minute slices of `waf.http_requests` using `approx_distinct(client_ip)`, `approx_distinct(client_asn)`, `approx_distinct(ja4)`, `approx_median(bot_score)`, `approx_median(waf_attack_score)`, and `array_has(security_rule_ids, ...)` — eliminates millions of per-Workflow 24h scans.
- **Fallback `RayID` Enrichment:** Strict `event_date IN (...) AND event_ts BETWEEN ... AND account_id = ... AND zone_name = ... AND ray_id IN (...)` (runs only on D1 hot-cache miss).
- **Zero-Day Retroactive CVE Hunt:** Scans 7–30 days of `waf.http_requests` across all zones for newly disclosed CVE path/query/header IOCs, sorting by `SUM(CASE WHEN origin_response_status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) DESC` to highlight actually exposed origins first.
- **Dashboard Verdict Analytics:** Uses `QUALIFY ROW_NUMBER() OVER (PARTITION BY incident_id ORDER BY decided_at DESC) = 1` on `waf.verdicts` so human overrides automatically supersede automated verdicts.
- **Ad-Hoc SQL Guardrails:** `dashboard-worker` enforces read-only statements, mandatory `event_date`/`event_ts` predicates (<=30d default), automatic `LIMIT 500`, and optional `EXPLAIN FORMAT JSON` scan verification.

---

## 7. Orchestration, CVE Intel & Bayesian Judgement Ensemble

### 7.1 Incident Clustering & `IncidentJudgementWorkflow`
- **Queue-Driven 60-Minute Incident Clustering (`packages/judge-engine/src/cluster.ts`):**
  - Strictly filters to Managed WAF events, collapses co-triggered rules on the same `RayID` (preserving OWASP sub-rule contributions and preferring terminal `949110` / HPKE-decrypted rules), and normalizes noisy scanner path variants (`/:any/.env`, `/:any/.git`, `/:exploit_payload`).
  - Fingerprints incidents by `SHA256(account_id | zone_name | rule_id | canonical_path | client_ip | bucket60m)` into deterministic `inc_<24hex>` IDs.
  - Upserts into D1 `incidents` (`ON CONFLICT(incident_id)`) persisting the normalized canonical `path_template`, and spawns `IncidentJudgementWorkflow` via `createBatch` (25 per batch, capped by `MAX_WORKFLOWS_PER_BATCH` burst governor, Queue `maxConcurrency`, and native Workflow `concurrency.limit` with 429 deferral to the reconciler).
  - A 5-minute scheduled reconciler (`reconcilePendingIncidents(250)`) drains any `pending` incident missing a `workflow_instance_id`.
- **`IncidentJudgementWorkflow` Steps (5 base steps + up to 2 conditional AI steps, `concurrency.limit: 25`, `successRetention: "24 hours"`, `errorRetention: "3 days"`):**
  0. `wait-for-http-enrichment`: On fresh Queue-triggered runs, executes `step.sleep("wait-for-http-enrichment", "45 seconds")` (consumes **0** Workflow concurrency slots) so async `http_requests` Logpush (30s interval) lands in D1 `hot_ray_context` before judging. Skipped on manual `forceAi` re-judges.
  1. `load-d1-context`: Loads the incident via D1 read replica (`withSession`), short-circuiting immediately if `decision_source === 'analyst_override'` (preserving human overrides in both D1 and Basin `waf.verdicts`). Otherwise loads correlated `hot_ray_context` & `hot_canary_ips` (from `HOT_CACHE_DB` or `OPS_DB`), account-scoped 7-day distinct-IP & distinct-ASN population stats via `idx_incidents_pop_acct_lookup`, isolate-cached top-250 `cve_intel` (5-min TTL), and persistent `rule_override_stats` — zero Basin SQL scans.
  2. `run-deterministic-ensemble`: Runs all 6 deterministic judges (`AttackScoreJudge`, `PayloadHeuristicJudge`, `BotFingerprintJudge`, `CanaryReputationJudge`, `CVEIntelJudge`, `PopulationBaselineJudge`) and computes the preliminary empirical-Bayes posterior (using `owasp_breakdown_json` PL contributions for `949110`).
  3. `run-tier1-clef-decision` *(Conditional)*: Triggered when `matched_data_decrypted` exists AND the deterministic posterior is uncertain/conflicting (or `forceAi` is requested). Invokes **`@cf/cloudflare/clef`** (`noul` / `choice` / `score`, calibrated probabilities, `$0` output tokens).
  4. `run-tier2-inkling-reasoning` *(Conditional Escalation)*: Triggered only when Tier-1 + deterministic signals remain uncertain, conflicting, or high-exposure. Invokes **`@cf/thinkingmachines/inkling-2-small`** (`reasoning_effort: "low"`) for deep forensic rationale and narrow WAF exception hints.
  5. `persist-d1-verdict`: Persists final posterior, confidence, conflict $\kappa$, `ray_ctx_hit` enrichment indicator, and `judge_evidence` rows into D1 (strictly preserving `decision_source = 'analyst_override'` precedence).
  6. `emit-basin-verdict`: Streams an immutable verdict record to `env.VERDICTS_STREAM` → `waf.verdicts` Iceberg table. Analyst overrides from `analyzer.<domain>` also persist to `rule_override_stats` and append directly to `VERDICTS_STREAM` (with transient retry).

### 7.2 `CVEFeedSyncWorkflow` (Cron every 1–4 hours)
- Pulls **CISA KEV** JSON + newly merged **Nuclei `http/cves/`** YAML matchers + external IP threat feeds into D1/KV.
- Powers `CVEIntelJudge` in real time across all accounts without churning 50-account rulesets on every disclosure, and enables 1-click **Zero-Day Retroactive Basin Hunts**.

### 7.3 Calibrated Bayesian Log-Odds Ensemble Math
Full default parameters live in `config/judges/ensemble.yaml` and `config/judges/priors.yaml`.

$$L = L_0(r, z) + \sum_{g=1}^{6} \text{clip}\!\left(\Delta L_g,\; L_g^{\min},\; L_g^{\max}\right), \qquad p = \sigma(L) = \frac{1}{1 + e^{-L}}$$

- **Hierarchical Empirical Bayes Prior $L_0(r, z, \text{path})$:** Starts from ruleset/paranoia-level priors (`0.85` CF Managed CVE, `0.70` CF Managed Generic, `0.55` OWASP PL1, `0.35` OWASP PL2, `0.15` OWASP PL3/4 — derived from actual `owasp_breakdown_json` PL contributions for `949110`) and shrinks smoothly toward non-expiring `rule_override_stats` counts $(N_{\text{TP}}, N_{\text{FP}})$ globally ($m_1 = 8$), per-zone ($m_2 = 5$), and per-zone+path ($m_3 = 3$).
- **FP Tuning & WAF Exception Workbench (`analyzer.<domain>`):**
  - Aggregates FP / Needs-Review candidates by `(zone_name, rule_id, path_template)` with `distinct_ips`, `distinct_asns`, and 7-day TP collision checks (`GET /api/fp-candidates`).
  - Auto-drafts minimal, rule-scoped Cloudflare WAF Exceptions (targeting exact `rule_id` or contributing OWASP sub-rule IDs, never skipping an entire Managed Ruleset) in Wirefilter, Rulesets API JSON, and Terraform formats — automatically adding `cf.bot_management.score ge 50` when TP collisions exist.
  - Simulates per-zone OWASP Paranoia Levels (`PL1–PL4`) and Anomaly Thresholds (`25 / 40 / 60`) over 7 days of additive `owasp_breakdown_json` data (`GET /api/owasp-advisor`), ranking top offending OWASP sub-rules.
- **6 Orthogonal Evidence Groups:**
  1. `AttackScoreJudge` — Cap `[-2.0, +2.5]` (vector-aligned `WAFAttackScore`, abstains on `0`/`100`)
  2. `PayloadHeuristicJudge` + conditional `WorkersAIJudge` — Cap `[-2.5, +3.2]` (interpolated `0.35 / 0.65` when AI runs so the same payload is never double-counted)
  3. `BotAndFingerprintJudge` — Cap `[-2.0, +2.0]` (`BotScore`, `VerifiedBotCategory`, `JSDetectionPassed`, `cf_clearance`, `mTLS`)
  4. `CanaryReputationJudge` — Cap `[-0.2, +3.8]` (log-saturated across distinct canary categories + cross-zone spread; deduplicates same-`RayID` ML canary)
  5. `CVEIntelJudge` — Cap `[0.0, +3.5]` (CISA KEV / Nuclei template match + threat feed IP + `POTENTIAL_ORIGIN_HIT` escalation flag on origin `2xx`)
  6. `PopulationBaselineJudge` — Cap `[-3.5, +2.2]` (distinguishes systematic human FP across diverse ASNs from rotating-proxy botnets where `unique_ips / unique_ja4 >= 20`)
- **Epistemic Confidence & Conflict:**
  $$\eta = \frac{\sum \omega_g r_g}{\sum \omega_g}, \qquad \kappa = 1 - \frac{|\sum \Delta L_g|}{\sum |\Delta L_g| + 0.5}, \qquad C = |2p - 1| \cdot (0.4 + 0.6\eta) \cdot (1 - 0.5\kappa)$$
- **Ordered Verdict Precedence (first match wins):**
  1. Conflict $\kappa \ge 0.55 \implies$ **`NEEDS_REVIEW`**
  2. $p \ge 0.85$ and $C \ge 0.55 \implies$ **`TRUE_POSITIVE`**
  3. $p \ge 0.65$ *(including $p \ge 0.85$ with low confidence)* $\implies$ **`LIKELY_TP`**
  4. $p \le 0.15$ and $\Delta L_5 > 0$ *(CVE intel conflict guard)* $\implies$ **`NEEDS_REVIEW`**
  5. $p \le 0.15$ and $C \ge 0.70 \implies$ **`FALSE_POSITIVE`**
  6. $p \le 0.35$ *(including $p \le 0.15$ with low confidence)* $\implies$ **`LIKELY_FP`**
  7. Otherwise ($0.35 < p < 0.65$) $\implies$ **`NEEDS_REVIEW`**

---

## 8. First-Party Customer Judgement Worker Integration Strategy

Rather than running a customer's existing Judgement Worker as an opaque black-box proxy, we will **analyze its source code and incorporate its logic natively** into this application:

### Standard First-Party `JudgeResult` Contract
```ts
export interface JudgeResult {
  judgeId: string;
  evidenceGroup: 1 | 2 | 3 | 4 | 5 | 6 | 7;
  status: "evaluated" | "abstain";
  llr: number;                // 0 when abstaining
  reliability: number;        // [0, 1]
  features: Record<string, string | number | boolean | null>;
  rationale: string;
}
```

### Customer Judge Ingestion Checklist
1. **Signal Audit & Deduplication:** Map every signal in the customer's Worker against Groups 1–6. Merge overlapping checks (e.g., WAF scores, payload regexes, bot thresholds) into existing judges so signals are never double-counted.
2. **Orthogonal Domain Extraction:** Move genuinely orthogonal customer-specific logic (e.g., internal route catalogs, proprietary auth headers, business-specific allowlists) into a dedicated first-party `WorkerEntrypoint` judge (**Evidence Group 7**) with its own bounded `llr_cap`.
3. **Declarative Configuration:** Externalize customer thresholds, allowlists, and per-rule priors into `config/judges/` with Vitest unit tests preserving every critical edge case.
4. **Shadow-Mode Replay:** Replay historical `waf.firewall_events` + `waf.http_requests` from Basin through the updated ensemble and compare against known analyst labels before promoting weights to production.

---

## 9. Configuration & Deployment Strategy (`cf` CLI First, Terraform/Wrangler Ready)

To support a fast single-account POC (`example.com`) followed by rollout across your organization's preferred IaC toolchain:

- **Tool-Agnostic Specs (`deployments/` + `config/`):** Environment manifests (`deployments/*.yaml`), Canary rules (`config/canaries/*.yaml`), Basin schemas/SQL (`config/basin/`), and Judge parameters (`config/judges/`) contain **zero secrets** and **zero tool lock-in**.
- **POC Toolchain (`cf` CLI):**
  - All Worker packages use `"type": "module"` and programmatic `cloudflare.config.ts` backed by `deployments/load-manifest.mjs` reading `deployments/<WAF_ENV>.yaml` (default: `poc.example.yaml`). Set `WAF_ENV=<env>` or `WAF_MANIFEST=<path>` to target staging/production environments without modifying Worker configs.
  - `cf` CLI commands provision R2, Basin Catalog/Pipelines, D1, Queues, Logpush, and Canary Rulesets.
- **Organization Rollout (Zero Rework):**
  - If your organization standardizes on **Terraform v5.19+** (`cloudflare_r2_data_catalog`, `cloudflare_pipeline_*`, `cloudflare_logpush_job`, `cloudflare_ruleset`), add `infra/terraform/` reading the exact same `deployments/` and `config/` files.
  - If your team prefers **Wrangler**, add a lightweight manifest-to-`wrangler.jsonc` renderer.

---

## 10. Capacity & Efficiency Optimization Levers

Interactive capacity and cost modeling lives in `packages/cost-calculator/`. Key architectural levers that keep compute, storage, and query overhead bounded at multi-account scale:

1. **D1 Population Rollup + Hot `RayID` Cache** — eliminates per-Workflow historical Basin SQL scans.
2. **Security-First Logpush Filter (Native)** — drops clean dynamic `200 OK` traffic before ingestion into Basin Pipelines.
3. **D1 6h Hot Canary IP Summary** — enables O(1) behavioral correlation without repeated lakehouse metadata or scan overhead.
4. **Two-Tier AI Gating + 24h Workflow Retention** — uses `@cf/cloudflare/clef` (calibrated decision probabilities, zero output tokens) first and escalates only unresolved or high-exposure incidents to `@cf/thinkingmachines/inkling-2-small`.
