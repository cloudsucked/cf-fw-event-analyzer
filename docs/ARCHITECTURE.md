# Cloudflare WAF Analyzer Platform — Architecture & Design Blueprint

> **POC Account:** `My Org (POC)` (`<YOUR_CLOUDFLARE_ACCOUNT_ID>`)  
> **POC Zone:** `example.com` (`<YOUR_CONTROL_PLANE_ZONE_ID>`)  
> **Target Scale:** Single-zone POC to 50+ accounts / 2,000+ zones  
> **Last Verified Against Cloudflare Docs:** November 2026

---

## 1. Executive Summary

The **WAF Analyzer** is a multi-account security telemetry and automated True Positive / False Positive (TP/FP) triage platform built natively on the Cloudflare Developer Platform.

Source Enterprise accounts stream account-scoped `firewall_events` and filtered `http_requests` via Logpush to a central collector Worker (`logpush.<domain>`). The collector streams, decompresses, decrypts HPKE WAF matched payloads, writes columnar Iceberg tables via **Basin Pipelines** into **Basin Catalog (R2)**, and routes Managed WAF events through a **Triage Queue** and zone-sharded **Incident Coalescer Durable Objects** into durable **Cloudflare Workflows**.

Each coalesced WAF incident is evaluated by an ensemble of first-party RPC **Judgement Workers** (Attack Score, Payload Heuristics, Bot/JA4 Authenticity, Cross-Account Canary Reputation, CVE/IOC Intelligence, Population Consensus, and conditional Workers AI reasoning), producing calibrated TP/FP probabilities, epistemic confidence scores, explainable log-odds attribution, auto-drafted WAF Exception expressions, and a human override feedback loop via the **Analyzer Dashboard** (`analyzer.<domain>`).

---

## 2. Verified Cloudflare Platform Constraints

All architectural choices below are grounded in verified Cloudflare platform behavior:

1. **Account-Scoped Logpush (`firewall_events` & `http_requests`):** Both datasets support account-scoped Logpush jobs with `ZoneName` included, reducing job count from `2 × zones` (up to 4,000 jobs) down to **`2 × accounts`** (10 jobs for 5 accounts; 100 jobs for 50 accounts).
2. **Cross-Account `http_requests` → Basin Ingest:**
   - Logpush's native *Basin Pipelines* destination is single-account only and does not support cross-account fan-in for account-scoped `http_requests`.
   - Basin Pipelines HTTP endpoints require JSON arrays (`[...]`, max **5 MB** per request), whereas Logpush HTTP pushes **gzipped NDJSON** (plus an uncompressed `{"content":"tests"}` probe during job validation).
   - **Solution:** `logpush.<domain>` exposes both `POST /v1/firewall-events` and `POST /v1/http-requests`, streaming into Basin Pipeline Worker bindings (**1 GB/s per stream**).
3. **Signal Asymmetry (`firewall_events` vs `http_requests`):**
   - `firewall_events` includes `WAFAttackScore`, `WAFSQLiAttackScore`, `WAFXSSAttackScore`, `WAFRCEAttackScore`, `WAFRequestSignatureCategories`, `WAFRequestSignatureRefs`, `Action`, `Source`, `RuleID`, `Ref`, `MatchIndex`, `LeakedCredentialCheckResult`, and `Metadata.encrypted_matched_data`.
   - `firewall_events` **omits** `BotScore`, `BotScoreSrc`, `BotDetectionIDs`, `BotDetectionTags`, `BotTags`, `VerifiedBotCategory`, `JA3Hash`, `JA4`, `JA4Signals`, `JSDetectionPassed`, and `ClientMTLSAuthStatus` — all of which live exclusively in `http_requests` and are correlated by `RayID` / `ClientIP` / `JA4`.
4. **Basin Limits & Read-Only Semantics:**
   - Account quotas: **20 streams, 20 sinks, 20 pipelines max** → all source accounts across the organization share unified Iceberg tables (`account_id`, `zone_name`, `event_date`).
   - Basin Catalog Iceberg sinks enforce a **minimum 60-second `roll-interval`** (typical end-to-end availability ~90–150s).
   - Stream schemas and Pipeline SQL are **immutable after creation**; design top-level pruning columns and an `extra_json` escape hatch upfront.
   - **Basin SQL** is strictly **read-only** (`SELECT`/`WITH`/`EXPLAIN`/`SHOW`/`DESCRIBE`), bills `$0.0025/GB` compressed scanned with a **10 MB per-query floor**, and budget-gates exact `COUNT(DISTINCT)` / `MEDIAN` / unfiltered multi-way joins.
5. **Workflows Limits & Billing:**
   - Creation rate: **100/sec per Workflow** (300/sec account). Concurrency: **50,000 running**, **unlimited `waiting`** (`step.sleep` and `step.waitForEvent` consume **0** concurrency slots).
   - Billing: `$0.80 / 100k steps` (500k included) + `$0.20/GB-mo` state storage (set `default_retention: "24 hours"` since durable verdicts live in D1 + `waf.verdicts`).
   - **Solution:** Never create 1 Workflow per raw firewall event. Coalesce bursts into incident clusters via `IncidentCoalescer` Durable Objects.

---

## 3. System Architecture Topology

```txt
  SOURCE ACCOUNTS (1 -> 50+ ACCOUNTS / 1 -> 2,000+ ZONES)         CENTRAL ACCOUNT (CONTROL PLANE)
┌────────────────────────────────────────────────────────┐   ┌────────────────────────────────────────────────────────────┐
│ Account-Level Canary Custom Ruleset    (action = log)  │   │          logpush.<domain> (Ingestion Worker)               │
│ Account-Level Canary Rate-Limit Ruleset(action = log)  │   │ • Per-account Bearer token -> verified account_id          │
│ Managed Rulesets + Shared X25519 HPKE Payload Logging  │   │ • Streaming DecompressionStream("gzip") + NDJSON parser    │
├────────────────────────────────────────────────────────┤   │ • Cached WebCrypto HPKE decrypt (encrypted_matched_data)   │
│ Account Logpush #1: firewall_events                    │   │ • Writes hot RayID (security rows) + hot Canary IPs -> D1  │
│  filter_attack_traffic: true  ─────────────────────────┼──►│ • Chunks <=3.5MB -> env.FIREWALL_STREAM / env.HTTP_STREAM  │
│ Account Logpush #2: http_requests                      │   └──────────┬─────────────────────────────────┬───────────────┘
│  filter_attack_traffic: true + Security-First filter ──┼──►           │                                 │ Managed WAF hits
└────────────────────────────────────────────────────────┘              ▼                                 ▼
                                                             ┌───────────────────────┐         ┌──────────────────────┐
                                                             │    Basin Pipelines    │         │     Triage Queue     │
                                                             │ (3 Streams, 4 Sinks,  │         │ (40-50 events / msg) │
                                                             │  3 Pipelines total)   │         └──────────┬───────────┘
                                                             └──────────┬────────────┘                    ▼
                                                                        ▼                      ┌──────────────────────┐
                                                             ┌───────────────────────┐         │  IncidentCoalescer   │
                                                             │ Basin Catalog (R2)    │         │  Durable Object      │
                                                             │ • waf.firewall_events │         │  (1 DO / zone)       │
                                                             │ • waf.canary_events   │         └──────────┬───────────┘
                                                             │ • waf.http_requests   │                    │ Unique cluster
                                                             │ • waf.verdicts        │                    ▼
                                                             └──────────▲────────────┘         ┌──────────────────────────────┐
                                                                        │ Basin SQL            │    InvestigationWorkflow     │
                   ┌────────────────────────────────────────────────────┤ (Rollups, Hunts,     │ 1. Tier-1 RPC Judges         │
                   │                                                    │  Ad-Hoc Explorer)    │ 2. step.sleep("2 minutes")   │
         ┌─────────┴────────────┐                                       │                      │ 3. Hot D1 + Basin Enrichment │
         │  CVEFeedSyncWorkflow │ (Cron: CISA KEV + Nuclei CVEs +       │                      │ 4. Tier-2 RPC Judges         │
         │  + Retroactive Hunt  │  CF Intel -> D1/KV IOC store)         │                      │ 5. Conditional Workers AI    │
         └─────────┬────────────┘                                       │                      │ 6. Ensemble -> D1 + Basin    │
                   │                                                    │                      │ 7. waitForEvent (Override)   │
                   ▼                                                    │                      └──────────────┬───────────────┘
         ┌──────────────────────┐                                       │                                     ▼
         │  D1 Operational DB   │◄──────────────────────────────────────┴─────────────────────────────────────┘
         │  • incidents         │   • 15-min population baseline rollups
         │  • judge_votes       │   • 1h hot RayID security cache
         │  • human_overrides   │   • 6h hot Canary IP summary
         │  • cve_iocs / priors │   • account registry & token hashes
         └──────────▲───────────┘
                    │
         ┌──────────┴───────────┐
         │  analyzer.<domain>   │  (Dashboard SPA + API Worker behind Cloudflare Access)
         └──────────────────────┘
```

---

## 4. Source Account Configuration

### 4.1 Account-Scoped Logpush Jobs (2 per Source Account)
Use native **Logpush Filters (`filter`)** (free on Enterprise) + `filter_attack_traffic: true` (drops L7 DDoS floods before delivery) instead of paid Logpush SQL Transformers (`$0.04/GB` raw input).

1. **`firewall_events` → `https://logpush.<domain>/v1/firewall-events?header_X-Ingest-Token=<TOKEN>`**
   - `filter_attack_traffic: true`, `max_upload_bytes: 25000000`, `max_upload_records: 25000`, `timestamp_format: "rfc3339"`.
   - Includes `ZoneName`, `Metadata`, `Ref`, `MatchIndex`, `WAFAttackScore`, `WAFSQLiAttackScore`, `WAFXSSAttackScore`, `WAFRCEAttackScore`, `WAFRequestSignatureCategories`, `WAFRequestSignatureRefs`, `LeakedCredentialCheckResult`, `AISecurityInjectionScore`.

2. **`http_requests` → `https://logpush.<domain>/v1/http-requests?header_X-Ingest-Token=<TOKEN>`**
   - `filter_attack_traffic: true`, projected to the ~32 security/fingerprint fields in `config/basin/http_requests.schema.json`.
   - **Recommended `security_first` Logpush Filter** (~95% volume reduction vs raw traffic, cutting Basin Pipelines costs by ~75% while excluding unscored `0` rows):
     ```json
     {
       "where": {
         "or": [
           { "key": "SecurityAction", "operator": "!eq", "value": "" },
           { "and": [{ "key": "BotScore", "operator": "gt", "value": 0 }, { "key": "BotScore", "operator": "lt", "value": 30 }] },
           { "and": [{ "key": "WAFAttackScore", "operator": "gt", "value": 0 }, { "key": "WAFAttackScore", "operator": "leq", "value": 80 }] },
           { "key": "EdgeResponseStatus", "operator": "geq", "value": 400 }
         ]
       }
     }
     ```
   - *Note on `0` scores & `log`-only rules:* `WAFAttackScore == 0` and `BotScore == 0` indicate unscored traffic and **must** be excluded (`gt: 0`) so static/unscored `200 OK` traffic doesn't bypass the filter. Because `SecurityAction` only populates for terminating actions (`block`, `managedChallenge`, etc.), Managed WAF rules running in non-terminating `log` mode with clean scores (`WAFAttackScore > 80` and `BotScore >= 30`) will not match `security_first` unless `dynamic_only` mode is used instead.

### 4.2 Account-Level Canary Rulesets
Deployed once per Enterprise account (`cf.zone.plan eq "ENT"`) in `http_request_firewall_custom` and `http_ratelimit` — **all using `action = "log"`** (non-terminating so requests still reach WAF Attack Score & Managed Rulesets).

Full machine-readable expressions live in:
- `config/canaries/custom-rules.yaml` (16 rules covering Honeypot/Recon, Scanner Tooling, Evasion including split `7a` traversal/double-encoding `crit` vs `7b` single `%2f`/`%5c` in `raw.http.request.uri.path` `med`, Native ML/Bot signals, Cloudforce One `cf.intel.ip.*`, Managed IP Lists `$cf.malware`/`$cf.botnetcc`/`$cf.open_proxies`, and Rolling KEV/CVE signatures)
- `config/canaries/ratelimit-rules.yaml` (6 stateful velocity rules covering 404 dir-busting, 403 WAF probing, 401/429 stuffing, low-WAF-score velocity, `JA4` proxy-rotation fuzzing, and origin 5xx induction)

Rules declare `requires_entitlement` tags (`bot_management`, `cloudforce_one_intel`, `advanced_managed_lists`, `leaked_credentials`) so accounts without a specific add-on cleanly skip incompatible rules.

### 4.3 Shared WAF Payload Encryption Keypair (HPKE)
- Single X25519 HPKE keypair generated via `matched-data-cli` and configured across source accounts.
- Private key stored in **Cloudflare Secrets Store** as a JSON keyring (`{"current": "<b64>", "previous": "<b64>"}`) for zero-downtime key rotation across accounts.
- Decryption uses `@hpke/core`, `@hpke/dhkem-x25519`, `@hpke/chacha20poly1305` (backed by `workerd`'s native C++ WebCrypto) with module-scoped `CryptoKey` caching.

---

## 5. Ingestion Worker (`logpush.<domain>`)

1. **Zone WAF Protection on Collector Host:**
   - Custom rule on `logpush.<domain>` skips Managed WAF rules *(mandatory: log lines contain raw SQLi/XSS payloads that would otherwise trigger the collector's own WAF)* and rejects requests missing `X-Ingest-Token`.
2. **Source Account Authentication & Probe Handling:**
   - Maps `X-Ingest-Token` → verified `account_id` (cached in isolate memory, backed by D1).
   - Responds `200 OK` immediately to Logpush's `{"content":"tests"}` destination validation probe.
3. **Constant-Memory Streaming Pipeline (`< 35 MB` isolate RAM):**
   - `req.body` → `DecompressionStream("gzip")` → `TextDecoderStream` → NDJSON line splitter.
   - Normalizes `event_date`, `path_template` (UUIDs/integers → `:id`), and `canary_category`/`canary_severity` from `Ref`.
   - Decrypts `Metadata.encrypted_matched_data` *only* when present.
   - Flushes chunks of `<= 2,000 rows` or `<= 3.5 MB` to `env.FIREWALL_STREAM.send()` / `env.HTTP_STREAM.send()` (below Basin's 5 MB cap).
4. **Hot-Path D1 Caches & Triage Fan-Out (In-Batch Deduplicated):**
   - Deduplicates security-tagged `http_requests` (`SecurityRuleID !== "" || (SecurityRuleIDs?.length ?? 0) > 0`) by `(zone_name, rule_id, client_ip)` within each Logpush batch before writing to D1's 1-hour TTL `hot_ray_context` table, keeping D1 write volume proportional to unique incidents rather than raw scanner floods.
   - Aggregates `canary:*` events per `(client_ip, canary_category)` within each batch before upserting D1's 6-hour rolling `hot_canary_ips` summary.
   - Packs 40–50 Managed WAF events per message into `env.TRIAGE_QUEUE.sendBatch()`.
   - **D1 Capacity Guard (10 GB per-DB hard limit):** Retain a rolling **7-day hot operational window** in D1 (full 30d+ history lives in Basin `waf.verdicts`), and shard D1 databases per source account once projected single-DB hot storage exceeds `7 GB` (Workers Paid includes 100,000 D1 databases free).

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

### 7.1 Incident Coalescing & `InvestigationWorkflow`
- **`IncidentCoalescer` Durable Object (SQLite, sharded `1 DO per zone`):**
  - Fingerprints events by `SHA256(account_id | zone_name | rule_id | method | path_template | matched_var)`.
  - Deduplicates scanner floods within a 10-minute window into 1 Workflow instance while incrementing `event_count` and storing up to 5 diverse sample `RayID`s.
- **`InvestigationWorkflow` Steps (5–6 steps, `default_retention: "24 hours"`):**
  1. `tier1-instant-judges`: Parallel RPC calls to `AttackScoreJudge` + `PayloadHeuristicJudge` + `CVEIntelJudge`.
  2. `step.sleep("wait-for-enrichment", "2 minutes")` *(0 concurrency slots consumed)*.
  3. `load-enrichment-context`: Reads D1 `hot_ray_context`, `hot_canary_ips`, and 24h population rollup (falls back to Basin SQL only on cache miss).
  4. `tier2-enriched-judges`: Parallel RPC calls to `BotAndFingerprintJudge` + `CanaryReputationJudge` + `PopulationBaselineJudge`.
  5. `tier3-workers-ai-judge` *(Conditional)*: Triggered only when `matched_data_decrypted` exists AND pre-LLM probability is uncertain (`0.20 <= p_pre <= 0.80`) OR directional conflict `kappa >= 0.45`. Uses `@cf/google/gemma-4-26b-a4b-it` (or `@cf/meta/llama-3.3-70b-instruct-fp8-fast`) via AI Gateway with strict JSON schema output.
  6. `persist-verdict`: Computes ensemble posterior + confidence, writes to D1 + `env.VERDICTS_STREAM`, auto-drafts WAF Skip expression for high-confidence FPs.
  7. `step.waitForEvent("analyst-decision", { timeout: "7 days" })` *(only for `NEEDS_REVIEW` / `LIKELY_FP` review items; 0 concurrency slots)*.

### 7.2 `CVEFeedSyncWorkflow` (Cron every 1–4 hours)
- Pulls **CISA KEV** JSON + newly merged **Nuclei `http/cves/`** YAML matchers + external IP threat feeds into D1/KV.
- Powers `CVEIntelJudge` in real time across all accounts without churning 50-account rulesets on every disclosure, and enables 1-click **Zero-Day Retroactive Basin Hunts**.

### 7.3 Calibrated Bayesian Log-Odds Ensemble Math
Full default parameters live in `config/judges/ensemble.yaml` and `config/judges/priors.yaml`.

$$L = L_0(r, z) + \sum_{g=1}^{6} \text{clip}\!\left(\Delta L_g,\; L_g^{\min},\; L_g^{\max}\right), \qquad p = \sigma(L) = \frac{1}{1 + e^{-L}}$$

- **Hierarchical Empirical Bayes Prior $L_0(r, z)$:** Starts from ruleset/paranoia-level priors (`0.85` CF Managed CVE, `0.70` CF Managed Generic, `0.55` OWASP PL1, `0.35` OWASP PL2, `0.15` OWASP PL3/4) and shrinks smoothly toward human override counts $(N_{\text{TP}}, N_{\text{FP}})$ globally ($m_1 = 8$) and per-zone ($m_2 = 5$).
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

## 8. First-Party Organization Judgement Logic Integration

Rather than running existing org-specific judgement logic as an opaque black-box proxy, analyze and incorporate custom domain rules natively into this application:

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

### Custom Judge Integration Checklist
1. **Signal Audit & Deduplication:** Map every custom signal against Groups 1–6. Merge overlapping checks (e.g., WAF scores, payload regexes, bot thresholds) into existing judges so signals are never double-counted.
2. **Orthogonal Domain Extraction:** Place genuinely orthogonal organization-specific logic (e.g., internal route catalogs, proprietary auth headers, business-specific allowlists) into a dedicated first-party `WorkerEntrypoint` judge (**Evidence Group 7**) with its own bounded `llr_cap`.
3. **Declarative Configuration:** Externalize thresholds, allowlists, and per-rule priors into `config/judges/` with Vitest unit tests preserving every critical edge case.
4. **Shadow-Mode Replay:** Replay historical `waf.firewall_events` + `waf.http_requests` from Basin through the updated ensemble and compare against known analyst labels before promoting weights to production.

---

## 9. Configuration & Deployment Strategy (`cf` CLI First, Terraform/Wrangler Ready)

To support a fast single-account POC (`example.com`) followed by rollout across your organization's preferred IaC toolchain:

- **Tool-Agnostic Specs (`deployments/` + `config/`):** Environment manifests (`deployments/*.yaml`), Canary rules (`config/canaries/*.yaml`), Basin schemas/SQL (`config/basin/`), and Judge parameters (`config/judges/`) contain **zero secrets** and **zero tool lock-in**.
- **POC Toolchain (`cf` CLI):**
  - All Worker packages use `"type": "module"` and programmatic `cloudflare.config.ts` (`defineConfig(({ mode }) => ...)` reading `deployments/<mode>.yaml` + `.generated/<mode>.infra.json`).
  - `cf` CLI commands provision R2, Basin Catalog/Pipelines, D1, Queues, Logpush, and Canary Rulesets for initial rollout.
- **Enterprise IaC Portability (Zero Rework):**
  - If your organization standardizes on **Terraform v5.19+** (`cloudflare_r2_data_catalog`, `cloudflare_pipeline_*`, `cloudflare_logpush_job`, `cloudflare_ruleset`), add `infra/terraform/` reading the exact same `deployments/` and `config/` files.
  - If your team prefers **Wrangler**, add a lightweight manifest-to-`wrangler.jsonc` renderer.

---

## 10. Capacity & Efficiency Optimization Levers

Interactive capacity and cost modeling lives in `packages/cost-calculator/`. Key architectural levers that keep compute, storage, and query overhead bounded at multi-account scale:

1. **D1 Population Rollup + Hot `RayID` Cache** — eliminates per-Workflow historical Basin SQL scans.
2. **Security-First Logpush Filter (Native)** — drops clean dynamic `200 OK` traffic before ingestion into Basin Pipelines.
3. **D1 6h Hot Canary IP Summary** — enables O(1) behavioral correlation without repeated lakehouse metadata or scan overhead.
4. **Two-Tier AI Gating + 24h Workflow Retention** — uses `@cf/cloudflare/clef` (calibrated decision probabilities, zero output tokens) first and escalates only unresolved or high-exposure incidents to `@cf/thinkingmachines/inkling-2-small`.
