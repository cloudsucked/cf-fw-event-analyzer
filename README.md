# Cloudflare WAF Analyzer

Self-hosted multi-account Cloudflare WAF telemetry ingestion, HPKE payload decryption, Basin (R2 Iceberg) lakehouse analytics, Bayesian multi-judge incident adjudication, and an interactive Cost & Capacity Calculator.

Built for an organization with multiple Cloudflare accounts and zones to centrally analyze Managed WAF events across its own estate—scaling cleanly from a single-zone POC (`example.com`) to 50+ accounts / 2,000+ zones with zero per-zone Logpush sprawl.

## Architecture Overview

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete blueprint, including:

- **Zero-Sprawl Ingestion:** 2 account-scoped Logpush jobs per source account (`firewall_events` + `security_first`-filtered `http_requests`, including `log`-mode Managed WAF hits via `SecuritySources`) targeting a central streaming Workers ingestion gateway (`logpush.<domain>`) with Secrets Store Bearer auth, byte-bounded Queue batching, and per-slice D1 hot-cache deduplication.
- **HPKE Payload Decryption:** Shared X25519 keyring (`@hpke/core` + `@hpke/dhkem-x25519` + `@hpke/chacha20poly1305`) decrypting WAF Matched Payload Logging inside the Ingestion Worker prior to Basin ingestion.
- **Basin Lakehouse (R2 + Iceberg + Pipelines):** Four immutable Iceberg tables (`waf.firewall_events`, `waf.canary_events`, `waf.http_requests`, `waf.verdicts`) across 3 streams / 3 pipelines (with `firewall_fanout.sql` fanning out to 2 sinks) and D1 hot caches (`hot_ray_context`, `hot_canary_ips`) to eliminate per-incident Basin SQL scan costs.
- **Account-Level Canary Rulesets:** 16 custom Wirefilter canary rules (including optional entitlement-gated IOC/Threat Intel rules that auto-fallback cleanly) + 6 rate-limiting canary rules deployed in passive `log` mode to establish behavioral attacker signals before WAF events are judged.
- **Calibrated Bayesian Ensemble, Two-Tier AI & FP Tuning Workbench:** 6 evidence groups (Vector-aligned WAF Attack Score, Payload Semantics, Client Authenticity / Bot / JA4, Canary Reputation, CVE/KEV Intel, and exact 7-day distinct-IP/ASN Population Consensus) plus a two-tier Workers AI judge (`@cf/cloudflare/clef` → conditional `@cf/thinkingmachines/inkling-2-small`), orchestrated via 60-minute Queue clustering (with `maxConcurrency` & Workflow burst governor), Cloudflare Workflows (with native `concurrency.limit` and zero-concurrency 45s HTTP enrichment wait), D1 Global Read Replication (`withSession`), optional split `HOT_CACHE_DB` / KV health cache / Analytics Engine telemetry, persistent idempotent `rule_override_stats`, auto-drafted scoped WAF Exceptions (Wirefilter / Rulesets API / Terraform), and a per-zone OWASP Paranoia Level & Threshold simulator.

## Repository Layout

```text
.
├── docs/
│   └── ARCHITECTURE.md          # Complete platform architecture, math, SQL, and onboarding guide
├── db/
│   ├── migrations/              # D1 hot operational store migrations (0001..0009)
│   └── hot-cache-schema.sql     # Optional Level-2 split HOT_CACHE_DB schema (hot_ray_context, hot_canary_ips)
├── deployments/
│   ├── schema.json              # JSON Schema for tool-agnostic deployment manifests
│   ├── load-manifest.mjs        # Shared manifest loader read by all packages/*/cloudflare.config.ts
│   ├── poc.example.yaml         # POC environment manifest template (example.com)
│   └── organization.example.yaml # Multi-account organization manifest template
├── onboarding/                   # Standalone account onboarding kit (Bash + Terraform + Logpush/Canary JSONs)
├── config/
│   ├── basin/                   # Basin Pipelines stream schemas (JSON) & fan-out SQL
│   ├── canaries/                # Account-level Custom & Rate Limiting Canary rules (YAML)
│   └── judges/                  # Bayesian log-odds priors & ensemble verdict thresholds (YAML)
└── packages/
    ├── shared/                  # Shared Basin/Logpush types, judge-config, HPKE v3 decryptor, OWASP breakdown, normalizers
    ├── ingest-worker/           # Streaming Logpush ingest gateway (logpush.example.com), HPKE decrypt, D1 hot caches, Basin & Queue fan-out
    ├── judge-engine/            # 60-min Queue clustering, 6-group Bayesian ensemble + Two-Tier Clef/Inkling AI, IncidentJudgement & CVEFeedSync Workflows
    ├── dashboard/               # Analyst Console SPA + FP Tuning & WAF Exception Workbench (analyzer.example.com, Cloudflare Access + RS256 JWT verified)
    ├── admin-dashboard/         # Live Ops, Enrichment/Calibration KPIs & Onboarding Admin Console (admin.example.com, Cloudflare Access + RS256 JWT verified)
    └── cost-calculator/         # Interactive Cost & Capacity Calculator (calculator.example.com, Cloudflare Access protected)
```

## Configuration Before Deploying

All account-specific IDs, domains, and keys are templatized with placeholders in **`deployments/poc.example.yaml`** (and `deployments/organization.example.yaml`). Every Worker's `cloudflare.config.ts` loads its bindings automatically via `deployments/load-manifest.mjs` (`WAF_ENV=poc.example` by default, or pass `WAF_ENV=<your-env>` / `WAF_MANIFEST=<path>`). Before deploying to your Cloudflare account, populate these placeholders in your deployment manifest and `onboarding/`:

| Placeholder | Description |
| --- | --- |
| `<YOUR_CLOUDFLARE_ACCOUNT_ID>` | Central control-plane Cloudflare Account ID (32-char hex) |
| `<YOUR_CONTROL_PLANE_ZONE_ID>` | Dedicated control-plane zone ID (must not send Logpush back to itself) |
| `example.com` | Control-plane base domain (`logpush.`, `analyzer.`, `admin.`, `calculator.`) |
| `<YOUR_D1_DATABASE_ID>` | Provisioned D1 database ID (`waf-analyzer-ops`) |
| `<YOUR_SECRETS_STORE_ID>` | Cloudflare Secrets Store ID holding runtime secrets |
| `<YOUR_FIREWALL_STREAM_ID>` / `<YOUR_HTTP_STREAM_ID>` / `<YOUR_VERDICTS_STREAM_ID>` | Cloudflare Pipelines stream IDs feeding R2 / Basin Iceberg |
| `<YOUR_TEAM_NAME>.cloudflareaccess.com` | Cloudflare Zero Trust Access team domain |
| `<YOUR_ANALYST_ACCESS_AUD>` / `<YOUR_ADMIN_ACCESS_AUD>` | Access Application `AUD` tags for Analyst & Admin consoles |
| `<YOUR_HPKE_PUBLIC_KEY_BASE64>` | Shared X25519 HPKE public key for WAF Matched Payload Logging |

## Quick Start

Requires Node.js 20+ and npm 10+.

```bash
# Install workspace dependencies
npm install

# Run the interactive Cost & Capacity Calculator locally
npm run dev

# Run all workspace unit tests, typechecks, and builds
npm run test
npm run typecheck
npm run build
```

## Deploying (`cf` CLI)

Each Cloudflare Worker / app uses `cloudflare.config.ts` with `cf deploy`:

```bash
npm run deploy:calculator   # calculator.example.com (Access protected)
npm run deploy:ingest       # logpush.example.com (Logpush bearer auth)
npm run deploy:judge        # waf-analyzer-judge (Queue consumer + Workflows + RPC)
npm run deploy:dashboard    # analyzer.example.com (Access + in-Worker RS256 JWT)
npm run deploy:admin        # admin.example.com (Access + in-Worker RS256 JWT)
```
