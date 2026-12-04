# Cloudflare WAF Analyzer — Account Onboarding Kit

This self-contained package connects any Cloudflare account in your organization to your central **WAF Analyzer** (`https://logpush.example.com`). It makes **zero blocking changes** to your production traffic—every canary rule runs in passive `log` mode, and existing WAF Managed / OWASP overrides are preserved verbatim.

## What Gets Configured

| Component | Purpose | Traffic Impact |
| :--- | :--- | :--- |
| **1. Logpush: `firewall_events`** | Streams WAF Managed, Canary, and security events to the Analyzer. | None (out-of-band logs) |
| **2. Logpush: `http_requests` (`security_first`)** | Streams Bot Score, JA4, JS Detection, mTLS, and origin status for security/error/Managed-WAF (`log` & `block`) requests (~95% of clean non-WAF traffic filtered out before delivery). | None (out-of-band logs) |
| **3. WAF Matched Payload Logging Key** | Registers our shared X25519 **public** key on your Cloudflare Managed & OWASP rulesets so matched exploit payloads can be decrypted by the Analyzer. | None (logs only) |
| **4. Passive Canary Rulesets (16 Custom + 6 Rate-Limit)** | Account-level `log`-only rules detecting recon (`.env`/`.git`), offensive scanners, encoding evasion, KEV/CVE probes, optional threat-intel/IOC lists, and 404/403/401 bursts to boost attacker confidence scoring. | **None (`action: log`)** |

---

## Prerequisites

1. **Tools** (for CLI setup): `bash`, `curl`, and `jq`. *(Or Terraform `>= 1.6` if using `terraform/`.)*
2. **Ingest Secret**: Provided out-of-band by your WAF Analyzer administrator (`INGEST_SECRET`).
3. **Cloudflare API Token** scoped to the **target account being onboarded** with:
   - **Account** → `Logs` : **Edit**
   - **Account** → `Account WAF` : **Edit** *(for account-level canary rulesets & root managed ruleset)*
   - **Zone** → `Zone` : **Read**
   - **Zone** → `Logs` : **Edit** *(fallback if account-level Logpush is not entitled)*
   - **Zone** → `Firewall Services` : **Edit** & `Zone WAF` : **Edit** *(for Matched Payload Logging public key)*

---

## Quick Start (Recommended — Automated Bash Script)

```bash
# 1. Copy and fill in your credentials & options
cp onboard.env.example onboard.env
$EDITOR onboard.env

# 2. Preview every API call without mutating anything
DRY_RUN=1 ./onboard.sh

# 3. Run onboarding (idempotent — safe to re-run anytime)
./onboard.sh

# 4. Verify all components are healthy and active
./verify.sh
```

> **Note:** `onboard.env` is ignored by git and never needs to be shared. Delete it after onboarding if preferred.

### Common Options (`onboard.env`)

- `ZONES="example.com,api.example.com"` — onboard only specific zones (default: all active zones in the account).
- `EXCLUDE_ZONES="staging.example.com"` — skip specific zones.
- `SKIP_PAYLOAD_KEY=1` — skip attaching the WAF Matched Payload Logging public key.
- `SKIP_CANARIES=1` — skip deploying the passive Custom & Rate-Limit Canary rulesets.
- `SKIP_RATE_LIMIT_CANARIES=1` — deploy Custom Canaries only (skip `http_ratelimit` ruleset).

---

## Option B — Terraform

If your team manages Cloudflare declaratively via Terraform (`cloudflare/cloudflare ~> 5.0`), see [`terraform/`](./terraform/):

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
$EDITOR terraform.tfvars
terraform init
terraform plan
terraform apply
```

---

## Option C — Manual / Reference Configs

- Logpush job definitions: [`logpush/firewall-events.json`](./logpush/firewall-events.json) and [`logpush/http-requests-security.json`](./logpush/http-requests-security.json)
- Canary ruleset definitions: [`rulesets/canary-custom-rules.json`](./rulesets/canary-custom-rules.json) and [`rulesets/canary-rate-limit-rules.json`](./rulesets/canary-rate-limit-rules.json)
- Shared WAF Matched Payload Logging **public** key (X25519):
  ```text
  <YOUR_HPKE_PUBLIC_KEY_BASE64>
  ```

---

## Verification & Rollback

- **Verify health:** `./verify.sh` checks ingest endpoint reachability, Logpush job status, WAF Matched Payload Logging keys across Managed/OWASP rulesets, and Canary ruleset deployment.
- **Clean rollback / offboard:** `./offboard.sh` (supports `DRY_RUN=1`) removes **only** the Logpush jobs and passive Canary rulesets created by this package without touching any of your existing WAF rules or overrides.

---

## Dashboard Access

Once onboarded, share the email addresses of your SecOps analysts with your WAF Analyzer administrator so they can be added to the Zero Trust Access policy for **https://analyzer.example.com**.
