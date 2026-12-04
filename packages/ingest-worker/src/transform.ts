import {
  type BasinFirewallEventRow,
  type BasinHttpRequestRow,
  type HpkeDecryptor,
  OWASP_CRS_RULESET_ID,
  OWASP_INBOUND_ANOMALY_RULE_ID,
  type OwaspRuleContribution,
  type RawFirewallEvent,
  type RawHttpRequestEvent,
  type TriageEventItem,
  extractMatchedLocations,
  higherSeverity,
  normalizePathTemplate,
  parseCanaryRef,
  resolveManagedRulesetName,
  toEventDate,
  toIsoTimestamp,
} from "@firewall-analyzer/shared";

export interface CanaryRollupItem {
  client_ip: string;
  canary_category: string;
  max_severity: string;
  hit_count: number;
  zones: Set<string>;
  last_rule_ref: string | null;
  first_seen_ts: string;
  last_seen_ts: string;
}

export interface HotRayContextItem {
  ray_id: string;
  dedup_key: string;
  account_id: string;
  zone_name: string;
  rule_id: string;
  client_ip: string;
  event_ts: string;
  bot_score: number | null;
  bot_score_src: string | null;
  bot_detection_ids_json: string | null;
  bot_detection_tags_json: string | null;
  bot_tags_json: string | null;
  verified_bot_category: string | null;
  ja3_hash: string | null;
  ja4: string | null;
  ja4_signals_json: string | null;
  js_detection_passed: string | null;
  mtls_status: string | null;
  waf_attack_score: number | null;
  edge_response_status: number | null;
  origin_response_status: number | null;
}

function asOptionalInt(val: unknown): number | null {
  if (typeof val === "number" && Number.isFinite(val)) return Math.trunc(val);
  if (typeof val === "string" && val.trim() !== "") {
    const n = Number(val);
    if (Number.isFinite(n)) return Math.trunc(n);
  }
  return null;
}

function asOptionalString(val: unknown): string | null {
  if (typeof val === "string" && val.length > 0) return val;
  return null;
}

function asOptionalStringArray(val: unknown): string[] | null {
  if (!Array.isArray(val)) return null;
  const out = val.filter((v): v is string => typeof v === "string" && v.length > 0);
  return out.length > 0 ? out : null;
}

function asOptionalIntArray(val: unknown): number[] | null {
  if (!Array.isArray(val)) return null;
  const out = val
    .map((v) => asOptionalInt(v))
    .filter((v): v is number => v !== null);
  return out.length > 0 ? out : null;
}

/**
 * Determines whether a firewall event should be forwarded to the Phase 2
 * Incident Judgement Queue.
 * STRICT SCOPE: Only Cloudflare WAF Managed Ruleset triggers (Cloudflare Managed / OWASP)
 * are investigated as verdicts. Custom rules, rate-limit rules, and canaries still stream
 * to Basin `waf.firewall_events` and enrich D1 `hot_canary_ips`, but never spawn verdicts.
 */
export function isManagedWafSource(source: string | null | undefined): boolean {
  const src = (source ?? "").trim().toLowerCase();
  return src === "firewallmanaged" || src === "waf" || src === "managed" || src === "firewall_managed";
}

// Non-WAF Cloudflare managed rulesets that still emit Source="firewallManaged"
// (e.g. AI Crawl Control / Bot Preference Sync) — archive to Basin, skip WAF triage.
const NON_WAF_MANAGED_RULESET_IDS = new Set<string>([
  "3e677e63d4e9479382576f3fa66279e7", // Cloudflare AI Crawl Control / Bot Preference Sync
]);

export function shouldEnqueueForTriage(row: BasinFirewallEventRow): boolean {
  if (!isManagedWafSource(row.source)) return false;
  if (row.ruleset_id && NON_WAF_MANAGED_RULESET_IDS.has(row.ruleset_id)) return false;
  if (row.description && /bot preference sync|ai training crawlers/i.test(row.description)) {
    return false;
  }
  return true;
}

export interface OwaspUploadState {
  subrulesByRay: Map<string, OwaspRuleContribution[]>;
  totalsByRay: Map<string, { score: number | null; threshold: number | null }>;
  seenTerminalRays: Set<string>;
  deferredScoreItems: Map<string, TriageEventItem[]>;
}

export function createOwaspUploadState(): OwaspUploadState {
  return {
    subrulesByRay: new Map(),
    totalsByRay: new Map(),
    seenTerminalRays: new Set(),
    deferredScoreItems: new Map(),
  };
}

/**
 * Flushes any deferred OWASP `action="score"` items whose RayID never received
 * a terminal 949110 event across all slices of an upload.
 */
export function flushDeferredOwaspTriageItems(state: OwaspUploadState): TriageEventItem[] {
  const out: TriageEventItem[] = [];
  for (const [rayKey, items] of state.deferredScoreItems.entries()) {
    if (state.seenTerminalRays.has(rayKey)) continue;
    const subrules = state.subrulesByRay.get(rayKey);
    const totals = state.totalsByRay.get(rayKey);
    for (const item of items) {
      if (subrules && subrules.length > 0 && !item.owasp_subrules) {
        item.owasp_subrules = subrules;
      }
      if (totals) {
        item.owasp_score = item.owasp_score ?? totals.score;
        item.owasp_threshold = item.owasp_threshold ?? totals.threshold;
      }
      out.push(item);
    }
  }
  state.deferredScoreItems.clear();
  return out;
}

export interface TransformFirewallOptions {
  /** Shared per-upload OWASP state for folding score sub-rules across slice boundaries */
  owaspState?: OwaspUploadState;
  /** Shared per-upload ciphertext->plaintext cache to avoid repeated pure-JS ChaCha20 work */
  decryptCache?: Map<string, string | null>;
  /** Hard cap on unique HPKE decryptions per slice to protect Worker CPU budget (default: 400) */
  maxDecrypts?: number;
}

export async function transformFirewallBatch(
  events: RawFirewallEvent[],
  accountIdFallback: string,
  decryptor: HpkeDecryptor | null,
  options?: TransformFirewallOptions,
): Promise<{
  basinRows: BasinFirewallEventRow[];
  canaryRollups: CanaryRollupItem[];
  triageItems: TriageEventItem[];
  decryptedCount: number;
  decryptFailedCount: number;
  decryptSkippedCount: number;
}> {
  const basinRows: BasinFirewallEventRow[] = [];
  const canaryMap = new Map<string, CanaryRollupItem>();
  const rawTriageItems: TriageEventItem[] = [];
  const owaspState = options?.owaspState;
  const owaspSubrulesByRay = owaspState?.subrulesByRay ?? new Map<string, OwaspRuleContribution[]>();
  const owaspTotalsByRay =
    owaspState?.totalsByRay ?? new Map<string, { score: number | null; threshold: number | null }>();
  const decryptCache = options?.decryptCache ?? new Map<string, string | null>();
  const maxDecrypts = options?.maxDecrypts ?? 400;
  let uniqueDecryptsPerformed = 0;
  let decryptedCount = 0;
  let decryptFailedCount = 0;
  let decryptSkippedCount = 0;

  for (const raw of events) {
    const rayId = asOptionalString(raw.RayID);
    const clientIp = asOptionalString(raw.ClientIP);
    if (!rayId || !clientIp) continue;

    const eventTs = toIsoTimestamp(raw.Datetime);
    const eventDate = toEventDate(eventTs);
    const accountId = asOptionalString(raw.AccountID) ?? accountIdFallback;
    const host =
      asOptionalString(raw.ClientRequestHost) ??
      asOptionalString(raw.ClientRequestHTTPHost);
    const method =
      asOptionalString(raw.ClientRequestMethod) ??
      asOptionalString(raw.ClientRequestHTTPMethodName);
    const zoneName = asOptionalString(raw.ZoneName) ?? host ?? "unknown";
    const action = asOptionalString(raw.Action) ?? "unknown";
    const source = asOptionalString(raw.Source) ?? "unknown";
    const path = asOptionalString(raw.ClientRequestPath);
    const pathTemplate = normalizePathTemplate(path);
    const ref = asOptionalString(raw.Ref);
    const description = asOptionalString(raw.Description);
    const canary = parseCanaryRef(ref) ?? parseCanaryRef(description);

    // Extract Metadata & decrypt HPKE matched payload if present (deduped & CPU-bounded)
    const meta = raw.Metadata && typeof raw.Metadata === "object" ? raw.Metadata : undefined;
    const rulesetId =
      asOptionalString(raw.RulesetID) ??
      (meta ? asOptionalString(meta.ruleset_id) : null);
    const encryptedPayload =
      meta && typeof meta.encrypted_matched_data === "string"
        ? meta.encrypted_matched_data
        : null;

    let decrypted: string | null = null;
    if (encryptedPayload && decryptor) {
      if (decryptCache.has(encryptedPayload)) {
        decrypted = decryptCache.get(encryptedPayload) ?? null;
        if (decrypted !== null) decryptedCount++;
        else decryptFailedCount++;
      } else if (uniqueDecryptsPerformed < maxDecrypts) {
        uniqueDecryptsPerformed++;
        decrypted = await decryptor.decrypt(encryptedPayload);
        if (decryptCache.size < 500) {
          decryptCache.set(encryptedPayload, decrypted);
        }
        if (decrypted !== null) decryptedCount++;
        else decryptFailedCount++;
      } else {
        decryptSkippedCount++;
      }
    } else if (encryptedPayload) {
      decryptFailedCount++;
    }
    const matchedLocations = extractMatchedLocations(decrypted);

    const wafSigCategories = meta ? asOptionalStringArray(meta.waf_sig_categories ?? meta.categories) : null;
    const wafSigRefs = meta ? asOptionalStringArray(meta.waf_sig_refs ?? meta.refs) : null;
    const aiInjectionScore =
      asOptionalInt(raw.AISecurityInjectionScore) ??
      (meta ? asOptionalInt(meta.ai_injection_score) : null);
    const leakedCredResult = asOptionalString(raw.LeakedCredentialCheckResult);

    // Strip encrypted_matched_data from extra_json to avoid storing duplicate ciphertext in Iceberg
    let extraJson: string | null = null;
    if (meta) {
      const restMeta: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(meta)) {
        if (k !== "encrypted_matched_data" && v !== undefined && v !== null) {
          restMeta[k] = v;
        }
      }
      if (Object.keys(restMeta).length > 0) {
        extraJson = JSON.stringify(restMeta);
      }
    }

    const row: BasinFirewallEventRow = {
      event_date: eventDate,
      event_ts: eventTs,
      account_id: accountId,
      zone_name: zoneName,
      ray_id: rayId,
      originator_ray_id: asOptionalString(raw.OriginatorRayID),
      match_index: asOptionalInt(raw.MatchIndex),
      action,
      source,
      rule_id: asOptionalString(raw.RuleID),
      ruleset_id: rulesetId,
      ref,
      description: asOptionalString(raw.Description),
      canary_category: canary?.category ?? null,
      canary_severity: canary?.severity ?? null,
      client_ip: clientIp,
      client_asn: asOptionalInt(raw.ClientASN),
      client_asn_desc: asOptionalString(raw.ClientASNDescription),
      client_country: asOptionalString(raw.ClientCountry),
      client_ip_class: asOptionalString(raw.ClientIPClass),
      method,
      host,
      path,
      path_template: pathTemplate,
      query: asOptionalString(raw.ClientRequestQuery),
      user_agent: asOptionalString(raw.ClientRequestUserAgent),
      edge_response_status: asOptionalInt(raw.EdgeResponseStatus),
      origin_response_status: asOptionalInt(raw.OriginResponseStatus),
      waf_attack_score: asOptionalInt(raw.WAFAttackScore),
      waf_sqli_score: asOptionalInt(raw.WAFSQLiAttackScore),
      waf_xss_score: asOptionalInt(raw.WAFXSSAttackScore),
      waf_rce_score: asOptionalInt(raw.WAFRCEAttackScore),
      waf_sig_categories: wafSigCategories,
      waf_sig_refs: wafSigRefs,
      leaked_cred_result: leakedCredResult,
      ai_injection_score: aiInjectionScore,
      has_matched_payload: Boolean(encryptedPayload || decrypted),
      matched_locations: matchedLocations,
      matched_data_decrypted: decrypted,
      extra_json: extraJson,
    };

    basinRows.push(row);

    // Aggregate canary / ratelimit / l7ddos / leaked-cred reputation hits in-batch for D1 hot_canary_ips
    let rollupCat: string | null = canary?.category ?? null;
    let rollupSev: string | null = canary?.severity ?? null;
    const srcLower = source.toLowerCase();
    if (!rollupCat && (srcLower === "ratelimit" || srcLower === "l7ddos")) {
      rollupCat = srcLower;
      rollupSev = "high";
    } else if (
      !rollupCat &&
      (leakedCredResult === "password_leaked" || leakedCredResult === "username_and_password_leaked")
    ) {
      rollupCat = "leaked_cred";
      rollupSev = "high";
    }

    if (rollupCat && rollupSev) {
      const key = `${clientIp}|${rollupCat}`;
      const existing = canaryMap.get(key);
      if (existing) {
        existing.hit_count += 1;
        existing.max_severity = higherSeverity(existing.max_severity, rollupSev);
        existing.zones.add(zoneName);
        if (eventTs < existing.first_seen_ts) existing.first_seen_ts = eventTs;
        if (eventTs > existing.last_seen_ts) {
          existing.last_seen_ts = eventTs;
          existing.last_rule_ref = ref ?? existing.last_rule_ref;
        }
      } else {
        canaryMap.set(key, {
          client_ip: clientIp,
          canary_category: rollupCat,
          max_severity: rollupSev,
          hit_count: 1,
          zones: new Set([zoneName]),
          last_rule_ref: ref,
          first_seen_ts: eventTs,
          last_seen_ts: eventTs,
        });
      }
    }

    if (shouldEnqueueForTriage(row)) {
      const ruleId = row.rule_id ?? "unknown";
      const resolvedRs = resolveManagedRulesetName(row.ruleset_id, ruleId, row.description);
      const isOwasp =
        resolvedRs.rulesetId === OWASP_CRS_RULESET_ID ||
        row.action.toLowerCase() === "score";

      // Extract OWASP score/threshold/increment/score_rules metadata if present.
      // Cloudflare's real Logpush payload emits `score_total` (string/int) and `score_rules`
      // (JSON-encoded array or array of contributing OWASP rule IDs) directly on terminal 949110.
      const metaScore = meta
        ? asOptionalInt(meta.score_total ?? meta.total_score ?? meta.score ?? meta.owasp_score)
        : null;
      const metaThreshold = meta
        ? asOptionalInt(meta.score_threshold ?? meta.threshold)
        : null;
      const metaIncrement = meta
        ? asOptionalInt(meta.score_increment ?? meta.increment ?? meta.rule_score)
        : null;
      let metaPl: 1 | 2 | 3 | 4 | null = null;
      if (meta) {
        const rawPl = asOptionalInt(meta.paranoia_level);
        if (rawPl && rawPl >= 1 && rawPl <= 4) {
          metaPl = rawPl as 1 | 2 | 3 | 4;
        } else if (wafSigCategories) {
          for (const cat of wafSigCategories) {
            const m = /^paranoia-level-([1-4])$/.exec(cat.toLowerCase());
            if (m) {
              metaPl = Number(m[1]) as 1 | 2 | 3 | 4;
              break;
            }
          }
        }
      }

      if (isOwasp) {
        const rayKey = `${row.account_id}|${row.zone_name}|${row.ray_id}`;
        if (ruleId === OWASP_INBOUND_ANOMALY_RULE_ID) {
          const prevTot = owaspTotalsByRay.get(rayKey);
          owaspTotalsByRay.set(rayKey, {
            score: metaScore ?? prevTot?.score ?? null,
            threshold: metaThreshold ?? prevTot?.threshold ?? null,
          });
          // Parse Cloudflare's `score_rules` (JSON string or string[]) of contributing OWASP sub-rule IDs
          if (meta && meta.score_rules !== undefined && meta.score_rules !== null) {
            let scoreRuleIds: string[] = [];
            if (Array.isArray(meta.score_rules)) {
              scoreRuleIds = meta.score_rules.filter((x): x is string => typeof x === "string" && x.length > 0);
            } else if (typeof meta.score_rules === "string" && meta.score_rules.trim().startsWith("[")) {
              try {
                const parsed = JSON.parse(meta.score_rules);
                if (Array.isArray(parsed)) {
                  scoreRuleIds = parsed.filter((x): x is string => typeof x === "string" && x.length > 0);
                }
              } catch {
                // Ignore malformed JSON
              }
            }
            if (scoreRuleIds.length > 0) {
              const list = owaspSubrulesByRay.get(rayKey) ?? [];
              const existingIds = new Set(list.map((r) => r.rule_id));
              for (const subRuleId of scoreRuleIds) {
                if (subRuleId === OWASP_INBOUND_ANOMALY_RULE_ID || existingIds.has(subRuleId)) continue;
                existingIds.add(subRuleId);
                list.push({
                  rule_id: subRuleId,
                  description: null,
                  paranoia_level: null,
                  increment: 0, // Enriched from D1 `managed_rule_catalog` in judge-engine
                });
              }
              owaspSubrulesByRay.set(rayKey, list);
            }
          }
        } else {
          const list = owaspSubrulesByRay.get(rayKey) ?? [];
          list.push({
            rule_id: ruleId,
            description: row.description,
            paranoia_level: metaPl,
            increment: metaIncrement ?? metaScore ?? 0,
          });
          owaspSubrulesByRay.set(rayKey, list);
        }
      }

      rawTriageItems.push({
        account_id: row.account_id,
        zone_name: row.zone_name,
        ray_id: row.ray_id,
        event_ts: row.event_ts,
        action: row.action,
        source: row.source,
        rule_id: ruleId,
        ruleset_id: resolvedRs.rulesetId ?? row.ruleset_id,
        ruleset_name: resolvedRs.rulesetName,
        description: row.description,
        client_ip: row.client_ip,
        client_asn: row.client_asn,
        client_asn_desc: row.client_asn_desc,
        client_country: row.client_country,
        client_ip_class: row.client_ip_class,
        method: row.method,
        host: row.host,
        path: row.path,
        path_template: row.path_template ?? "/",
        query: row.query,
        user_agent: row.user_agent,
        edge_response_status: row.edge_response_status,
        origin_response_status: row.origin_response_status,
        waf_attack_score: row.waf_attack_score,
        waf_sqli_score: row.waf_sqli_score,
        waf_xss_score: row.waf_xss_score,
        waf_rce_score: row.waf_rce_score,
        ai_injection_score: row.ai_injection_score,
        leaked_cred_result: row.leaked_cred_result,
        matched_locations: row.matched_locations,
        matched_data_decrypted: row.matched_data_decrypted,
        owasp_score: ruleId === OWASP_INBOUND_ANOMALY_RULE_ID ? metaScore : null,
        owasp_threshold: ruleId === OWASP_INBOUND_ANOMALY_RULE_ID ? metaThreshold : null,
      });
    }
  }

  // Collapse per-RayID OWASP `score` sub-rules onto their terminal OWASP event (949110)
  // across slice boundaries when `owaspState` is provided, so an OWASP request produces
  // one verdict with full additive PL1-PL4 sub-rule breakdown even across 1,000-row slice splits.
  const raysWithOwaspTerminal = owaspState?.seenTerminalRays ?? new Set<string>();
  for (const item of rawTriageItems) {
    if (item.rule_id === OWASP_INBOUND_ANOMALY_RULE_ID) {
      const rayKey = `${item.account_id}|${item.zone_name}|${item.ray_id}`;
      raysWithOwaspTerminal.add(rayKey);
      owaspState?.deferredScoreItems.delete(rayKey);
    }
  }

  const triageItems: TriageEventItem[] = [];
  for (const item of rawTriageItems) {
    const rayKey = `${item.account_id}|${item.zone_name}|${item.ray_id}`;
    const isScoreSubrule =
      item.action.toLowerCase() === "score" &&
      item.rule_id !== OWASP_INBOUND_ANOMALY_RULE_ID;

    if (isScoreSubrule && raysWithOwaspTerminal.has(rayKey)) {
      continue;
    }

    if (isScoreSubrule && owaspState) {
      // Hold `score` sub-rule until upload completes in case terminal 949110 lands in a later slice
      if (owaspState.deferredScoreItems.size < 1000 || owaspState.deferredScoreItems.has(rayKey)) {
        const list = owaspState.deferredScoreItems.get(rayKey);
        if (list) list.push(item);
        else owaspState.deferredScoreItems.set(rayKey, [item]);
      }
      continue;
    }

    if (
      item.ruleset_id === OWASP_CRS_RULESET_ID ||
      item.rule_id === OWASP_INBOUND_ANOMALY_RULE_ID
    ) {
      const subrules = owaspSubrulesByRay.get(rayKey);
      const totals = owaspTotalsByRay.get(rayKey);
      if (subrules && subrules.length > 0) {
        item.owasp_subrules = subrules;
      }
      if (totals) {
        item.owasp_score = item.owasp_score ?? totals.score;
        item.owasp_threshold = item.owasp_threshold ?? totals.threshold;
      }
    }

    triageItems.push(item);
  }

  return {
    basinRows,
    canaryRollups: Array.from(canaryMap.values()),
    triageItems,
    decryptedCount,
    decryptFailedCount,
    decryptSkippedCount,
  };
}

function mergeHotRayContext(prev: HotRayContextItem, next: HotRayContextItem): HotRayContextItem {
  return {
    ray_id: next.ray_id || prev.ray_id,
    dedup_key: next.dedup_key || prev.dedup_key,
    account_id: next.account_id || prev.account_id,
    zone_name: next.zone_name || prev.zone_name,
    rule_id: next.rule_id || prev.rule_id,
    client_ip: next.client_ip || prev.client_ip,
    event_ts: next.event_ts >= prev.event_ts ? next.event_ts : prev.event_ts,
    bot_score: next.bot_score ?? prev.bot_score,
    bot_score_src: next.bot_score_src ?? prev.bot_score_src,
    bot_detection_ids_json: next.bot_detection_ids_json ?? prev.bot_detection_ids_json,
    bot_detection_tags_json: next.bot_detection_tags_json ?? prev.bot_detection_tags_json,
    bot_tags_json: next.bot_tags_json ?? prev.bot_tags_json,
    verified_bot_category: next.verified_bot_category ?? prev.verified_bot_category,
    ja3_hash: next.ja3_hash ?? prev.ja3_hash,
    ja4: next.ja4 ?? prev.ja4,
    ja4_signals_json: next.ja4_signals_json ?? prev.ja4_signals_json,
    js_detection_passed: next.js_detection_passed ?? prev.js_detection_passed,
    mtls_status: next.mtls_status ?? prev.mtls_status,
    waf_attack_score: next.waf_attack_score ?? prev.waf_attack_score,
    edge_response_status: next.edge_response_status ?? prev.edge_response_status,
    origin_response_status: next.origin_response_status ?? prev.origin_response_status,
  };
}

export function transformHttpRequestsBatch(
  events: RawHttpRequestEvent[],
  accountIdFallback: string,
): {
  basinRows: BasinHttpRequestRow[];
  hotRayContexts: HotRayContextItem[];
} {
  const basinRows: BasinHttpRequestRow[] = [];
  // Keep exact `ray_id` rows for Managed WAF hits (so RayID lookup never misses), while
  // deduplicating non-managed security hits by `dedupKey` with non-clobbering signal merge.
  const dedupHotRays = new Map<string, HotRayContextItem>();

  for (const raw of events) {
    const rayId = asOptionalString(raw.RayID);
    const clientIp = asOptionalString(raw.ClientIP);
    if (!rayId || !clientIp) continue;

    const eventTs = toIsoTimestamp(raw.EdgeStartTimestamp ?? raw.EdgeEndTimestamp);
    const eventDate = toEventDate(eventTs);
    const accountId = asOptionalString(raw.AccountID) ?? accountIdFallback;
    const zoneName =
      asOptionalString(raw.ZoneName) ??
      asOptionalString(raw.ClientRequestHost) ??
      "unknown";
    const path = asOptionalString(raw.ClientRequestPath);
    const pathTemplate = normalizePathTemplate(path);

    const botDetectionIds = asOptionalIntArray(raw.BotDetectionIDs);
    const botDetectionTags = asOptionalStringArray(raw.BotDetectionTags);
    const botTags = asOptionalStringArray(raw.BotTags);
    const securityRuleId = asOptionalString(raw.SecurityRuleID);
    const securityRuleIds = asOptionalStringArray(raw.SecurityRuleIDs);
    const securitySources = asOptionalStringArray(raw.SecuritySources);
    const securityAction = asOptionalString(raw.SecurityAction);
    const ja4SignalsJson =
      raw.JA4Signals && typeof raw.JA4Signals === "object"
        ? JSON.stringify(raw.JA4Signals)
        : null;
    const jsDetectionPassed =
      typeof raw.JSDetectionPassed === "boolean"
        ? String(raw.JSDetectionPassed)
        : asOptionalString(raw.JSDetectionPassed);

    const row: BasinHttpRequestRow = {
      event_date: eventDate,
      event_ts: eventTs,
      account_id: accountId,
      zone_name: zoneName,
      ray_id: rayId,
      parent_ray_id: asOptionalString(raw.ParentRayID),
      client_ip: clientIp,
      client_asn: asOptionalInt(raw.ClientASN),
      client_country: asOptionalString(raw.ClientCountry),
      method: asOptionalString(raw.ClientRequestMethod),
      host: asOptionalString(raw.ClientRequestHost),
      path,
      path_template: pathTemplate,
      uri: asOptionalString(raw.ClientRequestURI),
      user_agent: asOptionalString(raw.ClientRequestUserAgent),
      cache_status: asOptionalString(raw.CacheCacheStatus),
      edge_response_status: asOptionalInt(raw.EdgeResponseStatus),
      origin_response_status: asOptionalInt(raw.OriginResponseStatus),
      bot_score: asOptionalInt(raw.BotScore),
      bot_score_src: asOptionalString(raw.BotScoreSrc),
      bot_detection_ids: botDetectionIds,
      bot_detection_tags: botDetectionTags,
      bot_tags: botTags,
      verified_bot_category: asOptionalString(raw.VerifiedBotCategory),
      ja3_hash: asOptionalString(raw.JA3Hash),
      ja4: asOptionalString(raw.JA4),
      ja4_signals_json: ja4SignalsJson,
      js_detection_passed: jsDetectionPassed,
      mtls_status: asOptionalString(raw.ClientMTLSAuthStatus),
      waf_attack_score: asOptionalInt(raw.WAFAttackScore),
      security_action: securityAction,
      security_rule_id: securityRuleId,
      security_rule_ids: securityRuleIds,
      security_sources: securitySources,
      extra_json: null,
    };

    basinRows.push(row);

    // Cache in D1 hot_ray_context if any security rule fired (terminating OR non-terminating log mode)
    const primaryRuleId = securityRuleId ?? (securityRuleIds && securityRuleIds[0]) ?? null;
    const hasManagedWafSource = Boolean(
      securitySources?.some((s) => isManagedWafSource(s)),
    );
    const isSecurityTagged =
      primaryRuleId !== null ||
      hasManagedWafSource ||
      (securityAction !== null && securityAction !== "") ||
      (row.waf_attack_score !== null && row.waf_attack_score !== undefined && row.waf_attack_score > 0 && row.waf_attack_score <= 50);

    if (isSecurityTagged) {
      const ruleKey = primaryRuleId ?? (securityAction ? `action:${securityAction}` : "waf_score");
      const dedupKey = `${accountId}|${zoneName}|${ruleKey}|${clientIp}`;
      const mapKey = hasManagedWafSource ? `ray:${rayId}` : `dedup:${dedupKey}`;
      const candidate: HotRayContextItem = {
        ray_id: rayId,
        dedup_key: dedupKey,
        account_id: accountId,
        zone_name: zoneName,
        rule_id: ruleKey,
        client_ip: clientIp,
        event_ts: eventTs,
        bot_score: row.bot_score ?? null,
        bot_score_src: row.bot_score_src ?? null,
        bot_detection_ids_json: botDetectionIds ? JSON.stringify(botDetectionIds) : null,
        bot_detection_tags_json: botDetectionTags ? JSON.stringify(botDetectionTags) : null,
        bot_tags_json: botTags ? JSON.stringify(botTags) : null,
        verified_bot_category: row.verified_bot_category ?? null,
        ja3_hash: row.ja3_hash ?? null,
        ja4: row.ja4 ?? null,
        ja4_signals_json: ja4SignalsJson,
        js_detection_passed: jsDetectionPassed,
        mtls_status: row.mtls_status ?? null,
        waf_attack_score: row.waf_attack_score ?? null,
        edge_response_status: row.edge_response_status ?? null,
        origin_response_status: row.origin_response_status ?? null,
      };
      const prev = dedupHotRays.get(mapKey);
      dedupHotRays.set(mapKey, prev ? mergeHotRayContext(prev, candidate) : candidate);
    }
  }

  return {
    basinRows,
    hotRayContexts: Array.from(dedupHotRays.values()),
  };
}
