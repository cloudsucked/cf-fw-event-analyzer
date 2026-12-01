import type { OwaspParanoiaBreakdown, OwaspRuleContribution } from "./types";

export const CF_MANAGED_RULESET_ID = "efb7b8c949ac4650a09736fc376e9aee";
export const OWASP_CRS_RULESET_ID = "4814384a9e5d4991b9815dcfc25d2f1f";
export const EXPOSED_CREDS_RULESET_ID = "c2e184081120413c86c3ab7e14069605";
export const CF_FREE_MANAGED_RULESET_ID = "77454fe2d30c4220b5701f6fdfb893ba";
export const OWASP_INBOUND_ANOMALY_RULE_ID = "6179ae15870a4bb7b2d480d4843b323c";

const RULESET_NAMES: Record<string, string> = {
  [CF_MANAGED_RULESET_ID]: "Cloudflare Managed",
  [OWASP_CRS_RULESET_ID]: "OWASP Core",
  [EXPOSED_CREDS_RULESET_ID]: "Exposed Credentials",
  [CF_FREE_MANAGED_RULESET_ID]: "Cloudflare Free Managed",
};

/**
 * Resolves a human-readable Cloudflare Managed Ruleset name from ruleset_id,
 * rule_id, or ModSecurity CRS description pattern (`9xxxxx: ...`).
 */
export function resolveManagedRulesetName(
  rulesetId?: string | null,
  ruleId?: string | null,
  description?: string | null,
): { rulesetId: string | null; rulesetName: string | null } {
  const rid = rulesetId?.trim() || null;
  if (rid && RULESET_NAMES[rid]) {
    return { rulesetId: rid, rulesetName: RULESET_NAMES[rid] };
  }
  if (ruleId === OWASP_INBOUND_ANOMALY_RULE_ID) {
    return { rulesetId: OWASP_CRS_RULESET_ID, rulesetName: "OWASP Core" };
  }
  const desc = (description ?? "").trim();
  if (/^9\d{5}:/.test(desc) || /inbound anomaly score exceeded/i.test(desc)) {
    return { rulesetId: OWASP_CRS_RULESET_ID, rulesetName: "OWASP Core" };
  }
  if (/exposed[- ]credential/i.test(desc)) {
    return { rulesetId: EXPOSED_CREDS_RULESET_ID, rulesetName: "Exposed Credentials" };
  }
  return { rulesetId: rid, rulesetName: null };
}

/**
 * Computes the OWASP Core Ruleset score broken down both per paranoia level
 * (PL1, PL2, PL3, PL4 incremental points) and as additive cumulative scores
 * (PL1, PL1+PL2, PL1+PL2+PL3, PL1..PL4) matching Cloudflare's additive PL model.
 */
export function computeOwaspBreakdown(
  contributions: OwaspRuleContribution[],
  reportedTotal?: number | null,
  reportedThreshold?: number | null,
): OwaspParanoiaBreakdown {
  // Deduplicate contributing OWASP rules by rule_id (keeping the highest increment if repeated)
  const byRule = new Map<string, OwaspRuleContribution>();
  for (const item of contributions) {
    if (!item.rule_id || item.rule_id === OWASP_INBOUND_ANOMALY_RULE_ID) continue;
    const prev = byRule.get(item.rule_id);
    if (!prev || (item.increment ?? 0) > (prev.increment ?? 0)) {
      byRule.set(item.rule_id, {
        rule_id: item.rule_id,
        description: item.description ?? prev?.description ?? null,
        paranoia_level: item.paranoia_level ?? prev?.paranoia_level ?? null,
        increment: Number.isFinite(item.increment) ? Math.max(0, Math.trunc(item.increment)) : 0,
      });
    }
  }

  const matchedRules = Array.from(byRule.values()).sort((a, b) => {
    const plA = a.paranoia_level ?? 9;
    const plB = b.paranoia_level ?? 9;
    if (plA !== plB) return plA - plB;
    return b.increment - a.increment;
  });

  const perLevel = { pl1: 0, pl2: 0, pl3: 0, pl4: 0, unknown: 0 };
  for (const r of matchedRules) {
    if (r.paranoia_level === 1) perLevel.pl1 += r.increment;
    else if (r.paranoia_level === 2) perLevel.pl2 += r.increment;
    else if (r.paranoia_level === 3) perLevel.pl3 += r.increment;
    else if (r.paranoia_level === 4) perLevel.pl4 += r.increment;
    else perLevel.unknown += r.increment;
  }

  const computedSum = perLevel.pl1 + perLevel.pl2 + perLevel.pl3 + perLevel.pl4 + perLevel.unknown;
  const total =
    typeof reportedTotal === "number" && Number.isFinite(reportedTotal) && reportedTotal > 0
      ? Math.max(Math.trunc(reportedTotal), computedSum)
      : computedSum;

  const pl1Cum = perLevel.pl1;
  const pl2Cum = pl1Cum + perLevel.pl2;
  const pl3Cum = pl2Cum + perLevel.pl3;
  const pl4Cum = pl3Cum + perLevel.pl4 + perLevel.unknown;

  return {
    total,
    threshold:
      typeof reportedThreshold === "number" && Number.isFinite(reportedThreshold)
        ? Math.trunc(reportedThreshold)
        : null,
    per_level: perLevel,
    cumulative: {
      pl1: pl1Cum,
      pl2: pl2Cum,
      pl3: pl3Cum,
      pl4: Math.max(pl4Cum, total),
    },
    matched_rules: matchedRules,
  };
}
