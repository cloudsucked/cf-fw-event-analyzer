import {
  CF_MANAGED_RULESET_ID,
  EMPIRICAL_BAYES_PRIORS_CONFIG,
  ENSEMBLE_GROUP_CONFIG,
  type EvidenceGroupName,
  type ExposureRisk,
  type GroupConfig,
  LLM_INTERPOLATION_CONFIG,
  OWASP_CRS_RULESET_ID,
  type OwaspParanoiaBreakdown,
  VERDICT_THRESHOLDS_CONFIG,
  type VerdictLabel,
  WORKERS_AI_GATE_CONFIG,
} from "@firewall-analyzer/shared";

/**
 * Calibrated Bayesian Log-Odds Ensemble driven by @firewall-analyzer/shared judge-config
 * (mirrored 1:1 in config/judges/priors.yaml and config/judges/ensemble.yaml).
 */

export type { EvidenceGroupName, GroupConfig };

export type EvidenceValue = string | number | boolean | null | string[];

export interface JudgeSignal {
  group: EvidenceGroupName;
  judgeName: string;
  /** Raw log-likelihood ratio (positive = True Positive, negative = False Positive). */
  llr: number;
  /** Signal quality / completeness in [0, 1]. 0 means signal unavailable (abstained). */
  confidence: number;
  rationale: string;
  evidence?: Record<string, EvidenceValue>;
}

export const GROUP_CONFIG = ENSEMBLE_GROUP_CONFIG;
export const LLM_INTERPOLATION = LLM_INTERPOLATION_CONFIG;
export const WORKERS_AI_GATE = WORKERS_AI_GATE_CONFIG;
export const VERDICT_THRESHOLDS = VERDICT_THRESHOLDS_CONFIG;

export interface OverrideHistory {
  globalTp: number;
  globalFp: number;
  zoneTp: number;
  zoneFp: number;
  pathTp?: number;
  pathFp?: number;
}

export function clamp(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return 0;
  return Math.max(min, Math.min(max, val));
}

export function logit(p: number): number {
  const safe = clamp(p, 0.001, 0.999);
  return Math.log(safe / (1 - safe));
}

export function sigmoid(l: number): number {
  if (l >= 0) {
    const z = Math.exp(-l);
    return 1 / (1 + z);
  }
  const z = Math.exp(l);
  return z / (1 + z);
}

function resolveOwaspBasePriorFromBreakdown(
  owaspBreakdownJson: string | null | undefined,
): number | null {
  if (!owaspBreakdownJson) return null;
  try {
    const parsed = JSON.parse(owaspBreakdownJson) as Partial<OwaspParanoiaBreakdown>;
    const pl = parsed?.per_level;
    if (!pl) return null;
    const threshold = parsed.threshold && parsed.threshold > 0 ? parsed.threshold : 40;
    const pl1 = pl.pl1 ?? 0;
    const pl2 = pl.pl2 ?? 0;
    const pl3 = pl.pl3 ?? 0;
    const pl4 = pl.pl4 ?? 0;
    const knownTotal = pl1 + pl2 + pl3 + pl4;
    if (knownTotal <= 0) return null;

    // If PL1 alone already breached threshold (or only PL1 fired), treat as PL1 prior (0.55)
    if (pl1 >= threshold || (pl2 === 0 && pl3 === 0 && pl4 === 0)) {
      return EMPIRICAL_BAYES_PRIORS_CONFIG.baseProbabilities.owaspPl1;
    }
    // If PL3/PL4 sub-rules were needed to push the score over threshold (or dominate), use PL3/PL4 prior (0.15)
    if (pl3 + pl4 > 0 && pl1 + pl2 < threshold) {
      return EMPIRICAL_BAYES_PRIORS_CONFIG.baseProbabilities.owaspPl3Pl4;
    }
    // If PL2 sub-rules were needed to breach threshold, use PL2 prior (0.35)
    if (pl2 > 0) {
      return EMPIRICAL_BAYES_PRIORS_CONFIG.baseProbabilities.owaspPl2;
    }
    return EMPIRICAL_BAYES_PRIORS_CONFIG.baseProbabilities.owaspPl3Pl4;
  } catch {
    return null;
  }
}

/**
 * Computes Hierarchical Empirical Bayes base probability and prior log-odds L0
 * (m1=8 global rule shrinkage, m2=5 zone+rule shrinkage, m3=3 zone+rule+path shrinkage).
 * For OWASP Core incidents (including terminal 949110), uses actual PL1-PL4 sub-rule
 * contributions from `owaspBreakdownJson` when available.
 */
export function computeEmpiricalBayesPrior(
  rulesetId: string | null | undefined,
  ruleDescription: string | null | undefined,
  overrides: OverrideHistory = { globalTp: 0, globalFp: 0, zoneTp: 0, zoneFp: 0 },
  owaspBreakdownJson?: string | null,
): { pBase: number; pPrior: number; priorL0: number } {
  const desc = (ruleDescription ?? "").toLowerCase();
  const bp = EMPIRICAL_BAYES_PRIORS_CONFIG.baseProbabilities;
  let pBase: number = bp.defaultFallback;

  if (rulesetId === CF_MANAGED_RULESET_ID) {
    pBase = /cve-\d{4}-\d+|emergency|zero-day|rce/i.test(desc)
      ? bp.cfManagedCve
      : bp.cfManagedGeneric;
  } else if (rulesetId === OWASP_CRS_RULESET_ID) {
    const fromBreakdown = resolveOwaspBasePriorFromBreakdown(owaspBreakdownJson);
    if (fromBreakdown !== null) {
      pBase = fromBreakdown;
    } else if (/pl[34]|paranoia.?level.?[34]/i.test(desc)) {
      pBase = bp.owaspPl3Pl4;
    } else if (/pl2|paranoia.?level.?2/i.test(desc)) {
      pBase = bp.owaspPl2;
    } else {
      pBase = bp.owaspPl1;
    }
  } else if (/cve-\d{4}-\d+/i.test(desc)) {
    pBase = bp.cfManagedCve;
  }

  // Hierarchical Beta-Binomial shrinkage: base -> global rule -> zone+rule -> zone+rule+path
  const { globalRuleM1: m1, zoneRuleM2: m2, pathRuleM3: m3 } =
    EMPIRICAL_BAYES_PRIORS_CONFIG.pseudocounts;
  const pGlobal = (m1 * pBase + overrides.globalTp) / (m1 + overrides.globalTp + overrides.globalFp);
  const pZone = (m2 * pGlobal + overrides.zoneTp) / (m2 + overrides.zoneTp + overrides.zoneFp);
  const pathTp = overrides.pathTp ?? 0;
  const pathFp = overrides.pathFp ?? 0;
  const pPrior =
    pathTp + pathFp > 0 ? (m3 * pZone + pathTp) / (m3 + pathTp + pathFp) : pZone;

  return {
    pBase,
    pPrior,
    priorL0: Number(logit(pPrior).toFixed(4)),
  };
}

export interface EnsembleResult {
  verdict: VerdictLabel;
  decisionSource: "deterministic" | "ensemble_with_ai";
  tpProbability: number;
  confidence: number;
  conflictKappa: number;
  priorL0: number;
  groupLlrs: Record<EvidenceGroupName, number>;
  exposureRisk: ExposureRisk;
  signals: JudgeSignal[];
}

export function shouldInvokeWorkersAi(
  hasDecryptedPayload: boolean,
  detResult: EnsembleResult,
): boolean {
  if (!hasDecryptedPayload) return false;
  const inUncertainBand =
    detResult.tpProbability >= WORKERS_AI_GATE.uncertainPMin &&
    detResult.tpProbability <= WORKERS_AI_GATE.uncertainPMax;
  const hasConflict = detResult.conflictKappa >= WORKERS_AI_GATE.minConflictKappa;
  return inUncertainBand || hasConflict;
}

/**
 * Tier 1 (@cf/cloudflare/clef) gate:
 * Runs when an incident is ambiguous/conflicted (even without decrypted payload if verdict is NEEDS_REVIEW)
 * OR when decrypted payload is present in the uncertain probability band.
 */
export function shouldInvokeTier1Clef(
  hasDecryptedPayload: boolean,
  detResult: EnsembleResult,
): boolean {
  if (shouldInvokeWorkersAi(hasDecryptedPayload, detResult)) return true;
  return detResult.verdict === "NEEDS_REVIEW";
}

/**
 * Tier 2 (@cf/thinkingmachines/inkling-2-small) escalation gate:
 * Runs only if post-Tier-1 posterior is STILL uncertain/conflicted or high/critical CVE exposure.
 */
export function shouldEscalateToTier2Inkling(afterTier1: EnsembleResult): boolean {
  if (afterTier1.exposureRisk === "critical" || afterTier1.exposureRisk === "high") {
    return true;
  }
  const stillUncertain =
    afterTier1.tpProbability >= WORKERS_AI_GATE.tier2UncertainPMin &&
    afterTier1.tpProbability <= WORKERS_AI_GATE.tier2UncertainPMax;
  const stillConflicted = afterTier1.conflictKappa >= WORKERS_AI_GATE.tier2MinConflictKappa;
  return afterTier1.verdict === "NEEDS_REVIEW" || stillUncertain || stillConflicted;
}

/**
 * Combines group signals into calibrated posterior probability, coverage confidence,
 * directional conflict kappa, and ordered verdict tier.
 * Supports 0, 1 (Tier 1 Clef or single LLM), or 2 (Tier 1 Clef + Tier 2 Inkling) AI signals.
 */
export function combineSignals(
  priorL0: number,
  signals: JudgeSignal[],
  exposureRisk: ExposureRisk,
  aiSignalInput?: JudgeSignal | JudgeSignal[] | null,
): EnsembleResult {
  const aiSignals = (
    Array.isArray(aiSignalInput) ? aiSignalInput : aiSignalInput ? [aiSignalInput] : []
  ).filter((s): s is JudgeSignal => Boolean(s && s.confidence > 0));
  const allSignals = [...signals, ...aiSignals];
  const groupLlrs: Record<EvidenceGroupName, number> = {
    attack_score: 0,
    payload_semantics: 0,
    client_authenticity: 0,
    canary_reputation: 0,
    cve_intel: 0,
    population_consensus: 0,
  };

  let weightedConfidence = 0;
  let activeWeightSum = 0;
  let sumSignedLlr = 0;
  let sumAbsLlr = 0;

  for (const group of Object.keys(GROUP_CONFIG) as EvidenceGroupName[]) {
    const cfg = GROUP_CONFIG[group];
    const groupSignals = allSignals.filter((s) => s.group === group && s.confidence > 0);
    if (!cfg.sparseDetector) {
      activeWeightSum += cfg.coverageWeight;
    }
    if (groupSignals.length === 0) continue;
    if (cfg.sparseDetector) {
      activeWeightSum += cfg.coverageWeight;
    }

    let rawLlr = 0;
    let groupConf = 0;

    if (group === "payload_semantics" && aiSignals.length > 0) {
      const heur = groupSignals.find((s) => s.judgeName === "payload_heuristic");
      const clef = aiSignals.find((s) => s.judgeName === "clef_decision");
      const inkling = aiSignals.find((s) => s.judgeName === "inkling_reasoning");

      if (clef && inkling) {
        if (heur) {
          rawLlr =
            LLM_INTERPOLATION.twoTierHeuristicWeight * heur.llr +
            LLM_INTERPOLATION.twoTierClefWeight * clef.llr +
            LLM_INTERPOLATION.twoTierInklingWeight * inkling.llr;
          groupConf =
            LLM_INTERPOLATION.twoTierHeuristicWeight * heur.confidence +
            LLM_INTERPOLATION.twoTierClefWeight * clef.confidence +
            LLM_INTERPOLATION.twoTierInklingWeight * inkling.confidence;
        } else {
          rawLlr = 0.45 * clef.llr + 0.55 * inkling.llr;
          groupConf = 0.45 * clef.confidence + 0.55 * inkling.confidence;
        }
      } else {
        const singleAi = inkling ?? clef ?? aiSignals[0];
        if (heur) {
          rawLlr =
            LLM_INTERPOLATION.heuristicWeight * heur.llr +
            LLM_INTERPOLATION.llmWeight * singleAi.llr;
          groupConf =
            LLM_INTERPOLATION.heuristicWeight * heur.confidence +
            LLM_INTERPOLATION.llmWeight * singleAi.confidence;
        } else {
          rawLlr = singleAi.llr;
          groupConf = singleAi.confidence;
        }
      }
    } else {
      rawLlr = groupSignals.reduce((acc, s) => acc + s.llr, 0);
      groupConf = Math.min(
        1,
        groupSignals.reduce((acc, s) => Math.max(acc, s.confidence), 0),
      );
    }

    const capped = Number(clamp(rawLlr, cfg.cap[0], cfg.cap[1]).toFixed(4));
    groupLlrs[group] = capped;
    weightedConfidence += cfg.coverageWeight * clamp(groupConf, 0, 1);
    sumSignedLlr += capped;
    sumAbsLlr += Math.abs(capped);
  }

  const totalLogOdds = priorL0 + sumSignedLlr;
  const tpProbability = Number(sigmoid(totalLogOdds).toFixed(4));
  // Only measure conflict when total evidence magnitude is non-trivial (>= 0.75)
  const conflictKappa =
    sumAbsLlr >= 0.75
      ? Number(clamp(1 - Math.abs(sumSignedLlr) / sumAbsLlr, 0, 1).toFixed(4))
      : 0;
  // Epistemic confidence C = |2p - 1| * (0.4 + 0.6 * eta) * (1 - 0.5 * kappa)
  // Sparse TP-only detectors (cve_intel) do not penalize eta when abstaining.
  const coverageEta = activeWeightSum > 0 ? clamp(weightedConfidence / activeWeightSum, 0, 1) : 0;
  const rawConfidence =
    Math.abs(2 * tpProbability - 1) * (0.4 + 0.6 * coverageEta) * (1 - 0.5 * conflictKappa);
  const confidence = Number(clamp(rawConfidence, 0, 1).toFixed(4));

  // Ordered verdict precedence (config/judges/ensemble.yaml lines 71–78)
  const verdict = resolveVerdict(
    tpProbability,
    confidence,
    conflictKappa,
    groupLlrs.cve_intel,
  );

  return {
    verdict,
    decisionSource: aiSignals.length > 0 ? "ensemble_with_ai" : "deterministic",
    tpProbability,
    confidence,
    conflictKappa,
    priorL0,
    groupLlrs,
    exposureRisk,
    signals: allSignals,
  };
}

export function resolveVerdict(
  p: number,
  confidence: number,
  conflictKappa: number,
  llrCveIntel: number,
): VerdictLabel {
  // 1. Conflict override
  if (conflictKappa >= VERDICT_THRESHOLDS.conflictKappaOverride) {
    return "NEEDS_REVIEW";
  }
  // 2. High-confidence True Positive
  if (p >= VERDICT_THRESHOLDS.truePositiveMinP && confidence >= VERDICT_THRESHOLDS.truePositiveMinConf) {
    return "TRUE_POSITIVE";
  }
  // 3. Likely TP (including p >= 0.85 with insufficient confidence)
  if (p >= VERDICT_THRESHOLDS.likelyTpMinP) {
    return "LIKELY_TP";
  }
  // 4. CVE intel conflict guard on very low posterior
  if (p <= VERDICT_THRESHOLDS.falsePositiveMaxP && llrCveIntel > 0) {
    return "NEEDS_REVIEW";
  }
  // 5. High-confidence False Positive
  if (p <= VERDICT_THRESHOLDS.falsePositiveMaxP && confidence >= VERDICT_THRESHOLDS.falsePositiveMinConf) {
    return "FALSE_POSITIVE";
  }
  // 6. Likely FP (including p <= 0.15 with insufficient confidence)
  if (p <= VERDICT_THRESHOLDS.likelyFpMaxP) {
    return "LIKELY_FP";
  }
  // 7. Ambiguous middle band
  return "NEEDS_REVIEW";
}
