import type { ExposureRisk, VerdictLabel } from "@firewall-analyzer/shared";

/**
 * Calibrated Bayesian Log-Odds Ensemble matching config/judges/priors.yaml
 * and config/judges/ensemble.yaml verbatim.
 */

export type EvidenceGroupName =
  | "attack_score"
  | "payload_semantics"
  | "client_authenticity"
  | "canary_reputation"
  | "cve_intel"
  | "population_consensus";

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

export interface GroupConfig {
  cap: [number, number];
  coverageWeight: number;
}

export const GROUP_CONFIG: Record<EvidenceGroupName, GroupConfig> = {
  attack_score: { cap: [-2.0, 2.5], coverageWeight: 0.20 },
  payload_semantics: { cap: [-2.5, 3.2], coverageWeight: 0.25 },
  client_authenticity: { cap: [-2.0, 2.0], coverageWeight: 0.15 },
  canary_reputation: { cap: [-0.2, 3.8], coverageWeight: 0.15 },
  cve_intel: { cap: [0.0, 3.5], coverageWeight: 0.10 },
  population_consensus: { cap: [-3.5, 2.2], coverageWeight: 0.15 },
};

export const LLM_INTERPOLATION = {
  heuristicWeight: 0.35,
  llmWeight: 0.65,
  // Two-tier AI weights when both Tier 1 Clef and Tier 2 Inkling evaluate payload_semantics
  twoTierHeuristicWeight: 0.25,
  twoTierClefWeight: 0.35,
  twoTierInklingWeight: 0.40,
} as const;

export const WORKERS_AI_GATE = {
  uncertainPMin: 0.20,
  uncertainPMax: 0.80,
  minConflictKappa: 0.45,
  tier2UncertainPMin: 0.25,
  tier2UncertainPMax: 0.75,
  tier2MinConflictKappa: 0.50,
} as const;

export const VERDICT_THRESHOLDS = {
  conflictKappaOverride: 0.55,
  truePositiveMinP: 0.85,
  truePositiveMinConf: 0.55,
  likelyTpMinP: 0.65,
  falsePositiveMaxP: 0.15,
  falsePositiveMinConf: 0.70,
  likelyFpMaxP: 0.35,
} as const;

const CF_MANAGED_RULESET_ID = "efb7b8c949ac4650a09736fc376e9aee";
const OWASP_CRS_RULESET_ID = "4814384a9e5d4991b9815dcfc25d2f1f";

export interface OverrideHistory {
  globalTp: number;
  globalFp: number;
  zoneTp: number;
  zoneFp: number;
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

/**
 * Computes Hierarchical Empirical Bayes base probability and prior log-odds L0
 * per config/judges/priors.yaml (m1=8 global shrinkage, m2=5 zone shrinkage).
 */
export function computeEmpiricalBayesPrior(
  rulesetId: string | null | undefined,
  ruleDescription: string | null | undefined,
  overrides: OverrideHistory = { globalTp: 0, globalFp: 0, zoneTp: 0, zoneFp: 0 },
): { pBase: number; pPrior: number; priorL0: number } {
  const desc = (ruleDescription ?? "").toLowerCase();
  let pBase = 0.50;

  if (rulesetId === CF_MANAGED_RULESET_ID) {
    pBase = /cve-\d{4}-\d+|emergency|zero-day|rce/i.test(desc) ? 0.85 : 0.70;
  } else if (rulesetId === OWASP_CRS_RULESET_ID) {
    if (/pl[34]|paranoia.?level.?[34]/i.test(desc)) pBase = 0.15;
    else if (/pl2|paranoia.?level.?2/i.test(desc)) pBase = 0.35;
    else pBase = 0.55;
  } else if (/cve-\d{4}-\d+/i.test(desc)) {
    pBase = 0.85;
  }

  // Hierarchical Beta-Binomial shrinkage: base -> global rule -> zone+rule
  const m1 = 8;
  const m2 = 5;
  const pGlobal = (m1 * pBase + overrides.globalTp) / (m1 + overrides.globalTp + overrides.globalFp);
  const pPrior = (m2 * pGlobal + overrides.zoneTp) / (m2 + overrides.zoneTp + overrides.zoneFp);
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
  let sumSignedLlr = 0;
  let sumAbsLlr = 0;

  for (const group of Object.keys(GROUP_CONFIG) as EvidenceGroupName[]) {
    const cfg = GROUP_CONFIG[group];
    const groupSignals = allSignals.filter((s) => s.group === group && s.confidence > 0);
    if (groupSignals.length === 0) continue;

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
  const confidence = Number(clamp(weightedConfidence, 0, 1).toFixed(4));
  // Only measure conflict when total evidence magnitude is non-trivial (>= 0.75)
  const conflictKappa =
    sumAbsLlr >= 0.75
      ? Number(clamp(1 - Math.abs(sumSignedLlr) / sumAbsLlr, 0, 1).toFixed(4))
      : 0;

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
