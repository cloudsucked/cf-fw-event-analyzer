/**
 * Single-source-of-truth Bayesian Ensemble & Empirical Bayes Prior configuration.
 * Mirrored in config/judges/ensemble.yaml and config/judges/priors.yaml.
 */

export type EvidenceGroupName =
  | "attack_score"
  | "payload_semantics"
  | "client_authenticity"
  | "canary_reputation"
  | "cve_intel"
  | "population_consensus";

export interface GroupConfig {
  cap: [number, number];
  coverageWeight: number;
  /** Sparse TP-only detectors (like cve_intel) should not penalize confidence when abstaining. */
  sparseDetector?: boolean;
}

export const ENSEMBLE_GROUP_CONFIG: Record<EvidenceGroupName, GroupConfig> = {
  attack_score: { cap: [-2.0, 2.5], coverageWeight: 0.20 },
  payload_semantics: { cap: [-2.5, 3.2], coverageWeight: 0.25 },
  client_authenticity: { cap: [-2.0, 2.0], coverageWeight: 0.15 },
  canary_reputation: { cap: [-0.2, 3.8], coverageWeight: 0.15 },
  cve_intel: { cap: [0.0, 3.5], coverageWeight: 0.10, sparseDetector: true },
  population_consensus: { cap: [-3.5, 2.2], coverageWeight: 0.15 },
};

export const LLM_INTERPOLATION_CONFIG = {
  heuristicWeight: 0.35,
  llmWeight: 0.65,
  // Two-tier AI weights when both Tier 1 Clef and Tier 2 Inkling evaluate payload_semantics
  twoTierHeuristicWeight: 0.25,
  twoTierClefWeight: 0.35,
  twoTierInklingWeight: 0.40,
} as const;

export const WORKERS_AI_GATE_CONFIG = {
  uncertainPMin: 0.20,
  uncertainPMax: 0.80,
  minConflictKappa: 0.45,
  tier2UncertainPMin: 0.25,
  tier2UncertainPMax: 0.75,
  tier2MinConflictKappa: 0.50,
} as const;

export const VERDICT_THRESHOLDS_CONFIG = {
  conflictKappaOverride: 0.55,
  truePositiveMinP: 0.85,
  truePositiveMinConf: 0.55,
  likelyTpMinP: 0.65,
  falsePositiveMaxP: 0.15,
  falsePositiveMinConf: 0.70,
  likelyFpMaxP: 0.35,
} as const;

export const EMPIRICAL_BAYES_PRIORS_CONFIG = {
  pseudocounts: {
    globalRuleM1: 8,
    zoneRuleM2: 5,
    pathRuleM3: 3,
  },
  baseProbabilities: {
    cfManagedCve: 0.85,
    cfManagedGeneric: 0.70,
    owaspPl1: 0.55,
    owaspPl2: 0.35,
    owaspPl3Pl4: 0.15,
    defaultFallback: 0.50,
  },
} as const;

export const POPULATION_REGIME_CONFIG = {
  fpConsensus: {
    minUniqueIps: 15,
    minUniqueAsns: 3,
    minBotScore: 70,
    minWafScore: 60,
  },
  moderateFp: {
    minUniqueIps: 6,
    minDaysSeen: 2,
    minUniqueAsns: 2,
    minBotScore: 65,
  },
  botnetSurge: {
    minUniqueIps: 30,
    maxBotScore: 30,
  },
} as const;
