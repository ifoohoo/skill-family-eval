// @feature C1 @scenario S-46
export {
  commitOracleVault,
  evaluateSealedAssertions,
  importReproCaseToVault,
  verifyOracleSeal,
} from './oracle-vault.mjs';

export {
  DEFAULT_MIN_AGREEMENT_BP,
  DEFAULT_MIN_CALIBRATION_SAMPLES,
  DEFAULT_MIN_KAPPA_BP,
  HARD_MIN_AGREEMENT_BP,
  HARD_MIN_CALIBRATION_SAMPLES,
  HARD_MIN_KAPPA_BP,
  evaluateJudgeCalibration,
} from './judge-calibration.mjs';

export {
  SFA_CLEAR_CODE,
  SFA_PROVIDER_ID,
  evaluateSfaHardGate,
} from './sfa-hard-gate.mjs';

export {
  ADVERSARIAL_SUITE_ID,
  ADVERSARIAL_VECTORS,
  evaluateAdversarialRun,
  extractVaultCanariesFromDir,
  materializeBuiltinAdversarialVault,
} from './adversarial-suite.mjs';

export {
  DEFAULT_BUDGETS,
  DEFAULT_MIN_RUNS_PER_CELL_FOR_S,
  DEFAULT_WEIGHTS_BP,
  ENGINE_VERSION,
  HARD_MIN_RUNS_PER_CELL_FOR_S,
  buildDeliveryScorecard,
  computeWilsonCi95Bp,
  recomputeAndVerifyScorecard,
  validateMatrixProfile,
  verifyScorecardInternalInvariants,
} from './scorecard-engine.mjs';

export {
  EVAL_GRADE_ORDER,
  EVAL_OUTCOME_CODES,
  EVAL_PROVIDER_ID,
  buildEvalProfessionalConclusion,
  digestEvalConclusion,
  verifyEvalProfessionalConclusion,
} from './eval-conclusion.mjs';
