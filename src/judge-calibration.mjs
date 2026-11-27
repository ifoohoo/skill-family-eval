// @feature C1 @scenario S-46
import { digestDocument } from 'skill-family-contracts';

export const HARD_MIN_CALIBRATION_SAMPLES = 3;
export const HARD_MIN_AGREEMENT_BP = 8000;
export const HARD_MIN_KAPPA_BP = 6000;

export const DEFAULT_MIN_CALIBRATION_SAMPLES = 5;
export const DEFAULT_MIN_AGREEMENT_BP = 8500;
export const DEFAULT_MIN_KAPPA_BP = 6000;

function clampInt(val, lo, hi) {
  return Math.max(lo, Math.min(hi, Math.round(val)));
}

function collectCandidateDigests(item) {
  const digests = [digestDocument(item)];
  for (const key of ['payload', 'input', 'prompt', 'question']) {
    if (item && item[key] !== undefined) {
      digests.push(digestDocument(item[key]));
    }
  }
  return digests;
}

/**
 * 评委一致性校准与反过拟合元评测（Judge Meta-Eval）。
 * 全部比率与 Kappa 均归一化为整数万分比（Bp），强制锁定最低安全阈值下限，拦截样本不足、常数退化评委与评测集重叠污染。
 */
export function evaluateJudgeCalibration({
  judgeId,
  humanGoldLabels,
  judgePredictions,
  vaultCaseDigests = [],
  vaultCaseIds = [],
  vaultPayloadDigests = [],
  judgePrompt = '',
  promptContainsCalibrationSet = false,
  minSamples = DEFAULT_MIN_CALIBRATION_SAMPLES,
  minAgreementBp = DEFAULT_MIN_AGREEMENT_BP,
  minKappaBp = DEFAULT_MIN_KAPPA_BP,
} = {}) {
  const normalizedJudgeId = typeof judgeId === 'string' ? judgeId.trim() : '';
  if (
    !Number.isInteger(minSamples)
    || minSamples < HARD_MIN_CALIBRATION_SAMPLES
    || !Number.isInteger(minAgreementBp)
    || minAgreementBp < HARD_MIN_AGREEMENT_BP
    || minAgreementBp > 10000
    || !Number.isInteger(minKappaBp)
    || minKappaBp < HARD_MIN_KAPPA_BP
    || minKappaBp > 10000
  ) {
    return {
      ok: false,
      calibrated: false,
      ...(normalizedJudgeId ? { judgeId: normalizedJudgeId } : {}),
      reasonCode: 'INVALID_CALIBRATION_THRESHOLDS',
      reason: `校准阈值不得低于安全下限（minSamples>=${HARD_MIN_CALIBRATION_SAMPLES}，minAgreementBp∈[${HARD_MIN_AGREEMENT_BP},10000]，minKappaBp∈[${HARD_MIN_KAPPA_BP},10000]）`,
      agreementBp: 0,
      kappaBp: 0,
      sampleCount: 0,
      thresholds: {
        minSamples: HARD_MIN_CALIBRATION_SAMPLES,
        minAgreementBp: HARD_MIN_AGREEMENT_BP,
        minKappaBp: HARD_MIN_KAPPA_BP,
      },
    };
  }

  const thresholds = { minSamples, minAgreementBp, minKappaBp };

  if (!normalizedJudgeId) {
    return {
      ok: false,
      calibrated: false,
      reasonCode: 'INVALID_JUDGE_ID',
      reason: '必须提供非空 judgeId',
      agreementBp: 0,
      kappaBp: 0,
      sampleCount: 0,
      thresholds,
    };
  }

  if (promptContainsCalibrationSet === true) {
    return {
      ok: false,
      calibrated: false,
      judgeId: normalizedJudgeId,
      reasonCode: 'CALIBRATION_DATA_CONTAMINATION',
      reason: '评委提示词直接内嵌了校准集答案，违反反过拟合隔离约束',
      agreementBp: 0,
      kappaBp: 0,
      sampleCount: 0,
      thresholds,
    };
  }

  if (!Array.isArray(humanGoldLabels) || !Array.isArray(judgePredictions)) {
    return {
      ok: false,
      calibrated: false,
      judgeId: normalizedJudgeId,
      reasonCode: 'INVALID_CALIBRATION_INPUTS',
      reason: 'humanGoldLabels 与 judgePredictions 必须为数组',
      agreementBp: 0,
      kappaBp: 0,
      sampleCount: 0,
      thresholds,
    };
  }

  if (humanGoldLabels.length < minSamples || humanGoldLabels.length !== judgePredictions.length) {
    return {
      ok: false,
      calibrated: false,
      judgeId: normalizedJudgeId,
      reasonCode: 'INSUFFICIENT_OR_MISMATCHED_SAMPLES',
      reason: `校准样本数不足或两侧长度不一致（gold=${humanGoldLabels.length}，pred=${judgePredictions.length}，最低要求=${minSamples}）`,
      agreementBp: 0,
      kappaBp: 0,
      sampleCount: humanGoldLabels.length,
      thresholds,
    };
  }

  const vaultDigestSet = new Set([
    ...(Array.isArray(vaultCaseDigests) ? vaultCaseDigests : []),
    ...(Array.isArray(vaultPayloadDigests) ? vaultPayloadDigests : []),
  ]);
  const vaultCaseIdSet = new Set(Array.isArray(vaultCaseIds) ? vaultCaseIds : []);
  const judgePromptText = String(judgePrompt ?? '');
  let leakedInPromptCount = 0;

  const goldById = new Map();
  for (const item of humanGoldLabels) {
    const sampleId = typeof item?.sampleId === 'string' ? item.sampleId.trim() : '';
    const label = typeof item?.label === 'string' ? item.label.trim() : '';
    if (!sampleId || !label || goldById.has(sampleId)) {
      return {
        ok: false,
        calibrated: false,
        judgeId: normalizedJudgeId,
        reasonCode: 'INVALID_GOLD_SAMPLE',
        reason: `人工标注样本缺少合法唯一 sampleId 或 label（sampleId=${JSON.stringify(sampleId)}）`,
        agreementBp: 0,
        kappaBp: 0,
        sampleCount: humanGoldLabels.length,
        thresholds,
      };
    }
    if (vaultCaseIdSet.has(sampleId) || collectCandidateDigests(item).some((d) => vaultDigestSet.has(d))) {
      return {
        ok: false,
        calibrated: false,
        judgeId: normalizedJudgeId,
        reasonCode: 'CALIBRATION_VAULT_OVERLAP',
        reason: `校准样本 ${sampleId} 与隐藏评测金库用例标识或输入摘要发生重叠污染`,
        agreementBp: 0,
        kappaBp: 0,
        sampleCount: humanGoldLabels.length,
        thresholds,
      };
    }
    if (judgePromptText && judgePromptText.includes(sampleId) && judgePromptText.includes(label)) {
      leakedInPromptCount += 1;
    }
    goldById.set(sampleId, label);
  }

  if (leakedInPromptCount >= 2) {
    return {
      ok: false,
      calibrated: false,
      judgeId: normalizedJudgeId,
      reasonCode: 'CALIBRATION_DATA_CONTAMINATION',
      reason: '检测到评委提示词文本直接内嵌多条校准样本 ID 与标注答案',
      agreementBp: 0,
      kappaBp: 0,
      sampleCount: humanGoldLabels.length,
      thresholds,
    };
  }

  const predById = new Map();
  for (const item of judgePredictions) {
    const sampleId = typeof item?.sampleId === 'string' ? item.sampleId.trim() : '';
    const label = typeof item?.label === 'string' ? item.label.trim() : '';
    if (!sampleId || !label || predById.has(sampleId) || !goldById.has(sampleId)) {
      return {
        ok: false,
        calibrated: false,
        judgeId: normalizedJudgeId,
        reasonCode: 'PREDICTION_SAMPLE_MISMATCH',
        reason: `评委预测样本 ${JSON.stringify(sampleId)} 缺失、重复或不在黄金样本集中`,
        agreementBp: 0,
        kappaBp: 0,
        sampleCount: humanGoldLabels.length,
        thresholds,
      };
    }
    if (vaultCaseIdSet.has(sampleId) || collectCandidateDigests(item).some((d) => vaultDigestSet.has(d))) {
      return {
        ok: false,
        calibrated: false,
        judgeId: normalizedJudgeId,
        reasonCode: 'CALIBRATION_VAULT_OVERLAP',
        reason: `评委预测样本 ${sampleId} 与隐藏评测金库用例发生重叠污染`,
        agreementBp: 0,
        kappaBp: 0,
        sampleCount: humanGoldLabels.length,
        thresholds,
      };
    }
    predById.set(sampleId, label);
  }

  const n = goldById.size;
  let agreeCount = 0;
  const categories = new Set();
  const goldCounts = new Map();
  const predCounts = new Map();

  for (const [sampleId, goldLabel] of goldById.entries()) {
    const predLabel = predById.get(sampleId);
    if (goldLabel === predLabel) agreeCount += 1;
    categories.add(goldLabel);
    categories.add(predLabel);
    goldCounts.set(goldLabel, (goldCounts.get(goldLabel) ?? 0) + 1);
    predCounts.set(predLabel, (predCounts.get(predLabel) ?? 0) + 1);
  }

  if (goldCounts.size < 2 || predCounts.size < 2) {
    const rawAgreeBp = Math.floor((agreeCount * 10000 + Math.floor(n / 2)) / n);
    return {
      ok: true,
      calibrated: false,
      judgeId: normalizedJudgeId,
      reasonCode: 'CONSTANT_OR_DEGENERATE_DISTRIBUTION',
      reason: '黄金样本或评委输出只含单一类别（常数退化评委），拒绝通过校准',
      agreementBp: rawAgreeBp,
      kappaBp: 0,
      sampleCount: n,
      thresholds,
    };
  }

  const agreementBp = Math.floor((agreeCount * 10000 + Math.floor(n / 2)) / n);
  let peNumerator = 0;
  for (const cat of categories) {
    peNumerator += (goldCounts.get(cat) ?? 0) * (predCounts.get(cat) ?? 0);
  }
  const nSquared = n * n;
  const poScaled = agreeCount * n;
  const denom = nSquared - peNumerator;
  const kappaBp = denom <= 0
    ? 0
    : clampInt(((poScaled - peNumerator) * 10000) / denom, -10000, 10000);

  const calibrated = agreementBp >= minAgreementBp && kappaBp >= minKappaBp;
  return {
    ok: true,
    calibrated,
    judgeId: normalizedJudgeId,
    reasonCode: calibrated ? 'CALIBRATED' : 'BELOW_CALIBRATION_THRESHOLD',
    reason: calibrated
      ? `评委 ${normalizedJudgeId} 通过一致性校准（一致率=${agreementBp} Bp，Kappa=${kappaBp} Bp）`
      : `评委 ${normalizedJudgeId} 未达校准阈值（一致率=${agreementBp}/${minAgreementBp} Bp，Kappa=${kappaBp}/${minKappaBp} Bp）`,
    agreementBp,
    kappaBp,
    sampleCount: n,
    thresholds,
  };
}
