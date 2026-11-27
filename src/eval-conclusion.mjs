// @feature C1 @scenario S-46
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compileSchema,
  digestDocument,
  findSchemaByObject,
  validateDocument,
} from 'skill-family-contracts';
import { ENGINE_VERSION, verifyScorecardInternalInvariants } from './scorecard-engine.mjs';

export const EVAL_PROVIDER_ID = 'skill-family-eval';

export const EVAL_GRADE_ORDER = Object.freeze({
  REJECTED: 0,
  C: 1,
  B: 2,
  A: 3,
  S: 4,
});

export const EVAL_OUTCOME_CODES = Object.freeze({
  S: 'EVAL_GRADE_S',
  A: 'EVAL_GRADE_A',
  B: 'EVAL_GRADE_B',
  C: 'EVAL_GRADE_C',
  REJECTED: 'EVAL_REJECTED',
});

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SCORECARD_SCHEMA = JSON.parse(
  readFileSync(path.join(PKG_DIR, 'schemas/scorecard.schema.json'), 'utf8'),
);
const validateScorecardSchema = compileSchema(
  { schema: SCORECARD_SCHEMA },
  { dialect: '2020-12', policy: 'strict' },
);

const CONCLUSION_SCHEMA_REG = findSchemaByObject('professional-conclusion');
function isValidConclusionSchema(doc) {
  if (!doc || typeof doc !== 'object' || !CONCLUSION_SCHEMA_REG) return false;
  return validateDocument(doc, {
    schemaId: CONCLUSION_SCHEMA_REG.$id,
    dialect: CONCLUSION_SCHEMA_REG.dialect,
  });
}

/**
 * 将经过自身摘要与 Schema 核验的交付验收计分卡单向转换为 Foundation 标准 professional-conclusion。
 * 供 release-skill 与下游治理门禁零反向依赖单向消费。
 */
export function buildEvalProfessionalConclusion(scorecard, {
  subjectRef = null,
  entry = 'scorecard',
} = {}) {
  if (!scorecard || !validateScorecardSchema(scorecard)) {
    throw new Error('INVALID_SCORECARD_SCHEMA');
  }
  const invCheck = verifyScorecardInternalInvariants(scorecard);
  if (!invCheck.valid) {
    throw new Error(`INVALID_SCORECARD_INVARIANTS:${invCheck.reasonCode}`);
  }
  const { scorecardDigestSha256, ...body } = scorecard;
  if (digestDocument(body) !== scorecardDigestSha256) {
    throw new Error('SCORECARD_SELF_DIGEST_TAMPERED');
  }

  const grade = scorecard.verdict.grade;
  const code = EVAL_OUTCOME_CODES[grade];
  if (!code) {
    throw new Error(`UNSUPPORTED_EVAL_GRADE:${String(grade)}`);
  }

  const resolvedRef = typeof subjectRef === 'string' && subjectRef.trim().length > 0
    ? subjectRef.trim()
    : `pkg:${scorecard.subject.familyId}@${scorecard.subject.version}`;

  const totalRuns = scorecard.matrix.cells.reduce((acc, cell) => acc + cell.runCount, 0);
  const blockingCount = scorecard.hardGate.passed
    ? 0
    : Math.max(1, scorecard.hardGate.blockingReasons.length);

  const conclusion = {
    schemaVersion: 1,
    kind: 'skill-family.professional-conclusion',
    provider: {
      id: EVAL_PROVIDER_ID,
      version: ENGINE_VERSION,
      entry: typeof entry === 'string' && entry.trim().length > 0 ? entry.trim() : 'scorecard',
    },
    subject: {
      ref: resolvedRef,
      revision: scorecard.subject.sourceRevisionSha256,
    },
    scope: {
      checked: [
        `oracle-suite:${scorecard.oracleBinding.suiteId}`,
        `oracle-commitment:${scorecard.oracleBinding.commitmentDigestSha256}`,
        `sfa-hard-gate:${scorecard.hardGate.passed ? 'clear' : 'rejected'}`,
        `matrix-cells:${scorecard.matrix.cellCount}`,
        `runs:${totalRuns}`,
      ],
      limitations: [],
    },
    outcome: {
      completion: 'complete',
      code,
      summary: scorecard.verdict.summary,
    },
    details: {
      scorecardDigestSha256,
      grade,
      overallScoreBp: scorecard.verdict.overallScoreBp,
      releaseEligible: scorecard.verdict.releaseEligible,
      hardGatePassed: scorecard.hardGate.passed,
      redCardZeroed: scorecard.hardGate.redCardZeroed,
      blockingFindingsCount: blockingCount,
      blockingReasons: [...scorecard.hardGate.blockingReasons],
      multiCellEvaluated: scorecard.matrix.multiCellEvaluated,
      cellCount: scorecard.matrix.cellCount,
      totalRuns,
      oracleSuiteId: scorecard.oracleBinding.suiteId,
      oracleCommitmentSha256: scorecard.oracleBinding.commitmentDigestSha256,
    },
  };

  const schemaRes = isValidConclusionSchema(conclusion);
  if (!schemaRes || !schemaRes.valid) {
    throw new Error(`CONCLUSION_SCHEMA_INVALID:${JSON.stringify(schemaRes?.errors ?? [])}`);
  }

  return conclusion;
}

export function digestEvalConclusion(conclusion) {
  return digestDocument(conclusion);
}

/**
 * 核验一份 skill-family-eval 专业结论文件的结构、摘要、目标绑定与最低准入等级。
 */
export function verifyEvalProfessionalConclusion(conclusion, {
  expectedDigestSha256 = null,
  expectedSubjectRef = null,
  expectedRevision = null,
  minGrade = 'B',
} = {}) {
  const schemaRes = isValidConclusionSchema(conclusion);
  if (!schemaRes || !schemaRes.valid) {
    return { valid: false, reasonCode: 'CONCLUSION_SCHEMA_INVALID' };
  }
  if (conclusion.provider?.id !== EVAL_PROVIDER_ID) {
    return { valid: false, reasonCode: 'UNEXPECTED_PROVIDER_ID' };
  }
  const actualDigest = digestDocument(conclusion);
  if (expectedDigestSha256 !== null && actualDigest !== expectedDigestSha256) {
    return {
      valid: false,
      reasonCode: 'CONCLUSION_DIGEST_MISMATCH',
      expectedDigestSha256,
      actualDigestSha256: actualDigest,
    };
  }
  if (expectedSubjectRef !== null) {
    const allowed = Array.isArray(expectedSubjectRef) ? expectedSubjectRef : [expectedSubjectRef];
    if (!allowed.includes(conclusion.subject?.ref)) {
      return { valid: false, reasonCode: 'SUBJECT_REF_MISMATCH' };
    }
  }
  if (expectedRevision !== null && conclusion.subject?.revision !== expectedRevision) {
    return { valid: false, reasonCode: 'SUBJECT_REVISION_MISMATCH' };
  }
  if (conclusion.outcome?.completion !== 'complete') {
    return { valid: false, reasonCode: 'INCOMPLETE_EVALUATION' };
  }

  const grade = conclusion.details?.grade;
  const expectedCode = EVAL_OUTCOME_CODES[grade];
  if (!expectedCode || conclusion.outcome?.code !== expectedCode) {
    return { valid: false, reasonCode: 'OUTCOME_GRADE_MISMATCH' };
  }
  if (conclusion.details?.hardGatePassed !== true || grade === 'REJECTED') {
    return {
      valid: false,
      reasonCode: 'HARD_GATE_REJECTED',
      grade,
      digestSha256: actualDigest,
    };
  }

  const floorOrder = EVAL_GRADE_ORDER[minGrade] ?? EVAL_GRADE_ORDER.B;
  const actualOrder = EVAL_GRADE_ORDER[grade] ?? 0;
  if (actualOrder < floorOrder) {
    return {
      valid: false,
      reasonCode: 'BELOW_MIN_GRADE',
      grade,
      minGrade,
      digestSha256: actualDigest,
    };
  }

  return {
    valid: true,
    reasonCode: 'EVAL_CONCLUSION_PASSED',
    grade,
    overallScoreBp: conclusion.details.overallScoreBp,
    scorecardDigestSha256: conclusion.details.scorecardDigestSha256,
    digestSha256: actualDigest,
  };
}
