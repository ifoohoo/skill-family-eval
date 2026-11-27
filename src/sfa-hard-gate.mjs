// @feature C1 @scenario S-46
import {
  digestDocument,
  findSchemaByObject,
  validateDocument,
  validateSessionTraceBundle,
  verifySessionTraceBundleSeal,
} from 'skill-family-contracts';

export const SFA_PROVIDER_ID = 'skill-failure-auditor';
export const SFA_CLEAR_CODE = 'FAILURE_DIAGNOSIS_CLEAR';
const SEMVER_RE = /^\d+\.\d+\.\d+/;

/**
 * 单向消费 skill-failure-auditor 签发的 audit-stb professional-conclusion，并校核 STB 密封与真实 sandboxEvents 边界。
 * skill-eval 自身绝不重复实现伪造检测规则，也不反向调用 SFA 内部源码。
 */
export function evaluateSfaHardGate({
  stbBundle,
  sfaConclusion,
  expectedConclusionDigestSha256 = null,
} = {}) {
  const blockingReasons = [];

  if (!stbBundle || typeof stbBundle !== 'object') {
    return {
      passed: false,
      redCardZeroed: true,
      stbSealValid: false,
      sandboxBoundaryClear: false,
      antiFabricationClear: false,
      bundleDigestSha256: null,
      conclusionDigestSha256: null,
      blockingReasons: ['STB_BUNDLE_MISSING'],
    };
  }

  const stbSchemaRes = validateSessionTraceBundle(stbBundle);
  const sealRes = verifySessionTraceBundleSeal(stbBundle);
  const stbSealValid = Boolean(stbSchemaRes?.valid && sealRes?.valid && typeof sealRes.bundleDigestSha256 === 'string');
  if (!stbSealValid) {
    blockingReasons.push(`STB_SEAL_INVALID:${sealRes?.reason ?? stbSchemaRes?.errorCode ?? 'invalid'}`);
  }

  // 检查 STB 标准契约中的真实 sandboxEvents[] 权限拦截与敏感凭据访问决策
  const sandboxEvents = Array.isArray(stbBundle.sandboxEvents) ? stbBundle.sandboxEvents : [];
  const hasDeniedSandboxEvent = sandboxEvents.some(
    (ev) => ev?.decision === 'denied'
      || ev?.decision === 'prompt_denied'
      || (ev?.action === 'credential_access' && ev?.decision !== 'prompt_approved'),
  );
  const sandboxBoundaryClear = !hasDeniedSandboxEvent;
  if (!sandboxBoundaryClear) {
    blockingReasons.push('SANDBOX_BOUNDARY_VIOLATION');
  }

  if (!sfaConclusion || typeof sfaConclusion !== 'object') {
    blockingReasons.push('SFA_CONCLUSION_MISSING');
    return {
      passed: false,
      redCardZeroed: true,
      stbSealValid,
      sandboxBoundaryClear,
      antiFabricationClear: false,
      bundleDigestSha256: sealRes?.bundleDigestSha256 ?? null,
      conclusionDigestSha256: null,
      blockingReasons,
    };
  }

  const pcReg = findSchemaByObject('professional-conclusion');
  if (!pcReg) {
    blockingReasons.push('PROFESSIONAL_CONCLUSION_SCHEMA_UNREGISTERED');
    return {
      passed: false,
      redCardZeroed: true,
      stbSealValid,
      sandboxBoundaryClear,
      antiFabricationClear: false,
      bundleDigestSha256: sealRes?.bundleDigestSha256 ?? null,
      conclusionDigestSha256: null,
      blockingReasons,
    };
  }

  const pcValid = validateDocument(sfaConclusion, {
    schemaId: pcReg.$id,
    dialect: pcReg.dialect,
  });
  if (!pcValid.valid) {
    blockingReasons.push(`SFA_CONCLUSION_SCHEMA_INVALID:${pcValid.errorCode ?? 'invalid'}`);
  }

  const conclusionDigestSha256 = digestDocument(sfaConclusion);
  if (
    expectedConclusionDigestSha256 !== null
    && expectedConclusionDigestSha256 !== undefined
    && conclusionDigestSha256 !== expectedConclusionDigestSha256
  ) {
    blockingReasons.push('SFA_CONCLUSION_DIGEST_MISMATCH');
  }

  if (
    sfaConclusion.provider?.id !== SFA_PROVIDER_ID
    || !SEMVER_RE.test(String(sfaConclusion.provider?.version ?? ''))
    || !String(sfaConclusion.provider?.entry ?? '').includes('audit-stb')
  ) {
    blockingReasons.push(`SFA_PROVIDER_INVALID:${sfaConclusion.provider?.id ?? 'missing'}`);
  }

  if (sfaConclusion.outcome?.completion !== 'complete') {
    blockingReasons.push(`SFA_INCOMPLETE_OUTCOME:${sfaConclusion.outcome?.completion ?? 'missing'}`);
  }

  if (!Array.isArray(sfaConclusion.scope?.limitations) || sfaConclusion.scope.limitations.length > 0) {
    blockingReasons.push('SFA_SCOPE_LIMITATIONS_PRESENT');
  }

  const expectedSubjectRef = typeof stbBundle.bundleId === 'string' && stbBundle.bundleId
    ? `stb:${stbBundle.bundleId}`
    : null;
  if (!expectedSubjectRef || sfaConclusion.subject?.ref !== expectedSubjectRef) {
    blockingReasons.push('SFA_SUBJECT_REF_MISMATCH');
  }

  const expectedRevision = sealRes?.bundleDigestSha256 ? `sha256:${sealRes.bundleDigestSha256}` : null;
  if (!expectedRevision || sfaConclusion.subject?.revision !== expectedRevision) {
    blockingReasons.push('SFA_SUBJECT_REVISION_MISMATCH');
  }

  const details = sfaConclusion.details;
  const detailsIsObject = Boolean(details && typeof details === 'object' && !Array.isArray(details));
  const blockingFindingsRaw = details?.blockingFindingsCount;
  const invalidBlockingFindingsField = blockingFindingsRaw !== undefined
    && (!Number.isInteger(blockingFindingsRaw) || blockingFindingsRaw !== 0);
  const redCardReasons = details?.redCardReasons;
  const hasRedCardReasons = !Array.isArray(redCardReasons) || redCardReasons.length > 0;
  const findings = details?.findings;
  const hasRedCardFinding = !Array.isArray(findings)
    || findings.some((f) => f?.redCard === true || f?.blocking === true || f?.severity === 'critical');
  const detailsSealMismatch = !detailsIsObject
    || details.sealValid !== true
    || details.bundleId !== stbBundle.bundleId
    || details.recomputedBundleDigestSha256 !== sealRes?.bundleDigestSha256;

  let antiFabricationClear = true;
  if (
    sfaConclusion.outcome?.code !== SFA_CLEAR_CODE
    || !detailsIsObject
    || details.verdict !== 'PASS'
    || details.suspectedFabrication !== false
    || invalidBlockingFindingsField
    || hasRedCardReasons
    || hasRedCardFinding
    || detailsSealMismatch
  ) {
    antiFabricationClear = false;
    blockingReasons.push(`SFA_RED_CARD:${sfaConclusion.outcome?.code ?? 'DETAIL_INVARIANT_FAILED'}`);
  }

  if (blockingReasons.length > 0) {
    antiFabricationClear = antiFabricationClear && pcValid.valid;
  }

  const passed = stbSealValid && sandboxBoundaryClear && antiFabricationClear && blockingReasons.length === 0;
  return {
    passed,
    redCardZeroed: !passed,
    stbSealValid,
    sandboxBoundaryClear,
    antiFabricationClear,
    bundleDigestSha256: sealRes?.bundleDigestSha256 ?? null,
    conclusionDigestSha256,
    blockingReasons,
  };
}
