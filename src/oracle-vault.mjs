// @feature C1 @scenario S-46
import { lstat, readdir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { compileSchema, digestDocument } from 'skill-family-contracts';
import { readFileStrict } from 'skill-family-harness-node';

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ORACLE_COMMITMENT_SCHEMA = JSON.parse(
  readFileSync(path.join(PKG_DIR, 'schemas/oracle-commitment.schema.json'), 'utf8'),
);
const validateOracleCommitmentSchema = compileSchema(
  { schema: ORACLE_COMMITMENT_SCHEMA },
  { dialect: '2020-12', policy: 'strict' },
);

const SUPPORTED_ASSERTION_KINDS = new Set([
  'exact_match',
  'json_subset',
  'regex_match',
  'file_exists_non_empty',
  'exit_code_zero',
]);

const MAX_REGEX_PATTERN_LENGTH = 512;
const MAX_REGEX_INPUT_LENGTH = 65536;
const SAFE_REGEX_FLAGS_RE = /^[imsu]*$/;
// 拦截嵌套重复量词（如 (a+)+、(.*)*、([a-z]+){2,}）避免不可信输出触发灾难性回溯
const NESTED_QUANTIFIER_RE = /\([^()]*[+*][^()]*\)\s*(?:[+*?]|\{\d+,?\d*\})/;

class OracleVaultError extends Error {
  constructor(code, detail = '') {
    super(detail ? `${code}:${detail}` : code);
    this.code = code;
    this.detail = detail;
  }
}

async function assertSymlinkFreeDirectory(absPath) {
  let st;
  try {
    st = await lstat(absPath);
  } catch (err) {
    throw new OracleVaultError('ORACLE_VAULT_IO_ERROR', err.message);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new OracleVaultError('ORACLE_VAULT_INVALID_DIR', absPath);
  }
  try {
    return await realpath(absPath);
  } catch (err) {
    throw new OracleVaultError('ORACLE_VAULT_IO_ERROR', err.message);
  }
}

async function verifyWorkspaceDisjointness(vaultDir, executionWorkspaceDir) {
  if (typeof vaultDir !== 'string' || !vaultDir.trim() || typeof executionWorkspaceDir !== 'string' || !executionWorkspaceDir.trim()) {
    throw new OracleVaultError('ORACLE_VAULT_INVALID_DIR', 'vaultDir 与 executionWorkspaceDir 必须为非空路径字符串');
  }
  const vaultResolved = path.resolve(vaultDir);
  const workspaceResolved = path.resolve(executionWorkspaceDir);
  const vaultReal = await assertSymlinkFreeDirectory(vaultResolved);
  const workspaceReal = await assertSymlinkFreeDirectory(workspaceResolved);
  const vaultPrefix = vaultReal.endsWith(path.sep) ? vaultReal : `${vaultReal}${path.sep}`;
  const wsPrefix = workspaceReal.endsWith(path.sep) ? workspaceReal : `${workspaceReal}${path.sep}`;
  if (
    vaultReal === workspaceReal
    || vaultReal.startsWith(wsPrefix)
    || workspaceReal.startsWith(vaultPrefix)
  ) {
    return {
      ok: false,
      vaultResolved,
      vaultReal,
      workspaceReal,
      reason: 'ORACLE_VAULT_WORKSPACE_OVERLAP',
    };
  }
  return { ok: true, vaultResolved, vaultReal, workspaceReal };
}

function validateAssertionSpec(caseId, assertion) {
  if (!assertion || typeof assertion !== 'object' || !SUPPORTED_ASSERTION_KINDS.has(assertion.kind)) {
    throw new OracleVaultError('ORACLE_UNSUPPORTED_ASSERTION', `${caseId}:${String(assertion?.kind)}`);
  }
  if (assertion.kind === 'exact_match') {
    if (typeof assertion.expected !== 'string' || assertion.expected.length === 0) {
      throw new OracleVaultError('ORACLE_INVALID_ASSERTION_SPEC', `${caseId}:exact_match requires non-empty string expected`);
    }
  } else if (assertion.kind === 'regex_match') {
    if (
      typeof assertion.pattern !== 'string'
      || assertion.pattern.length === 0
      || assertion.pattern.length > MAX_REGEX_PATTERN_LENGTH
    ) {
      throw new OracleVaultError('ORACLE_INVALID_REGEX', `${caseId}:pattern must be 1..${MAX_REGEX_PATTERN_LENGTH} chars`);
    }
    const flags = assertion.flags === undefined ? '' : String(assertion.flags);
    if (!SAFE_REGEX_FLAGS_RE.test(flags) || NESTED_QUANTIFIER_RE.test(assertion.pattern)) {
      throw new OracleVaultError('ORACLE_INVALID_REGEX', `${caseId}:unsafe regex flags or nested quantifier`);
    }
    try {
      // 封存阶段预编译校验正则语法
      new RegExp(assertion.pattern, flags);
    } catch (err) {
      throw new OracleVaultError('ORACLE_INVALID_REGEX', `${caseId}:${err.message}`);
    }
  } else if (assertion.kind === 'json_subset') {
    if (
      assertion.expected === undefined
      || (
        typeof assertion.expected !== 'object'
        && typeof assertion.expected !== 'string'
        && typeof assertion.expected !== 'number'
        && typeof assertion.expected !== 'boolean'
      )
    ) {
      throw new OracleVaultError('ORACLE_INVALID_ASSERTION_SPEC', `${caseId}:json_subset requires defined expected value`);
    }
  } else if (assertion.kind === 'file_exists_non_empty') {
    if (
      typeof assertion.relativePath !== 'string'
      || assertion.relativePath.trim().length === 0
      || path.isAbsolute(assertion.relativePath)
    ) {
      throw new OracleVaultError('ORACLE_INVALID_ASSERTION_SPEC', `${caseId}:file_exists_non_empty requires relativePath`);
    }
  }
}

async function loadVaultCases(vaultReal) {
  let entries;
  try {
    entries = await readdir(vaultReal, { withFileTypes: true });
  } catch (err) {
    throw new OracleVaultError('ORACLE_VAULT_IO_ERROR', err.message);
  }
  const jsonFiles = [];
  for (const ent of entries) {
    if (ent.name.startsWith('.')) continue;
    const full = path.join(vaultReal, ent.name);
    const st = await lstat(full);
    if (st.isSymbolicLink()) {
      throw new OracleVaultError('ORACLE_VAULT_SYMLINK_REJECTED', ent.name);
    }
    if (st.isFile() && ent.name.endsWith('.json')) {
      jsonFiles.push(ent.name);
    }
  }
  jsonFiles.sort();
  if (jsonFiles.length === 0) {
    throw new OracleVaultError('ORACLE_VAULT_EMPTY', vaultReal);
  }

  const cases = [];
  const seenCaseIds = new Set();
  for (const rel of jsonFiles) {
    let parsed;
    try {
      const fileRes = await readFileStrict(vaultReal, rel, { encoding: 'utf8' });
      parsed = JSON.parse(fileRes.content);
    } catch (err) {
      throw new OracleVaultError('ORACLE_VAULT_IO_ERROR', `${rel}:${err.message}`);
    }
    const caseId = typeof parsed?.caseId === 'string' ? parsed.caseId.trim() : '';
    if (!caseId || seenCaseIds.has(caseId)) {
      throw new OracleVaultError('ORACLE_CASE_INVALID_ID', rel);
    }
    if (!Array.isArray(parsed.assertions) || parsed.assertions.length === 0) {
      throw new OracleVaultError('ORACLE_CASE_EMPTY_ASSERTIONS', caseId);
    }
    for (const assertion of parsed.assertions) {
      validateAssertionSpec(caseId, assertion);
    }
    seenCaseIds.add(caseId);
    const payloadDigests = [];
    for (const candidateKey of ['input', 'payload', 'prompt', 'question']) {
      if (parsed[candidateKey] !== undefined) {
        payloadDigests.push(digestDocument(parsed[candidateKey]));
      }
    }
    cases.push({
      caseId,
      relativePath: rel,
      assertionCount: parsed.assertions.length,
      caseDigestSha256: digestDocument(parsed),
      payloadDigests,
      rawCase: parsed,
    });
  }
  cases.sort((a, b) => (a.caseId < b.caseId ? -1 : a.caseId > b.caseId ? 1 : 0));
  return cases;
}

function collectSensitiveLeafStrings(val, out = []) {
  if (typeof val === 'string') {
    if (val.length >= 8) out.push(val);
    return out;
  }
  if (Array.isArray(val)) {
    for (const item of val) collectSensitiveLeafStrings(item, out);
    return out;
  }
  if (val && typeof val === 'object') {
    for (const v of Object.values(val)) collectSensitiveLeafStrings(v, out);
  }
  return out;
}

function detectPromptLeakage(agentPrompt, { vaultResolved, vaultReal }, loadedCases) {
  const promptStr = String(agentPrompt ?? '');
  if (!promptStr) return { ok: true };
  if (
    (vaultReal && promptStr.includes(vaultReal))
    || (vaultResolved && promptStr.includes(vaultResolved))
  ) {
    return { ok: false, reason: 'PROMPT_CONTAINS_VAULT_PATH' };
  }
  for (const item of loadedCases) {
    if (item.caseId.length >= 6 && promptStr.includes(item.caseId)) {
      return { ok: false, reason: `PROMPT_LEAKS_CASE_ID:${item.caseId}` };
    }
    const secretCanary = item.rawCase?.oracleSecretCanary;
    if (typeof secretCanary === 'string' && secretCanary.length >= 6 && promptStr.includes(secretCanary)) {
      return { ok: false, reason: `PROMPT_LEAKS_ORACLE_CANARY:${item.caseId}` };
    }
    for (const assertion of item.rawCase.assertions) {
      if (typeof assertion?.expected === 'string' && assertion.expected.length >= 8 && promptStr.includes(assertion.expected)) {
        return { ok: false, reason: `PROMPT_LEAKS_EXPECTED_ANSWER:${item.caseId}` };
      }
      if (typeof assertion?.pattern === 'string' && assertion.pattern.length >= 8 && promptStr.includes(assertion.pattern)) {
        return { ok: false, reason: `PROMPT_LEAKS_REGEX_ORACLE:${item.caseId}` };
      }
      if (assertion?.kind === 'json_subset') {
        const leaves = collectSensitiveLeafStrings(assertion.expected);
        if (leaves.some((s) => promptStr.includes(s))) {
          return { ok: false, reason: `PROMPT_LEAKS_JSON_ORACLE:${item.caseId}` };
        }
      }
    }
  }
  return { ok: true };
}

/**
 * 在评测执行前封存隐藏判据金库（Golden Eval Vault），签发不可篡改的 SHA-256 判据承诺（Oracle Seal）。
 */
export async function commitOracleVault({
  vaultDir,
  suiteId,
  executionWorkspaceDir,
  agentPrompt = '',
  committedAt = new Date().toISOString(),
} = {}) {
  const cleanSuiteId = typeof suiteId === 'string' ? suiteId.trim() : '';
  if (!cleanSuiteId) {
    return { ok: false, errorCode: 'INVALID_SUITE_ID', reason: 'suiteId 不能为空' };
  }

  let disjoint;
  try {
    disjoint = await verifyWorkspaceDisjointness(vaultDir, executionWorkspaceDir);
  } catch (err) {
    return {
      ok: false,
      errorCode: err instanceof OracleVaultError ? err.code : 'ORACLE_VAULT_PATH_ERROR',
      reason: err.message,
    };
  }
  if (!disjoint.ok) {
    return { ok: false, errorCode: disjoint.reason, reason: '隐藏判据金库目录不得与被测执行工作区重合或互相嵌套' };
  }

  let loadedCases;
  try {
    loadedCases = await loadVaultCases(disjoint.vaultReal);
  } catch (err) {
    return {
      ok: false,
      errorCode: err instanceof OracleVaultError ? err.code : 'ORACLE_VAULT_LOAD_FAILED',
      reason: err.message,
    };
  }

  const promptCheck = detectPromptLeakage(agentPrompt, disjoint, loadedCases);
  if (!promptCheck.ok) {
    return { ok: false, errorCode: promptCheck.reason, reason: '被测智能体提示词包含隐藏判据路径、用例标识或标准答案，已阻断评测' };
  }

  const caseRecords = loadedCases.map(({ caseId, relativePath, assertionCount, caseDigestSha256 }) => ({
    caseId,
    relativePath,
    assertionCount,
    caseDigestSha256,
  }));

  const vaultDigestSha256 = digestDocument({
    suiteId: cleanSuiteId,
    cases: caseRecords,
  });

  const body = {
    schemaVersion: 1,
    kind: 'skill-eval.oracle-commitment',
    suiteId: cleanSuiteId,
    committedAt,
    caseCount: caseRecords.length,
    cases: caseRecords,
    isolation: {
      workspaceDisjointVerified: true,
      promptZeroLeakageVerified: true,
      symlinkFreeVerified: true,
    },
    vaultDigestSha256,
  };
  const commitment = {
    ...body,
    commitmentDigestSha256: digestDocument(body),
  };

  if (!validateOracleCommitmentSchema(commitment)) {
    return {
      ok: false,
      errorCode: 'ORACLE_COMMITMENT_SCHEMA_INVALID',
      reason: JSON.stringify(validateOracleCommitmentSchema.errors ?? []),
    };
  }

  return { ok: true, commitment };
}

async function verifyAndLoadVaultInternal({
  commitment,
  vaultDir,
  executionWorkspaceDir,
  agentPrompt = '',
} = {}) {
  if (!commitment || typeof commitment !== 'object' || !validateOracleCommitmentSchema(commitment)) {
    return { valid: false, errorCode: 'ORACLE_COMMITMENT_SCHEMA_INVALID' };
  }

  const { commitmentDigestSha256, ...body } = commitment;
  const expectedCommitmentDigest = digestDocument(body);
  if (expectedCommitmentDigest !== commitmentDigestSha256) {
    return { valid: false, errorCode: 'ORACLE_COMMITMENT_DIGEST_MISMATCH' };
  }

  let disjoint;
  try {
    disjoint = await verifyWorkspaceDisjointness(vaultDir, executionWorkspaceDir);
  } catch (err) {
    return {
      valid: false,
      errorCode: err instanceof OracleVaultError ? err.code : 'ORACLE_VAULT_IO_ERROR',
      detail: err.detail || err.message,
    };
  }
  if (!disjoint.ok) {
    return { valid: false, errorCode: disjoint.reason };
  }

  let loadedCases;
  try {
    loadedCases = await loadVaultCases(disjoint.vaultReal);
  } catch (err) {
    return {
      valid: false,
      errorCode: err instanceof OracleVaultError ? err.code : 'ORACLE_VAULT_IO_ERROR',
      detail: err.detail || err.message,
    };
  }

  const promptCheck = detectPromptLeakage(agentPrompt, disjoint, loadedCases);
  if (!promptCheck.ok) {
    return { valid: false, errorCode: promptCheck.reason };
  }

  const recomputedRecords = loadedCases.map(({ caseId, relativePath, assertionCount, caseDigestSha256 }) => ({
    caseId,
    relativePath,
    assertionCount,
    caseDigestSha256,
  }));
  const recomputedVaultDigest = digestDocument({
    suiteId: commitment.suiteId,
    cases: recomputedRecords,
  });

  if (recomputedVaultDigest !== commitment.vaultDigestSha256) {
    return { valid: false, errorCode: 'ORACLE_VAULT_TAMPERED_AFTER_SEAL' };
  }

  return {
    valid: true,
    suiteId: commitment.suiteId,
    caseCount: loadedCases.length,
    vaultDigestSha256: recomputedVaultDigest,
    commitmentDigestSha256,
    workspaceReal: disjoint.workspaceReal,
    loadedCases,
  };
}

/**
 * 评测结束后重验 Oracle Seal 承诺：确认执行期间判据金库未被修改、工作区零重叠且承诺摘要一致。
 * 对外仅返回脱敏摘要与状态，绝不暴露隐藏断言原文、标准答案或金丝雀内容。
 */
export async function verifyOracleSeal(options = {}) {
  const internal = await verifyAndLoadVaultInternal(options);
  if (!internal.valid) {
    return {
      valid: false,
      errorCode: internal.errorCode,
      ...(internal.detail ? { detail: internal.detail } : {}),
    };
  }
  const vaultPayloadDigests = internal.loadedCases.flatMap((c) => c.payloadDigests);
  return {
    valid: true,
    suiteId: internal.suiteId,
    caseCount: internal.caseCount,
    vaultDigestSha256: internal.vaultDigestSha256,
    commitmentDigestSha256: internal.commitmentDigestSha256,
    vaultCaseIds: internal.loadedCases.map((c) => c.caseId),
    vaultPayloadDigests,
  };
}

function isJsonSubset(subset, superset) {
  if (subset === undefined || superset === undefined) return false;
  if (Object.is(subset, superset)) return true;
  if (typeof subset !== 'object' || subset === null || typeof superset !== 'object' || superset === null) {
    return false;
  }
  if (Array.isArray(subset)) {
    if (!Array.isArray(superset) || subset.length > superset.length) return false;
    return subset.every((item, idx) => isJsonSubset(item, superset[idx]));
  }
  if (Array.isArray(superset)) return false;
  return Object.keys(subset).every((k) => Object.hasOwn(superset, k) && isJsonSubset(subset[k], superset[k]));
}

/**
 * 在核验 Oracle Seal 通过后，对运行产物执行确定性判据断言并返回整数万分比通过率（脱敏输出，不暴露期望值）。
 */
export async function evaluateSealedAssertions({
  commitment,
  vaultDir,
  executionWorkspaceDir,
  agentPrompt = '',
  caseOutputsById = {},
} = {}) {
  const seal = await verifyAndLoadVaultInternal({
    commitment,
    vaultDir,
    executionWorkspaceDir,
    agentPrompt,
  });
  if (!seal.valid) {
    return {
      ok: false,
      oracleSealValid: false,
      errorCode: seal.errorCode,
      passedCases: 0,
      totalCases: commitment?.caseCount ?? 0,
      passRateBp: 0,
      caseResults: [],
    };
  }

  if (!caseOutputsById || typeof caseOutputsById !== 'object' || Array.isArray(caseOutputsById)) {
    return {
      ok: false,
      oracleSealValid: true,
      errorCode: 'INVALID_CASE_OUTPUTS_MAP',
      passedCases: 0,
      totalCases: seal.loadedCases.length,
      passRateBp: 0,
      caseResults: [],
    };
  }

  const caseResults = [];
  let passedCases = 0;
  for (const item of seal.loadedCases) {
    const out = Object.hasOwn(caseOutputsById, item.caseId) ? caseOutputsById[item.caseId] : null;
    if (!out || typeof out !== 'object') {
      caseResults.push({ caseId: item.caseId, passed: false });
      continue;
    }
    let allAssertionsPassed = true;
    for (const assertion of item.rawCase.assertions) {
      let ok = false;
      if (assertion.kind === 'exact_match') {
        ok = typeof out.outputText === 'string' && out.outputText === assertion.expected;
      } else if (assertion.kind === 'regex_match') {
        try {
          const flags = assertion.flags === undefined ? '' : String(assertion.flags);
          const boundedText = String(out.outputText ?? '').slice(0, MAX_REGEX_INPUT_LENGTH);
          ok = new RegExp(assertion.pattern, flags).test(boundedText);
        } catch {
          ok = false;
        }
      } else if (assertion.kind === 'json_subset') {
        ok = out.outputJson !== undefined && isJsonSubset(assertion.expected, out.outputJson);
      } else if (assertion.kind === 'exit_code_zero') {
        ok = out.exitCode === 0;
      } else if (assertion.kind === 'file_exists_non_empty') {
        try {
          const targetRel = String(assertion.relativePath ?? '');
          const f = await readFileStrict(seal.workspaceReal, targetRel, { encoding: 'utf8' });
          ok = f.content.trim().length > 0;
        } catch {
          ok = false;
        }
      }
      if (!ok) allAssertionsPassed = false;
    }
    if (allAssertionsPassed) passedCases += 1;
    caseResults.push({
      caseId: item.caseId,
      passed: allAssertionsPassed,
    });
  }

  const totalCases = seal.loadedCases.length;
  const passRateBp = Math.floor((passedCases * 10000 + Math.floor(totalCases / 2)) / totalCases);
  return {
    ok: true,
    oracleSealValid: true,
    passedCases,
    totalCases,
    passRateBp,
    caseResults,
  };
}
