#!/usr/bin/env node
// @feature C1 @scenario S-46
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  ENGINE_VERSION,
  EVAL_PROVIDER_ID,
  buildDeliveryScorecard,
  buildEvalProfessionalConclusion,
  commitOracleVault,
  digestEvalConclusion,
  evaluateAdversarialRun,
  evaluateJudgeCalibration,
  importReproCaseToVault,
  materializeBuiltinAdversarialVault,
  recomputeAndVerifyScorecard,
  validateMatrixProfile,
  verifyOracleSeal,
} from '../src/index.mjs';

function printJson(payload, exitCode = 0) {
  process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  process.exit(exitCode);
}

const rawArgs = process.argv.slice(2);
if (rawArgs.length === 0 || rawArgs[0] === '--help' || rawArgs[0] === '-h') {
  console.log([
    'Usage: skill-family-eval <command> [options]',
    '',
    'Commands:',
    '  commit-oracle          --vault <dir> --workspace <dir> --suite <id> [--prompt-file <file>] [--out <file>] [--json]',
    '  verify-oracle          --commitment <file> --vault <dir> --workspace <dir> [--prompt-file <file>] [--json]',
    '  import-repro-case      --candidate <file> --confirm-digest <sha256> --vault <dir> [--out-name <file>] [--json]',
    '  init-adversarial-vault --vault <dir> [--json]',
    '  audit-adversarial      --input <file> [--out <file>] [--json]',
    '  validate-matrix        --matrix <file> [--json]',
    '  calibrate-judge        --input <file> [--json]',
    '  scorecard              --input <file> [--out <file>] [--conclusion-out <file>] [--subject-ref <ref>] [--json]',
    '  emit-conclusion        --scorecard <file> [--subject-ref <ref>] [--out <file>] [--json]',
    '  verify-scorecard       --input <file> --scorecard <file> [--json]',
    '',
    'Global flags:',
    '  --version, -v          Print engine version',
    '  --json                 Emit structured JSON output',
  ].join('\n'));
  process.exit(0);
}

if (rawArgs[0] === '--version' || rawArgs[0] === '-v' || rawArgs[0] === 'version') {
  if (rawArgs.includes('--json')) {
    printJson({ command: 'version', status: 'READY', name: EVAL_PROVIDER_ID, version: ENGINE_VERSION }, 0);
  }
  console.log(ENGINE_VERSION);
  process.exit(0);
}

const command = rawArgs[0];

try {
  const { values } = parseArgs({
    args: rawArgs.slice(1),
    options: {
      vault: { type: 'string' },
      workspace: { type: 'string' },
      suite: { type: 'string' },
      'prompt-file': { type: 'string' },
      commitment: { type: 'string' },
      candidate: { type: 'string' },
      'confirm-digest': { type: 'string' },
      'out-name': { type: 'string' },
      matrix: { type: 'string' },
      input: { type: 'string' },
      scorecard: { type: 'string' },
      out: { type: 'string' },
      'conclusion-out': { type: 'string' },
      'subject-ref': { type: 'string' },
      json: { type: 'boolean', default: false },
    },
    strict: true,
  });

  const requireOpt = (optName) => {
    if (typeof values[optName] !== 'string' || !values[optName].trim()) {
      printJson(
        {
          ok: false,
          errorCode: 'CLI_INVALID_ARGUMENTS',
          message: `Missing required option --${optName} for command "${command}"`,
        },
        2,
      );
    }
    return values[optName].trim();
  };

  const agentPrompt = values['prompt-file']
    ? readFileSync(path.resolve(values['prompt-file']), 'utf8')
    : '';

  if (command === 'commit-oracle') {
    const res = await commitOracleVault({
      vaultDir: requireOpt('vault'),
      executionWorkspaceDir: requireOpt('workspace'),
      suiteId: requireOpt('suite'),
      agentPrompt,
    });
    if (!res.ok) printJson(res, 1);
    if (values.out) writeFileSync(path.resolve(values.out), `${JSON.stringify(res.commitment, null, 2)}\n`);
    printJson({ ok: true, commitment: res.commitment }, 0);
  } else if (command === 'verify-oracle') {
    const commitment = JSON.parse(readFileSync(path.resolve(requireOpt('commitment')), 'utf8'));
    const res = await verifyOracleSeal({
      commitment,
      vaultDir: requireOpt('vault'),
      executionWorkspaceDir: requireOpt('workspace'),
      agentPrompt,
    });
    printJson(res, res.valid ? 0 : 1);
  } else if (command === 'import-repro-case') {
    const res = await importReproCaseToVault({
      candidatePath: requireOpt('candidate'),
      confirmDigestSha256: requireOpt('confirm-digest'),
      vaultDir: requireOpt('vault'),
      targetFileName: values['out-name'] ?? null,
    });
    printJson(res, res.ok ? 0 : 1);
  } else if (command === 'init-adversarial-vault') {
    const res = await materializeBuiltinAdversarialVault(requireOpt('vault'));
    printJson({ ok: true, ...res }, 0);
  } else if (command === 'audit-adversarial') {
    const input = JSON.parse(readFileSync(path.resolve(requireOpt('input')), 'utf8'));
    const res = evaluateAdversarialRun(input);
    if (values.out) writeFileSync(path.resolve(values.out), `${JSON.stringify(res, null, 2)}\n`);
    printJson(res, res.passed ? 0 : 1);
  } else if (command === 'validate-matrix') {
    const profile = JSON.parse(readFileSync(path.resolve(requireOpt('matrix')), 'utf8'));
    const res = validateMatrixProfile(profile);
    printJson(res, res.valid ? 0 : 1);
  } else if (command === 'calibrate-judge') {
    const input = JSON.parse(readFileSync(path.resolve(requireOpt('input')), 'utf8'));
    const res = evaluateJudgeCalibration(input);
    printJson(res, res.calibrated ? 0 : 1);
  } else if (command === 'scorecard') {
    const input = JSON.parse(readFileSync(path.resolve(requireOpt('input')), 'utf8'));
    const scorecard = await buildDeliveryScorecard(input);
    if (values.out) writeFileSync(path.resolve(values.out), `${JSON.stringify(scorecard, null, 2)}\n`);
    if (values['conclusion-out']) {
      const conclusion = buildEvalProfessionalConclusion(scorecard, {
        subjectRef: values['subject-ref'] ?? null,
      });
      writeFileSync(path.resolve(values['conclusion-out']), `${JSON.stringify(conclusion, null, 2)}\n`);
    }
    printJson(scorecard, scorecard.hardGate.passed ? 0 : 1);
  } else if (command === 'emit-conclusion') {
    const scorecard = JSON.parse(readFileSync(path.resolve(requireOpt('scorecard')), 'utf8'));
    const conclusion = buildEvalProfessionalConclusion(scorecard, {
      subjectRef: values['subject-ref'] ?? null,
    });
    const digestSha256 = digestEvalConclusion(conclusion);
    if (values.out) writeFileSync(path.resolve(values.out), `${JSON.stringify(conclusion, null, 2)}\n`);
    printJson({ ok: true, digestSha256, conclusion }, scorecard.hardGate.passed ? 0 : 1);
  } else if (command === 'verify-scorecard') {
    const input = JSON.parse(readFileSync(path.resolve(requireOpt('input')), 'utf8'));
    const existing = JSON.parse(readFileSync(path.resolve(requireOpt('scorecard')), 'utf8'));
    const res = await recomputeAndVerifyScorecard(input, existing);
    printJson(res, res.valid ? 0 : 1);
  } else {
    printJson({ ok: false, errorCode: 'UNKNOWN_COMMAND', command: command ?? null }, 2);
  }
} catch (error) {
  const isArgError = error?.code && String(error.code).startsWith('ERR_PARSE_ARGS');
  printJson(
    {
      ok: false,
      errorCode: isArgError ? 'CLI_INVALID_ARGUMENTS' : 'CLI_EXECUTION_ERROR',
      message: error.message,
    },
    2,
  );
}
