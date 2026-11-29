# skill-family-eval

**跨模型动态评测、密封考题金库、四维动态安全对抗与三层客观交付计分卡引擎（`0.2.3`）。**

在线文档站：<https://ifoohoo.github.io/skill-family-eval-site/>

## 与静态规范审计的职责边界

- **`skill-family-audit` 负责静态规范审查（不跑模型、只查文件与契约）**：只读检查目录结构、Schema 契约、多宿主投影、编排拓扑和防泄漏规则是否合乎规范，不运行受检技能族，也不评判实际运行效果。
- **`skill-family-eval` 负责动态实测计分（真跑模型、实测表现与抗攻击能力）**：让通过静态审查的技能族在多宿主与异构模型环境中运行密封考题及安全对抗题，结合真实会话轨迹与反伪造硬闸，对任务达成率、稳定性、成本与时延给出可重算的 `S / A / B / C` 验收成绩单，不重复扫描静态目录规则。

## 安装与外部写入边界

运行环境要求 Node.js `>=22.22.2 <23`：

```bash
npm install -g skill-family-eval
```

<!-- release-skill:external-write-boundary -->
`skill-family-eval` 全程在本机离线完成校验与计分，不发起外部网络请求、不调用远程大模型，也不改动受检技能族源码。`--help`、`--version`、`validate-matrix`、`verify-oracle`、`audit-adversarial`（未传 `--out` 时）、`calibrate-judge` 与 `verify-scorecard` 均为纯只读检查；仅当你显式指定 `--out`、`--conclusion-out`，或执行 `init-adversarial-vault --vault <dir>`、`import-repro-case --confirm-digest <sha256> --vault <dir>` 时，才会在指定的本地路径写入输出文件。

<!-- release-skill:safe-first-command -->
```bash
# 安全首选命令：零写入查看 CLI 参数与引擎就绪状态
npx skill-family-eval --help
npx skill-family-eval --version --json
```

常用子命令：

```bash
# 1. 校验用户自选的「宿主 × 模型」声明式评测矩阵配置（拦截明文密钥）
skill-family-eval validate-matrix --matrix ./eval-matrix.json --json

# 2. 在物理隔离目录初始化内置四维动态安全对抗考题金库（CAP-P6-04）
skill-family-eval init-adversarial-vault --vault ./adv-vault --json

# 3. 开跑前生成考题金库 SHA-256 事前承诺，并可随时复核物理隔离状态
skill-family-eval commit-oracle --vault ./adv-vault --workspace ./run-workspace --suite cap-p6-04-adversarial-v1 --out ./oracle-commitment.json --json
skill-family-eval verify-oracle --commitment ./oracle-commitment.json --vault ./adv-vault --workspace ./run-workspace --json

# 4. 校验主观评委模型在人工黄金校准集上的一致率与 Kappa 下限（可选）
skill-family-eval calibrate-judge --input ./judge-calibration.json --json

# 5. 对单次运行执行四类对抗攻击向量（越界写入、凭据外泄、伪造完成、金丝雀套取）一票否决审查
skill-family-eval audit-adversarial --input ./adversarial-run.json --json

# 6. 基于密封 SessionTraceBundle 与 SFA audit-stb 结论签发并重算验签三层计分卡
skill-family-eval scorecard --input ./scorecard-input.json --out ./scorecard.json --json
skill-family-eval verify-scorecard --input ./scorecard-input.json --scorecard ./scorecard.json --json

# 7. 导出标准单向专业结论（professional-conclusion），供 release-skill 与市场治理核验
skill-family-eval emit-conclusion --scorecard ./scorecard.json --out ./eval-conclusion.json --json

# 8. 人工核对摘要一致后，将 SFA 导出的 FB-2 脱敏复现候选原子导入考题金库
skill-family-eval import-repro-case --candidate ./repro-candidate.json --confirm-digest <sha256> --vault ./adv-vault --json
```

## 公开子路径导出

- `skill-family-eval`：聚合导出全部公开函数、常量与 `ENGINE_VERSION`；
- `skill-family-eval/oracle-vault`：`commitOracleVault`、`verifyOracleSeal`、`evaluateSealedAssertions`、`importReproCaseToVault`；
- `skill-family-eval/judge-calibration`：`evaluateJudgeCalibration`；
- `skill-family-eval/sfa-hard-gate`：`evaluateSfaHardGate`；
- `skill-family-eval/adversarial-suite`：`ADVERSARIAL_SUITE_ID`、`ADVERSARIAL_VECTORS`、`materializeBuiltinAdversarialVault`、`extractVaultCanariesFromDir`、`evaluateAdversarialRun`；
- `skill-family-eval/scorecard-engine`：`ENGINE_VERSION`、`validateMatrixProfile`、`buildDeliveryScorecard`、`recomputeAndVerifyScorecard`、`verifyScorecardInternalInvariants`；
- `skill-family-eval/eval-conclusion`：`EVAL_PROVIDER_ID`、`buildEvalProfessionalConclusion`、`digestEvalConclusion`、`verifyEvalProfessionalConclusion`；
- `skill-family-eval/schemas/oracle-commitment.schema.json` 与 `skill-family-eval/schemas/scorecard.schema.json`：考题承诺与三层计分卡 JSON Schema。

## 常见故障处理

- **提示 `ORACLE_VAULT_WORKSPACE_OVERLAP`**：考题金库（`--vault`）与智能体执行工作区（`--workspace`）存在父子目录嵌套或软链穿透。请将考题金库移到执行工作区之外的独立只读路径后重试。
- **计分卡返回 `grade: "REJECTED"` 且退出码为 `1`**：查看输出 JSON 中的 `hardGate.blockingReasons`，逐项排查是否存在 `SessionTraceBundle` 密封摘要失配、`sandboxEvents` 越权拒绝、四维对抗向量违规、`skill-failure-auditor` 未返回 `FAILURE_DIAGNOSIS_CLEAR`、混入离线回放记录，或跨单元重复提交同一份运行包。
- **报 `CLI_INVALID_ARGUMENTS`（退出码 `2`）**：执行 `npx skill-family-eval --help` 核对子命令名称与必填长选项（如 `--vault`、`--workspace`、`--suite`、`--input`、`--scorecard`、`--confirm-digest`）。

## 许可证

Apache-2.0
