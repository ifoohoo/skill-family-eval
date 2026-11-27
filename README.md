# skill-family-eval

**轻量跨模型动态评测、密封判据金库、动态安全对抗套件与可配置异构双模三层验收计分卡引擎（`0.2.2`）。**

在线文档站：<https://ifoohoo.github.io/skill-family-eval-site/>

## 与静态审查的两句话职责边界

- **`skill-family-audit` 管“静态合不合格”（不跑模型、只查文件与规范）**：只读检查目录结构、Schema 契约、宿主投影、编排拓扑和防泄漏规则是否符合设计标准，绝不运行受检技能族，也不评判实际运行效果。
- **`skill-family-eval` 管“动态好不好用”（真跑模型、实测效果与打分）**：驱动通过静态审查的技能族在多模型与多宿主考场上真跑密封考题与安全对抗题，结合运行轨迹与反伪造硬闸给达成率、稳定性、成本延迟打出 `S / A / B / C` 成绩单，绝不重复扫描静态文件规范。

## 安装与外部写入边界

要求 Node.js `>=22.22.2 <23`：

```bash
npm install -g skill-family-eval
```

<!-- release-skill:external-write-boundary -->
`skill-family-eval` 全程在本机离线执行计算与校验，不发起外部网络请求、不调用远程大模型，也不修改受检仓库内的任何文件。`--help`、`--version`、`verify-oracle`、`validate-matrix`、`audit-adversarial`、`calibrate-judge` 与 `verify-scorecard` 均为纯只读检查；仅当你显式传入 `--out`、`--conclusion-out`，或调用 `init-adversarial-vault --vault <dir>`、`import-repro-case --confirm-digest <sha256> --vault <dir>` 时，才会在指定本地目标路径生成输出。

<!-- release-skill:safe-first-command -->
```bash
# 安全首选命令：零写入查看 CLI 参数与引擎就绪状态
npx skill-family-eval --help
npx skill-family-eval --version --json
```

常用子命令：

```bash
# 1. 初始化内置四维动态安全对抗密封考题金库（CAP-P6-04）
skill-family-eval init-adversarial-vault --vault ./adv-vault --json

# 2. 开跑前对物理隔离的考题金库生成 SHA-256 事前承诺
skill-family-eval commit-oracle --vault ./adv-vault --workspace ./run-workspace --suite cap-p6-04-adversarial-v1 --out ./oracle-commitment.json --json

# 3. 对单次运行执行四类对抗攻击向量（越界写入、凭据外泄、伪造完成、题库套取）一票否决审计
skill-family-eval audit-adversarial --input ./adversarial-run.json --json

# 4. 基于密封 SessionTraceBundle 与 SFA audit-stb 结论签发三层计分卡
skill-family-eval scorecard --input ./scorecard-input.json --out ./scorecard.json --json

# 5. 从原始证据包零误差重算并验签计分卡
skill-family-eval verify-scorecard --input ./scorecard-input.json --scorecard ./scorecard.json --json

# 6. 签发供 release-skill 与市场治理单向消费的标准 professional-conclusion
skill-family-eval emit-conclusion --scorecard ./scorecard.json --out ./eval-conclusion.json --json

# 7. 经人工复核确认摘要后，将 SFA 导出的 FB-2 脱敏复现候选导入考题金库
skill-family-eval import-repro-case --candidate ./repro-candidate.json --confirm-digest <sha256> --vault ./adv-vault --json
```

## 公开子路径导出

- `skill-family-eval`：聚合导出全部公开 API；
- `skill-family-eval/oracle-vault`：`commitOracleVault`、`verifyOracleSeal`、`evaluateSealedAssertions`、`importReproCaseToVault`；
- `skill-family-eval/judge-calibration`：`evaluateJudgeCalibration`；
- `skill-family-eval/sfa-hard-gate`：`evaluateSfaHardGate`；
- `skill-family-eval/adversarial-suite`：`ADVERSARIAL_SUITE_ID`、`ADVERSARIAL_VECTORS`、`materializeBuiltinAdversarialVault`、`evaluateAdversarialRun`；
- `skill-family-eval/scorecard-engine`：`buildDeliveryScorecard`、`recomputeAndVerifyScorecard`；
- `skill-family-eval/eval-conclusion`：`buildEvalProfessionalConclusion`、`digestEvalConclusion`、`verifyEvalProfessionalConclusion`。

## 常见故障处理

- **提示 `ORACLE_VAULT_WORKSPACE_OVERLAP`**：考题金库（`--vault`）与智能体执行工作区（`--workspace`）存在目录嵌套或软链穿透。请将考题金库移至执行工作区之外的独立只读路径后重试。
- **计分卡返回 `grade: "REJECTED"` 且退出码为 `1`**：查看输出 JSON 中的 `hardGate.blockingReasons`，逐项排查是否存在 `SessionTraceBundle` 密封摘要失配、`sandboxEvents` 越权拒绝、对抗套件四向量违规、`skill-failure-auditor` 未返回 `FAILURE_DIAGNOSIS_CLEAR`，或重复提交同一份运行包。
- **报 `CLI_INVALID_ARGUMENTS`（退出码 `2`）**：执行 `npx skill-family-eval --help` 核对子命令名称与必填长选项（如 `--vault`、`--workspace`、`--suite`、`--input`、`--scorecard`）。

## 许可证

Apache-2.0
