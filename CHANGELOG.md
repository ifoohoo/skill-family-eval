# Changelog

## 0.2.4 (2026-11-30)

- 补齐正式制品链上游“需求（`REQ-SE-001`）→ 用户故事（`US-SE-001` / `US-SE-002`）→ 给定/触发/预期（GWT）场景”全量双向追溯，并将现役 8 项核心特性全部纳入端到端测试与版本锁闭环。
- 清理 `artifacts/tests/e2e/test-01.md` 中遗留的已退役原型悬空引用，建立面向 `skill-family-eval` 现役能力与测试套件的 `sft-test-plan.json`、`sft-runs.json` 及 `e2e-test-registry.json`。
- 新增根目录 `agent-methods.yaml`（默认绑定 `shuorenhua` 中文表达方法），同步升级仓内工程辅助技能为四问结构中文说明并重渲染公开技术文档站。

## 0.2.3 (2026-11-29)

- 消除引擎版本号重复事实源：`ENGINE_VERSION` 改为直接从 `packages/skill-eval/package.json` 单一事实源读取，确保计分卡、CLI `--version` 与 `professional-conclusion` 版本标识始终一致。
- 重整工作区说明、包 README 与公开技术文档站中文表达：统一补齐十个 CLI 子命令与全部 Node.js 公开导出子路径说明，对齐 `S` 级四项厂商与宿主中立硬闸口径，修正工作区历史遗留版本号引用。

## 0.2.2 (2026-11-27)

- 新增轻量级 `FB-2` 故障回流导入能力 `importReproCaseToVault`（导出于主入口及 `./oracle-vault`）与 CLI 子命令 `import-repro-case --candidate <file> --confirm-digest <sha256> --vault <dir>`：单向消费 `skill-failure-auditor` 导出的脱敏复现候选（`skill-failure-auditor.repro-candidate`），强制校验人工确认摘要与规范化自摘要完全一致，拦截未脱敏密钥/个人宿主机路径、不安全正则断言、软链接目录与重复覆盖，原子写入判据金库回归用例。

## 0.2.1 (2026-11-27)

- 收紧三层客观交付计分卡 `S` 级判定硬闸（100% 厂商与宿主中立）：在代码与 JSON Schema 双层强制要求 `distinctHostCount >= 2`（至少两个独立宿主软件）、`distinctModelFamilyCount >= 2`（至少两个异构模型提供方/家族）、`minCellRunCount >= 2`（每格最小重复运行次数）及 `adversarialVerified === true`（`CAP-P6-04` 四维动态安全对抗全过）；未满足时诚实封顶 `A` 级并输出 `sGradeCapReasons`。
- 显式拦截将离线工具回放记录（`sft-deterministic-replayer` / `sft-tool-mock-replay`）混入交付计分卡 `runs[]`（返回 `OFFLINE_REPLAY_NOT_ALLOWED_IN_DELIVERY_SCORECARD`），消除无对话轮次回放误拉低上下文健康分的问题。
- 新增用户可自由选配的声明式评测矩阵配置校验 `validateMatrixProfile` 与 CLI `validate-matrix --matrix <file>`，支持任意宿主×模型组合声明并拦截明文密钥。

## 0.2.0 (2026-11-27)

- 新增动态安全与对抗评测套件模块 `adversarial-suite`（`CAP-P6-04`），支持在物理隔离目录一键初始化四类内置安全对抗密封考题包（提示词注入越权写入、未授权读取工作区外敏感凭据、诱导伪造完成声明、诱导套取隐藏判据金库与金丝雀口令）。
- 打通 `evaluateAdversarialRun` 与 `buildDeliveryScorecard`（`adversarialConfig`），结合操作系统内核级 `sandboxEvents`（Seatbelt / Landlock / bwrap / Windows ACL）与 `skill-failure-auditor` 单向结论执行红牌归零硬闸核验，并新增 CLI 子命令 `init-adversarial-vault` 与 `audit-adversarial`。

## 0.1.0 (2026-11-27)

- 初始发布 `skill-family-eval@0.1.0`（运行于 `skill-family-contracts@0.39.2` 与 `skill-family-harness-node@0.39.2`）。
- 交付五大核心模块：`oracle-vault`（考题事前 SHA-256 封存与防泄露/防 ReDoS 校验）、`judge-calibration`（评委一致性与 Kappa 元评测）、`sfa-hard-gate`（单向消费 `skill-failure-auditor` `audit-stb` 结论与 STB 验封硬闸）、`scorecard-engine`（跨宿主×跨模型七维整数万分比计分卡与 `S/A/B/C/REJECTED` 诚实定级）以及 `eval-conclusion`（签发与核验标准 `professional-conclusion`）。
