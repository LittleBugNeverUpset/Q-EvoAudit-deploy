# 实验记录（Experiment Log）

> **2026-12-21 状态提示：以下主要是 pre-W5 历史实验日志。**
> 当前 W5 推荐式 RSI 的进度、27B 主策略和下一步命令，请查看主工作区 docs/reports/HANDOFF-2026-12-21.md、docs/plans/W5-Recommender-RSI-Plan.md 以及 m2-server/data/experience/README.md。

> **单一事实来源**：每次实验 = 一个新的 `E0x` 报告 + `results/<RUN>/` 原始轨迹。
> 不改历史报告；结论变化写新的 step。服务器端看本文件的“当前状态”和下一步命令即可。

## 当前状态

| 项 | 值 |
|----|----|
| 阶段 | M4 · W3 完成（策略未迁移；RSI 线待决策） |
| 当前代码 | W2 基线 `m2.v5`；W3 `m2.v6`（policy schema/runtime/guard，prompt 不变） |
| 最新结果（7B） | **E11 dev_v4**：生产 usage 0.648、mode 0.907、生产覆盖 98.2%、L4 0 |
| 最新结果（14B） | **E12 dev_v4_14b**：生产 usage **0.731**、元组 **0.615**、生产覆盖 94.5%、L4 0 |
| 主模型 | **14B（Ollama q4_K_M）**；7B 作小模型对照 |
| 中间版本（非最终） | E06 dev_v2、E07 test_premature |
| 污染警告 | `test_premature` 已提前跑过 test 集，**不能再当留出集** |
| 最新结果（留出） | **E14 test_v1**：生产 usage **0.524**、primitive 0.857、mode 0.929、L4 0；跨领域差距明显 |
| 最新结果（RSI-heldout） | **E16 R1 否定**：R1_all usage 0.619、过度解析 **29**、充分性 **0.310**；工具步数 0；三组均未过线 |
| **下一步** | **决定**：W4（多领域 dev + leave-one-repo-out）或停止 RSI 线；见 [w3-results](../docs/analysis/w3-results.md) |
| 说明 | 14B 在 L4 上倾向弃权（62/83），FP=0；论文需说明 |

### 当前 M2 配置（已冻结）

| 项 | 值 |
|----|----|
| 模型 | `qwen2.5-coder:14b`（Ollama，q4_K_M，digest `9ec8897f…`） |
| 代码 | m2.v4（L4=可解析答案、HMAC 证据守卫、mode 归一化） |
| 预算 | 6 步工具、`format=json` |
| dev 结果 | 生产 usage 0.731、元组 0.615、生产覆盖 94.5%、L4 误报 0 |

### E13 / E14：test_v1 与留出评测

- test_v1：60 条（42 生产 + 18 L4），3 个新仓库；A/B 标注 + 仲裁完成（usage κ=0.851、
  effort 加权 κ=0.977，证据有效率 1.0）。
- E14（14B，m2.v4）：生产覆盖 **100%**、usage **0.524**、primitive 0.857、mode 0.929、
  L4 误报 **0/18**；与 dev（usage 0.731）相比跨领域差距约 20.7 点。
- **M2 冻结为 m2.v4-14b 基线**；不在 test_v1 上调 prompt。

### E15（M3，工程侧，已完成）

M3 引擎在主工作区完成（矩阵 v1、advisory、report、cli；360 条共识事实 fallback 0；
dev action 0.873/0.909、test_v1 0.667）。M3 不需要服务器运行，因此 deploy 端没有单独轨迹。

### E16：RSI Round 1（M4 W2）

- R0：从 `dev_v4_14b` 筛出 RSI-heldout（66 条）；已算：覆盖 92.9%、usage（全部生产）
  0.619、过度解析 26、充分性判定 0.381、工具步数均值 0。
- Gate v2：3 卡 + 2 Playbook 全部通过（seed ΔFP=0；held-out 只报告；TLS 卡在 1 条
  “注释提到 TLS”的压力样本上触发，已知边界）。
- R1（已跑，三种消融）：R1_all 覆盖 100%、usage（全部生产）0.619、过度解析 **29**、
  充分性 **0.310**、工具步数 **0**；R1_card 与 R1_all 相同；R0_v5 usage 0.667。
  **未通过任何通过线**。
- 失败模式：卡注入 41/42，但模型用 `Resolved UNKNOWN/Unknown` 代替 `Abstain`；
  TLS/SSH 卡与 Playbook 在 heldout 选择 0 次。
- 详见 [E16](experiments/E16-m4-rsi-round1.md)、
  [R1 分析](../docs/analysis/m4-w2-r1-results.md)。

## 步骤索引

| Step | 状态 | 日期 | 问题 | 数据 | run 目录 | 关键结果 | 决策 |
|------|------|------|------|------|----------|----------|------|
| [E01](experiments/E01-smoke.md) | 完成 | 12-09 | 链路能否跑通 | 1 条 | `results/smoke/` | success 1，5.1s | 进入 E02 |
| [E02](experiments/E02-pilot1.md) | 完成 | 12-09 | 旧 prompt 20 条 | 20 dev | `results/pilot/` | 覆盖 65%，usage 0.111，L4 40% | 改 prompt → E04 |
| [E03](experiments/E03-dev1.md) | 完成 | 12-09 | 旧 prompt 全量基线 | 138 dev | `results/dev/` | 覆盖 53.6%，usage 0.259，L4 56.6% | 改 prompt |
| [E04](experiments/E04-pilot2.md) | 完成 | 12-09 | prompt v2 效果 | 20 dev | `results/pilot2/` | 覆盖 100%，usage 0.30，L4 50%，mode 0.30 | 加硬约束/归一化 → E05 |
| [E05](experiments/E05-pilot3.md) | **完成（有效）** | 12-09 | 硬约束+归一化 | 20 dev | `results/pilot3/` | 覆盖 95%，usage **0.80**，L4 **0**，mode 0.20 | 修 mode 可见性 → E08 |
| [E06](experiments/E06-dev-v2.md) | 完成（中间版本） | 12-09 | 扩到 138 | 138 dev | `results/dev_v2/` | 覆盖 89%，usage 0.489，L4 0，mode 0.426 | 不作为最终结果 |
| [E07](experiments/E07-test-premature.md) | 完成（污染） | 12-09 | 提前看 test | 162 test | `results/test_premature/` | 覆盖 86%，usage 0.451，L4 5/52 | 仅诊断；test 需重跑 |
| [E08](experiments/E08-pilot4.md) | **完成（有效）** | 12-09 | m2.v3 修正 mode | 20 dev | `results/pilot4/` | 覆盖 95%，usage **0.90**，L4 **0**；mode 守卫后 **1.00** | 进入 E09 |
| [E09](experiments/E09-dev-v3.md) | **完成（有效）** | 12-09 | 全量验收 | 138 dev | `results/dev_v3/` | 覆盖 87%，usage **0.674**，mode **0.891**，L4 **0** | 进入 E10 |
| [E10](experiments/E10-dev-v3-14b.md) | 完成（诊断，非公平） | 12-09 | 14B 消融 | 138 dev | `results/dev_v3_14b/` | 覆盖 26%，102 弃权（~83 L4） | 修 L4 表述 → E11/E12 |
| [E11](experiments/E11-dev-v4-7b.md) | **完成（有效）** | 12-09 | 7B m2.v4 | 138 dev | `results/dev_v4/` | usage 0.648、mode 0.907、生产覆盖 98.2%、L4 0 | 对照 |
| [E12](experiments/E12-dev-v4-14b.md) | **完成（有效）** | 12-09 | 14B m2.v4 | 138 dev | `results/dev_v4_14b/` | usage **0.731**、元组 **0.615**、L4 0 | **主模型：14B** |
| [E13](experiments/E13-test-v1-labels.md) | **完成** | 12-09 | 干净 test_v1 标注 | 60 条 | — | usage κ=0.851、effort 加权 κ=0.977；共识 60 条 | 进入 E14 |
| [E14](experiments/E14-test-v1-14b.md) | **完成（留出）** | 12-09 | 14B 干净评测 | 60 test | `results/test_v1/` | 生产 usage **0.524**、覆盖 100%、L4 0 | M2 冻结；进入 M3 |
| [E16](experiments/E16-m4-rsi-round1.md) | **完成（否定）** | 12-09/10 | RSI 卡/Playbook 是否改善 heldout | 66 heldout | `results/m4_r0_heldout/`、`m4_r0_v5/`、`m4_r1_card/`、`m4_r1_all/` | R1_all usage 0.619、过度解析 **29**、充分性 0.310、步数 0；三组未过线 | 转 v2 guard + 新 heldout |
| [E17](experiments/E17-w3-policy.md) | **完成（否定）** | 12-10 | 确定性策略能否修过度解析 | W3 109 dev / 53 heldout | `results/m4_w3_*` | P4 准入 net 7；heldout 触发 **0**，R1=R0（平衡 0.525、过度解析 19） | W4 或停止 RSI |

## 如何新增一步

1. 复制 `experiments/E08-pilot4.md` 的模板，命名为 `E0x-<slug>.md`。
2. 填：问题、设置（模型/代码版本/数据）、命令、结果表、结论、决策、产物。
3. 在索引表加一行，并更新“当前状态”。
4. 结果目录用 `RUN=E0x-<slug>` 或现有命名，写进报告。

## 版本记录说明

- E01–E05 运行时 `meta.txt` 未记录 git commit；E05 的 `prompt_version` 仍写作 `m2.v0`（历史事实）。
- 从 m2.v3 起，`run_batch.sh` 的 `meta.txt` 记录 `git_commit` 与 `git_dirty_files`，
  Trace 里的 `prompt_version` 为 `m2.v3`。
