# E16 — M4 W2：RSI Round 1（经验卡 + Playbook）

> **日期**：2026-12-09（运行）/ 2026-12-10（分析）
> **问题**：从 M2 错误中蒸馏的经验卡/Playbook，经 Gate v2 后，能否在
> **RSI-heldout**（python-jose、jjwt）上改善事实判定，且不引入新的 L4 假阳性？
> **状态**：R1 已运行并分析。**结果是否定的**：三组消融均未通过通过线；
> prompt-only 经验卡没有降低过度解析，工具步数仍为 0。

---

## 1. 设置

| 项 | 值 |
|----|----|
| R0 | `results/dev_v4_14b/` 的 RSI-heldout 子集（66 条：jose 25 + jjwt 41） |
| R0 prompt | m2.v4（trace 字段写作 m2.v3，是当时 `run_batch.sh` 默认标签；代码在 `a9e60c2` 已是 m2.v4） |
| R1 | m2.v5 + 已通过 Gate v2 的 3 张卡 + 2 个 Playbook |
| 模型 | `qwen2.5-coder:14b`（Ollama q4_K_M，4090 24G） |
| 预算 | 6 步工具 / ticket |
| 划分 | RSI-synth = pyjwt/python-rsa/python-ecdsa（合成）；RSI-heldout = jose/jjwt（对比） |
| 红线 | test_v1 不参与合成、门控或调参 |

资产（Gate v2 全通过）：

| artifact | 来源 | Gate 正例 | ΔFP seed | ΔFP held-out |
|----------|------|----------:|---------:|-------------:|
| `card_insufficient_evidence_investigate` | RSI-synth 5 条过度解析 | 5/5 | 0/120 | 0/2 |
| `card_tls_transport_usage` | 知识引导（指南 v0.13 / TLS） | 3/3 | 0/2 | 1/3 |
| `card_ssh_hostkey_signing_usage` | 知识引导（指南 v0.13 / RFC 4253） | 2/2 | 0/2 | 0/3 |
| `playbook_ssh_hostkey` | 知识引导 | 2/2 | 0/2 | 0/3 |
| `playbook_tls_hash` | 知识引导 | 3/3 | 0/2 | 1/3 |

> TLS 卡在 held-out 的 1 次触发来自“注释里写了 TLS、实际是配置校验和”的压力样本。
> 这是已知边界：卡片按文本线索匹配，无法区分注释与代码；只报告，不作为拒绝依据。

## 2. R0 结果（已计算）

`results/m4_r0_heldout/`（66 条，生产 42、L4 24）：

| 指标 | 值 |
|------|----|
| 生产覆盖（Resolved+Verified） | 39/42 = **92.9%** |
| usage（覆盖生产） | 0.667 |
| usage（全部生产，弃权算错） | **0.619** |
| 元组（全部生产） | 0.500 |
| **充分性判定准确率** | **0.381** |
| 过度解析（Insufficient→Resolved） | **26**（占 Insufficient 89.7%） |
| 欠解析（Complete→Abstain/Fail） | 0 |
| L4 假阳性 | 0/24 |
| 工具步数均值 | 0.0 |

结论：R0 在 heldout 上“几乎全部作答、零工具步”，但 29 条 Insufficient 中有 26 条被
硬答；usage 错误集中在 `Unknown→Token_Signing`、`Data_At_Rest→Data_In_Transit`。

## 3. 离线卡诊断（不是 R1）

对 R0 轨迹套用卡的适用谓词（`rsi.card_eval`）：

| 集 | 过度解析卡触发 | 其中 Insufficient | 其中 Complete（潜在误报） |
|----|---------------:|------------------:|--------------------------:|
| RSI-synth | 5 | 5 | 0 |
| RSI-heldout | 21 | 18 | 3 |

TLS/SSH 卡在 RSI-heldout 触发 0（heldout 没有 TLS 握手或 SSH 主机密钥站点）。
这说明 **R1 在 heldout 上的主要变量是过度解析卡**；TLS/SSH 卡的收益要在
test_v1（最终报告）或新领域 dev 上才看得到。

## 4. R1 结果（66 条，同一模型 digest）

四组：R0（m2.v4）、R0_v5（m2.v5 无资产）、R1_card（只加卡）、R1_all（卡 + Playbook）。

| 指标 | R0 | R0_v5 | R1_card | R1_all |
|------|----:|------:|--------:|--------:|
| 生产覆盖 | 92.9% | 92.9% | **100%** | **100%** |
| usage（覆盖生产） | 0.667 | **0.718** | 0.619 | 0.619 |
| usage（全部生产） | 0.619 | **0.667** | 0.619 | 0.619 |
| 充分性判定 | 0.381 | 0.286 | 0.310 | 0.310 |
| 平衡充分性 | **0.552** | 0.440 | 0.500 | 0.500 |
| 过度解析 | 26 | 28 | **29** | **29** |
| 工具步数均值 | 0 | 0 | **0** | **0** |
| L4 假阳性 | 0/24 | 0/24 | 0/24 | 0/24 |

**通过线全部失败**：usage 对 R0_v5 −4.8 点；工具步数 0；充分性对 R0 −7.1 点。
R1_card 与 R1_all 完全一致：heldout 没有 TLS/SSH 站点，Playbook 选择次数为 0。

### 4.1 卡注入与实际行为

- 42 条生产工单中 **41 条**注入了 `card_insufficient_evidence_investigate`；
- TLS/SSH 卡、两个 Playbook 选择 **0**；
- 66/66 轨迹 **零工具步**；
- R0_v5→R1_all 有 9 条变化：字段更正确 4、变差 2、`Abstain→Resolved` 3、
  `Resolved→Abstain` 0；
- Insufficient 里以 `UNKNOWN/Unknown` 作答：16→**18**；Complete 里 1→**3**。

失败模式：模型把“不要猜”执行成 **`Resolved` + `UNKNOWN`/`Unknown`**，而不是 `Abstain`；
Verifier 只校验证据行，接受了这种答案。典型回归：
`T-150002`（正确 HMAC/Token_Signing → UNKNOWN/Unknown）、
`T-940004`（正确 Abstain → Resolved UNKNOWN/Unknown）。

## 5. 判读规则

- 主指标：`field_accuracy_all_prod.usage_context`（弃权算错，防止“多弃权刷覆盖”）；
- 辅指标：`sufficiency_accuracy`、`balanced_sufficiency`、`over_resolution`、
  `coverage_prod`、`tool_steps_mean`；
- 通过线（W2 增补）：usage 全部生产 **+3 绝对点**，或 tool steps **−20%**，
  或充分性判定 **+10 绝对点**；
- L4 假阳性不得增加；heldout 只报告。

## 6. 结论

- Gate v2 已能对卡/Playbook 做真实适用性评估（正例、seed 负例、held-out），
  3 卡 + 2 Playbook 全部通过；
- R0 的核心问题被量化：heldout 充分性判定仅 0.381，过度解析 26/29；
- **R1 否定**：经验卡没有降低过度解析（26→29），usage 没有提升，工具步数仍为 0；
  prompt-only 的“调查/弃权”建议不足以约束模型输出。
- 卡 1 的触发谓词本身是有效的（synth 5/5；heldout 18 个真过度解析 / 3 个 Complete），
  问题在执行层：模型用 `UNKNOWN/Unknown` 表达不确定，系统却当作 Resolved。
- 下一步应做“策略卡 + 确定性 guard”（零工具步 + UNKNOWN/Unknown → Abstain），
  并在**新的** RSI-heldout 上评估；本轮 heldout 已被用于诊断，不能再当干净对比集。
- 完整分析：[m4-w2-r1-results.md](../../docs/analysis/m4-w2-r1-results.md)。

## 7. 产物

- 资产：`data-module/distilled/experience_cards.jsonl`、`playbooks.jsonl`、`gate_records.jsonl`
- Gate 报告：`data-module/eval/m4_w2_gate_report.{json,md}`
- 卡诊断：`data-module/eval/m4_w2_card_diag_rsi_{synth,heldout}.{json,md}`
- R0 子集：`deploy/results/m4_r0_heldout/`
- R1 轨迹：`deploy/results/m4_r0_v5/`、`m4_r1_card/`、`m4_r1_all/`
- R0/R1 报告：`data-module/eval/m4_round1_heldout{,_card,_r0v5}.{json,md}`
- R1 诊断：`data-module/eval/m4_w2_r1_diagnostics.{json,md}`
- 服务器入口：`deploy/m2-server/scripts/run_rsi_r1.sh`
