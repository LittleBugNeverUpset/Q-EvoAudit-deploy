# E12 — dev_v4：14B（m2.v4）

> **状态**：完成（2026-12-09）　**代码**：git `a9e60c2`，m2.v4
> **模型**：qwen2.5-coder:14b（q4_K_M，digest `9ec8897f…`）

## 问题

同一 prompt（m2.v4）下，14B 是否在 dev 上优于 7B。

## 命令

```bash
RUN=dev_v4_14b TICKETS=data/tickets_dev.jsonl MAX_TOOL_STEPS=6 \
MODEL=qwen2.5-coder:14b BACKEND=ollama BASE_URL=http://localhost:11434 \
MODEL_QUANT=q4_K_M bash scripts/run_batch.sh
```

## 结果

| 指标 | 14B | 7B（E11） |
|------|----:|----------:|
| success / abstain / fail | 70 / 65 / 3 | 130 / 1 / 7 |
| 覆盖（全部） | 50.7% | **94.2%** |
| 生产覆盖 | 94.5%（52/55） | **98.2%**（54/55） |
| 生产 primitive | 0.904 | 0.926 |
| 生产 mode | 0.904 | 0.907 |
| 生产 key_size | **0.942** | 0.926 |
| 生产 usage | **0.731** | 0.648 |
| 生产元组全对 | **0.615** | 0.556 |
| L4 误报 | 0/83 | 0/83 |
| L4 判定 | 18 resolved / 62 abstain | 83 Test_Vector |
| Verifier fail | 3 | 7 |

分仓库生产 usage：pyjwt 1.00、ecdsa 1.00、rsa 0.67、jjwt 0.71、jose 0.40。

## 结论

- **生产质量 14B 更好**：usage 0.731 vs 0.648，元组 0.615 vs 0.556，生产覆盖 94.5% vs 98.2%。
- **L4 上 14B 仍然保守**：62 条弃权，只有 18 条 Resolved；7B 把 83 条全判成 Test_Vector。
  L4 误报两者都是 0，14B 的行为是“安全但不表态”。
- 若审计目标是生产代码，14B 更适合作为主模型；7B 作为小模型对照。
- L4 覆盖率低不影响 FP 指标，但论文中要说明“14B 在测试代码上倾向弃权”。

## 决策 / 下一步

- **主模型：14B（q4_K_M）**；7B 作小模型对照。
- 进入 E13：M2 错误分析与 M3 接口；L4 若需“不弃权”，后续加路径规则或 prompt v5。
- 不再跑现有 test（已污染）；最终评估需新增仓库。
