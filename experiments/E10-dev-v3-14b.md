# E10 — dev_v3_14b：Ollama 14B（q4_K_M）

> **状态**：完成（2026-12-09 15:57）　**代码**：git `c006775`，m2.v3
> **模型**：qwen2.5-coder:14b（q4_K_M，4090 24G），digest `9ec8897f…`

## 问题

14B 是否比 7B 提升 dev 的生产 usage / mode？作为模型规模消融。

## 设置

- 数据：`tickets_dev.jsonl`（138，生产 55 + L4 83）
- 代码：m2.v3（与 E09 完全相同）
- 6 步；Ollama `format=json`

## 命令

```bash
ollama pull qwen2.5-coder:14b
cd m2-server
RUN=dev_v3_14b TICKETS=data/tickets_dev.jsonl MAX_TOOL_STEPS=6 \
MODEL=qwen2.5-coder:14b BACKEND=ollama BASE_URL=http://localhost:11434 \
MODEL_QUANT=q4_K_M bash scripts/run_batch.sh
```

## 结果

| 指标 | 14B（E10） | 7B（E09） |
|------|-----------:|----------:|
| success | 36 | 120 |
| abstain | **102** | 10 |
| fail | 0 | 8 |
| 覆盖率（全部） | 26.1% | 87.0% |
| 生产覆盖 | 63.6%（35/55） | 83.6%（46/55） |
| 生产 usage | 0.629 | **0.674** |
| 生产 mode | 0.886 | 0.891 |
| 生产元组全对 | 0.543 | 0.544 |
| L4 误报 | 0/83 | 0/83 |

## 结论

- **这不是一个公平的 14B vs 7B 对比**：14B 的 102 条弃权里约 83 条是 L4 诱饵。
- 弃权理由高度一致：模型读到“L4/TEST_CODE 的 usage 必须是 Test_Vector”，
  但又认为“无法确定生产 usage”，于是选择弃权。prompt 的
  “If you cannot comply, abstain” 被 14B 严格执行。
- 14B 在已覆盖样本上的字段准确率与 7B 接近（usage 0.629 vs 0.674），
  但覆盖低 20 个点；没有证据表明 14B 更好。
- 生产侧仍有 19 条弃权，理由多为“窗口里看不到调用/算法”。

## 决策 / 下一步

- 修 L4 表述：L4 是**可解析的答案**，引用调用行即可，不需要“源码里写着 test”；
  不要把 L4 当成弃权场景（m2.v4）。
- 用 m2.v4 重新跑 **7B 与 14B 的同一批 dev**（E11 / E12），再决定模型。
- 旧结果 `dev_v3_14b` 保留为“prompt 冲突”的诊断证据，不作为模型对比结论。

## 产物

- `results/dev_v3_14b/`
- `data-module/eval/m2_dev_v3_14b_report.md` / `.json`
