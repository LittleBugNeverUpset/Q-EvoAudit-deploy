# E06 — Dev_v2：中间版本的 138 条

> **状态**：完成（中间版本，非最终）　**日期**：2026-12-09 13:49
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

扩大到 138 条，看 L4 与覆盖是否保持。

## 设置

- 模型同上；`tickets_dev.jsonl`
- 代码：L4 硬约束 + usage/mode 定义，但 **无 mode 归一化**（trace 有 12 条 "Unknown"）

## 命令

```bash
RUN=dev_v2 TICKETS=data/tickets_dev.jsonl MAX_TOOL_STEPS=6 \
MODEL=qwen2.5-coder:7b BACKEND=ollama bash scripts/run_batch.sh
```

## 结果

| 指标 | 全部 | 生产 | L4 |
|------|-----:|-----:|---:|
| 覆盖 | 89.1% | 85.5% | 91.6% |
| primitive | — | 0.872 | — |
| mode | — | 0.426 | — |
| key_size | — | 0.830 | — |
| usage | — | **0.489** | — |
| L4 误报 | — | — | **0/83** |
| Verifier fail | 5 | | |

## 结论

- L4 在 138 条上仍为 0，硬约束可扩展。
- usage 0.489 略低于 0.5；mode 0.426 受过度推断影响（18 条 HMAC-SHA256 vs null）。
- 5 条 Verifier fail：模型在陌生 Java 代码上引用错行。

## 决策 / 下一步

不以此作为最终结果；m2.v3 修 mode 后重跑（E08 → E09 dev_v3）。

## 产物

- `results/dev_v2/`
- `data-module/eval/m2_dev_v2_report.md`
