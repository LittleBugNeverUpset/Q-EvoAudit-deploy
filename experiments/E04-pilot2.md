# E04 — Pilot2：prompt v2 的 20 条 dev

> **状态**：完成　**日期**：2026-12-09 13:27
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

加入 ticket difficulty/l4_subtype、枚举与别名、L4 规则后，20 条是否改善。

## 设置

- 模型同上；同一批 20 条
- 代码：prompt v2（无 L4 硬约束、无 mode 归一化、无 usage 定义）

## 命令

```bash
RUN=pilot2 LIMIT=20 MAX_TOOL_STEPS=6 TICKETS=data/tickets_dev.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama bash scripts/run_batch.sh
```

## 结果

| 指标 | 值 | 对比 E02 |
|------|----|---------|
| 覆盖 | 20/20 = 100% | 65% |
| 生产 usage | 0.30 | 0.111 |
| 生产 mode | 0.30 | 1.00 |
| 生产 primitive | 1.00 | 0.889 |
| L4 误报 | 5/10 = 50% | 40% |

## 结论

- primitive/usage/覆盖改善；mode 下降到 0.30。
- mode 错误 7 条：6 条输出字符串 `"Unknown"`（应为 null）、1 条抄代码 `self.curve`。
- L4 仍有 5 条 `jwt.encode` 误判 Token_Signing。
- 18/20 零工具步。

## 决策 / 下一步

加 L4 硬约束 + mode 归一化 + usage/mode 定义；进入 E05。

## 产物

- `results/pilot2/`
- `data-module/eval/m2_pilot2_report.md`
- `docs/analysis/m2-experiment-analysis.md`
