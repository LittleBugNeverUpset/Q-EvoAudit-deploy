# E05 — Pilot3：L4 硬约束 + 归一化

> **状态**：完成　**日期**：2026-12-09 14:03
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

L4 硬约束、mode 归一化、usage/mode 定义同时生效后，20 条的表现。

## 设置

- 模型同上；同一批 20 条
- 代码：prompt v2 + L4 硬约束 + mode 归一化 + usage/mode 定义（prompt_version 仍记为 m2.v0）

## 命令

```bash
RUN=pilot3 LIMIT=20 MAX_TOOL_STEPS=6 TICKETS=data/tickets_dev.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama bash scripts/run_batch.sh
```

## 结果

| 指标 | 值 | 对比 E04 |
|------|----|---------|
| 覆盖 | 95% | 100% |
| 生产 usage | **0.80** | 0.30 |
| 生产 mode | 0.20 | 0.30 |
| 生产 key_size | 1.00 | 1.00 |
| L4 误报 | **0/10** | 5/10 |
| Verifier fail | 0 | 0 |

## 结论

- L4 归零、usage 到 0.80，说明硬约束与 usage 定义有效。
- mode 降到 0.20：模型把 `digestmod=hash_func` 的 HMAC 过度填成 `HMAC-SHA256`，标注是 null。
- 全部 0 工具步。

## 决策 / 下一步

修 mode 可见性（m2.v3）→ 进入 E08 pilot4。

## 产物

- `results/pilot3/`
- `data-module/eval/m2_pilot3_report.md`
