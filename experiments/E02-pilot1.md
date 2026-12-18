# E02 — Pilot1：旧 prompt 的 20 条 dev

> **状态**：完成　**日期**：2026-12-09 13:00
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

旧 prompt 下模型能否覆盖 dev 的 20 条、准确率如何。

## 设置

- 模型同上；数据 `tickets_dev.jsonl` 前 20 条
- 代码：prompt m2.v0（无 difficulty 字段、无枚举约束、4 步）

## 命令

```bash
RUN=pilot LIMIT=20 TICKETS=data/tickets_dev.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama bash scripts/run_batch.sh
```

## 结果

| 指标 | 值 |
|------|----|
| 覆盖 | 13/20 = 65% |
| 弃权 | 7 |
| 生产 usage | 0.111 |
| 生产 mode | 1.00 |
| L4 误报 | 4/10 = 40% |

## 结论

- 覆盖低、usage 低：模型频繁弃权或给 Unknown。
- L4 与生产不可区分。
- 暴露：提示缺 difficulty/l4_subtype、缺枚举。

## 决策 / 下一步

修 prompt（ticket 字段 + 枚举 + L4 规则），进入 E04（E03 为全量基线）。

## 产物

- `results/pilot/`
- `data-module/eval/m2_pilot_report.md`
