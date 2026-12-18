# E03 — Dev1：旧 prompt 的 138 条基线

> **状态**：完成　**日期**：2026-12-09 13:01
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

旧 prompt 在完整 dev 集上的基线：覆盖、字段准确率、L4 误报。

## 设置

- 模型同上；数据 `tickets_dev.jsonl`（138，5 仓库）
- 代码：prompt m2.v0

## 命令

```bash
RUN=dev TICKETS=data/tickets_dev.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama bash scripts/run_batch.sh
```

## 结果

| 指标 | 全部 | 生产 | L4 |
|------|-----:|-----:|---:|
| 覆盖 | 53.6% | 49.1% | 56.6% |
| primitive | 0.865 | 0.852 | 0.872 |
| mode | 0.297 | 0.593 | 0.128 |
| key_size | 0.405 | 0.556 | 0.319 |
| usage | 0.095 | **0.259** | 0.000 |
| L4 误报 | — | — | **47/83 = 56.6%** |
| Verifier fail | 1 | | |

## 结论

- usage 与 L4 是主要短板。
- 1 条 fail 是 Verifier 正确拦截伪造引文（设计预期）。
- 工具使用几乎为 0；模型就近作答。

## 决策 / 下一步

针对 L4 与枚举修 prompt；进入 E04 pilot2。

## 产物

- `results/dev/`
- `data-module/eval/m2_dev_report.md`
