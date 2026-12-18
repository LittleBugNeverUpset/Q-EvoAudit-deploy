# E07 — Test_premature：提前跑的 162 条（已污染）

> **状态**：完成（污染，仅诊断）　**日期**：2026-12-09 13:22
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

在 prompt 未冻结时提前查看 test 集表现（错误做法，仅用于诊断）。

## 设置

- 模型同上；`tickets_test.jsonl`（162，8 仓库）
- 代码：旧版（4 步预算、无 L4 硬约束）；**已污染，不能作为留出集**

## 命令

```bash
RUN=test_premature TICKETS=data/tickets_test.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama bash scripts/run_batch.sh
```

## 结果

| 指标 | 全部 | 生产 | L4 |
|------|-----:|-----:|---:|
| 覆盖 | 85.8% | 92.7% | 72.4% |
| primitive | — | 0.980 | — |
| mode | — | 0.539 | — |
| usage | — | **0.451** | — |
| L4 误报 | — | — | 5/52 = 9.6% |
| Verifier fail | 16 | | |

分领域生产 usage：jwskate 0.727、hybrid 0.607、otr4j 0.458、Myst 0.238、FIDO2 0.231、jeap/kafka 0.0。

## 结论

- JavaCard / Spring / Kafka 的零样本 usage 明显低。
- 16 条 Verifier fail（约 10%）说明模型在陌生 Java 代码上更易伪造引文；硬门禁有效。
- **test 集已污染**：后续结果不能宣称 held-out。

## 决策 / 下一步

不作为论文结果；prompt 冻结后另起 `test_v1` 跑一次，并说明污染。

## 产物

- `results/test_premature/`
- `data-module/eval/m2_test_premature_report.md`
