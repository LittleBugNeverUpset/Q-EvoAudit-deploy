# 实验结果

每次 `m2-server/scripts/run_batch.sh` 产生一个目录：

```text
results/<RUN>/
├── traces.jsonl     # 每行一条 Trace
├── summary.json     # outcome / verifier 计数、耗时、错误
└── meta.txt         # 日期、主机、GPU、模型/量化/后端、工单、预算
```

结果**提交到 git**，本地 `git pull` 后直接分析：

```bash
python data-module/tools/eval_agent.py \
  --traces deploy/results/<RUN>/traces.jsonl \
  --out data-module/eval/m2_<RUN>_metrics.json \
  --md data-module/eval/m2_<RUN>_report.md
```

## 已有运行

| 目录 | 内容 | 模型 | 说明 |
|------|------|------|------|
| `smoke/` | 1 条 | qwen2.5-coder:7b | 链路冒烟 |
| `pilot/` | 20 条 dev | 同上 | 首轮 pilot（旧 prompt） |
| `pilot2/` | 20 条 dev | 同上 | prompt v2；L4 误报 50% |
| `dev/` | 138 条 dev | 同上 | 首轮全量（旧 prompt） |
| `pilot3/` | 20 条 dev | 同上 | 当前代码：usage 0.80、L4 0、mode 0.20 |
| `dev_v2/` | 138 条 dev | 同上 | 中间版本：usage 0.489、L4 0；含旧 mode 输出，非最终 |
| `pilot4/` | 20 条 dev | 同上 | m2.v3：usage 0.90、L4 0；mode 守卫后 1.00 |
| `dev_v3/` | 138 条 dev | 同上 | 7B 验收：usage 0.674、mode 0.891、L4 0 |
| `test_premature/` | 162 条 test | 同上 | **提前跑的测试集，已污染**，仅作诊断，不作留出集 |

> 实验步骤与决策记录见 [../EXPERIMENTS.md](../EXPERIMENTS.md)。
> 结果命名不要覆盖：新实验用新的 `RUN`，保留历史便于对比。
> `meta.txt` 从 m2.v3 起记录 `git_commit` / `git_dirty_files`，用于定位运行时代码版本。
