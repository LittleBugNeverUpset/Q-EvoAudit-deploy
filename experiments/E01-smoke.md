# E01 — 冒烟：单条链路

> **状态**：完成　**日期**：2026-12-09 13:00
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

验证运行时（Ollama 7B）能按协议调工具、过 Verifier、落 Trace。

## 设置

- 模型 qwen2.5-coder:7b（gguf-q4_k_m，4090 24G）
- 工单 1 条（`data/tickets_sample.jsonl`）
- 代码：prompt m2.v0

## 命令

```bash
RUN=smoke LIMIT=1 TICKETS=data/tickets_sample.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama BASE_URL=http://localhost:11434 \
bash scripts/run_batch.sh
```

## 结果

| 指标 | 值 |
|------|----|
| outcome | success 1 |
| 耗时 | 5.1s |
| 证据 | Verifier passed |

## 结论

- 链路通：模型 → 工具 → JSON → Verifier → Trace。
- 说明 harness 本身可用；后续问题都在语义与协议层。

## 决策 / 下一步

进入 E02：20 条 dev 首轮 pilot。

## 产物

- `results/smoke/traces.jsonl`
