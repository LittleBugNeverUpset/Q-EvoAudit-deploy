# E11 — dev_v4：7B（m2.v4）

> **状态**：完成（2026-12-09）　**代码**：git `a9e60c2`，m2.v4
> **模型**：qwen2.5-coder:7b（q4_K_M）
> **注意**：本次 meta 的 `model_hash` 误写成 14B 的 digest（环境变量未清）；以 `model:` 字段为准。

## 问题

L4 表述修正后（L4=可解析答案），7B 的 L4 与生产表现。

## 命令

```bash
RUN=dev_v4 TICKETS=data/tickets_dev.jsonl MAX_TOOL_STEPS=6 \
MODEL=qwen2.5-coder:7b BACKEND=ollama BASE_URL=http://localhost:11434 \
bash scripts/run_batch.sh
```

## 结果

| 指标 | 全部 | 生产（54/55 覆盖） |
|------|-----:|-------------------:|
| 覆盖 | 94.2% | **98.2%** |
| primitive | — | 0.926 |
| mode | — | 0.907 |
| key_size | — | 0.926 |
| usage | — | **0.648** |
| 元组全对 | 0.385 | 0.556 |
| L4 误报 | — | **0/83** |
| L4 判定 | 83 条全部 Test_Vector | |
| Verifier fail | 7 | |

分仓库生产 usage：pyjwt 0.50、ecdsa 0.88、rsa 0.33、jjwt 0.60、jose 0.83。

## 结论

L4 表述修正后 7B 的 L4 全部判成 Test_Vector（FP 0），生产覆盖 98.2%；
usage 0.648，比 E09（0.674）略低，属于同模型波动。

## 决策 / 下一步

进入 E12（14B 同 prompt），按生产 usage 与覆盖对比选主模型。
