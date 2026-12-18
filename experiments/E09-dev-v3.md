# E09 — dev_v3：138 条 dev（m2.v3 + HMAC 守卫）

> **状态**：完成（2026-12-09 15:14）　**代码**：git `1ae6290`，m2.v3
> **模型**：qwen2.5-coder:7b（gguf-q4_k_m，4090 24G），MODEL_HASH 已记录

## 问题

在 m2.v3 + HMAC 证据守卫下，138 条 dev 是否达到验收线：
L4=0、usage ≥0.50、mode ≥0.80、覆盖 ≥0.80；前 20 条 mode 是否复现 10/10。

## 设置

- 数据：`tickets_dev.jsonl`（138，5 仓库；生产 55 + L4 83）
- 代码：m2.v3（L4 硬约束、mode 归一化、HMAC 证据守卫、usage/mode 约定）
- 预算：6 步；`json_mode=schema`

## 命令

```bash
cd m2-server
RUN=dev_v3 TICKETS=data/tickets_dev.jsonl MAX_TOOL_STEPS=6 \
MODEL=qwen2.5-coder:7b BACKEND=ollama BASE_URL=http://localhost:11434 \
bash scripts/run_batch.sh
```

## 结果

| 指标 | 全部 | 生产（46 覆盖 / 55） | 通过线 |
|------|-----:|---------------------:|-------:|
| 覆盖 | 87.0% | 83.6% | ≥80% ✅ |
| primitive | — | 0.913 | — |
| mode | — | **0.891** | ≥0.80 ✅ |
| key_size | — | 0.913 | — |
| usage | — | **0.674** | ≥0.50 ✅ |
| 元组全对 | 0.342 | **0.544** | — |
| L4 误报 | — | **0/83** | 0 ✅ |
| Verifier fail | 8 | | |
| 弃权 | 10 | | |

**前 20 条（E08 同批）**：生产 usage 9/10、mode **10/10** —— HMAC 守卫复现。

分仓库（生产 usage / mode）：

| repo | 生产 | 覆盖 | usage | mode |
|------|-----:|-----:|------:|-----:|
| seed_pyjwt | 2 | 2 | 1.00 | 1.00 |
| seed_python_ecdsa | 8 | 8 | 0.875 | 1.00 |
| seed_python_rsa | 3 | 3 | 0.333 | 0.667 |
| unseen_jjwt | 36 | 27 | 0.593 | 0.889 |
| unseen_python_jose | 6 | 6 | 0.833 | 0.833 |

## 结论

- **全部验收线通过**：usage 0.674、mode 0.891、L4 0、覆盖 83.6%。
- 相比 E06 dev_v2：usage 0.489→0.674、mode 0.426→0.891、Verifier fail 5→8
  （覆盖提高后尝试更多，伪造引文也被拦下更多）。
- 剩余错误集中在 **Token_Signing vs Authentication_Signature**（合计 8）与
  **Key_Exchange vs At_Rest**（2）；jjwt 仍是 usage  weakest（0.593）。
- 工具使用仍几乎为零（136/138 零步）；7B 的就近作答没有改变。
- 8 条 fail 全是引文与行号不符，Verifier 正常工作。

## 决策 / 下一步

- 7B 已达到 dev 验收线，配置冻结为 **m2.v3-7b**。
- **E10：Ollama 14B（q4_K_M）消融**（同一批 138 条），验证模型规模是否进一步提升 usage；
  若 14B 明显更好，论文主结果用 14B，7B 作为小模型对照。
- test 集已污染；最终评估需新增仓库或明确声明 test_premature 仅为诊断。

## 产物

- `results/dev_v3/`
- `data-module/eval/m2_dev_v3_report.md` / `.json`
