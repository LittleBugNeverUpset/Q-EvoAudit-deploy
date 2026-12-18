# E14 — test_v1：14B 干净留出评测

> **状态**：完成（2026-12-09）　**代码**：git `656e1d6`，m2.v4
> **模型**：qwen2.5-coder:14b（q4_K_M）　**数据**：test_v1（60 条，已仲裁）

## 命令

```bash
cd m2-server
RUN=test_v1 MAX_TOOL_STEPS=6 TICKETS=data/tickets_test_v1.jsonl \
MODEL=qwen2.5-coder:14b BACKEND=ollama BASE_URL=http://localhost:11434 \
MODEL_QUANT=q4_K_M bash scripts/run_batch.sh
```

## 结果

| 指标 | 全部 | 生产（42/42 覆盖） | L4（18） |
|------|-----:|-------------------:|---------:|
| success / abstain / fail | 53 / 5 / 2 | 42 / 0 / 0 | 11 / 5 / 2 |
| 覆盖 | 88.3% | **100%** | 61.1% |
| primitive | — | 0.857 | — |
| mode | — | 0.929 | — |
| key_size | — | 0.976 | — |
| usage | — | **0.524** | — |
| 元组全对 | 0.566 | 0.452 | — |
| L4 误报 | — | — | **0/18** |

分仓库：mina 21/26（5 弃权）、pycoin 20/22（2 fail）、tlslite 12/12。

## 与 dev 对比

| 指标 | dev（E12） | test_v1（E14） |
|------|-----------:|---------------:|
| 生产 usage | 0.731 | **0.524** |
| 生产 mode | 0.904 | 0.929 |
| 生产覆盖 | 94.5% | **100%** |
| L4 误报 | 0/83 | 0/18 |

**跨领域泛化差距 ≈ 20.7 个点**，主要来自新领域的用途判断，而不是原语/参数。

## 错误分类（20 条生产 usage 错误）

- TLS 握手/记录层哈希 → 判成 `Non_Security_Checksum`（5 条）：m2.v4 的 prompt 还没有 v0.13 的
  “TLS 传输用途”规则（该规则是看到 test 标签后才写的）。**不能据此改 prompt 再测 test**。
- SSH 主机密钥生成/解码 → 判成 `Key_Exchange`（5 条）：keygen 站点按“产生密钥”联想，忽略用途是签名。
- 其余：`Unknown`（5）、能力探测（1）、钱包哈希 `Non_Security_Checksum`（1）、口令哈希（1）等。
- 2 条 fail：Verifier 拦下引文错位。

## 结论

- test_v1 是干净留出集：**M2 在跨领域上 usage 0.524**，低于计划 go 阈值 0.80；
  primitive 0.857、mode 0.929、L4 误报 0，说明“读代码/参数”能力尚可，**“用途语义”是主要瓶颈**。
- 不能在 test_v1 上调 prompt；若要用 v0.13 的领域规则改进，必须新建 test_v2（别的仓库）。
- 论文应如实报告 dev→test 的差距，并把 M2 定位为“参数补全较好、用途判定需上下文/领域提示”。

## 决策 / 下一步

1. M2 冻结为 **m2.v4-14b 基线**；不再在 test_v1 上迭代。
2. 进入 M3：用已有事实 + 矩阵做判定与替换建议；错误分析中把“用途错误”单列。
3. 若要提升 M2：用新增仓库（不在 test_v1）做 dev，加 v0.13 领域 few-shot，再用新的 test_v2 评估。
