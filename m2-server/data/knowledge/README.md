# Crypto KB v2（当前正式候选，2026-12-17 已复核）

> 结构化密码语义知识库，供 `lookup_knowledge` 工具使用。
> 不是标签库，不是 RAG 文档堆；是带 source/quote/supports 的**可验证条目**。
> KB v1 保留为历史冻结版本；KB v2 尚未运行新的模型 baseline。

## 文件

| 文件 | 内容 |
|------|------|
| `crypto_kb_v2.jsonl` | **244 条 reviewed exact-quote KB v2** |
| `crypto_kb_v2_manifest.json` | 数量/类型/复核统计/SHA-256 |
| `crypto_kb_v2_final_validation.json` | 合并后 final validation |
| `sources/*.txt` | 36 个公开文档文本快照（含 3 个新增来源） |
| `sources/manifest.json` | URL/license/sha256/snapshot |
| `crypto_kb_v1.jsonl` | 103 条历史冻结 v1 |
| `crypto_kb_v1_manifest.json` | v1 manifest |
| `crypto_kb_v1_query_eval.json` | v1 query eval 报告 |
| `crypto_kb_v0.jsonl` | 旧 seed（仅历史/集成测试） |

## v2 规模

```text
entries = 244
kinds: api 162 / parameter 29 / protocol 38 / standard 15
exact_quotes = 244/244
supports: primitive 160 / mode 73 / curve 3 / key_size 1 / usage 10
review: 254 = 238 accept + 6 revise + 10 needs_source (excluded)
```

待测命令：

```bash
# 离线检索审计（不调用模型）
cd /home/littlebug/WorkSpace/SearchReport/RSI
conda run -n Q-EvoAudit_env python data-module/tools/audit_w4_d13r_retrieval.py \
  --kb deploy/m2-server/data/knowledge/crypto_kb_v2.jsonl \
  --out-json data-module/eval/w4_d13r_retrieval_audit_v2.json \
  --out-md docs/analysis/w4-d13r-retrieval-audit-v2.md

# 服务器运行 KB v2 时设置：
# KNOWLEDGE_BASE=data/knowledge/crypto_kb_v2.jsonl
```

## v1 规模（历史）

```text
entries = 103
kinds: api 78 / parameter 19 / standard 4 / protocol 2
exact_quotes = 103/103
review: 120 = 69 accept + 34 revise + 2 reject + 15 needs_source
query eval: 50/50 top-1
supports: primitive 79 / mode 38 / curve 3 / key_size 1 / usage 2
```

关键限制：只有 2 条知识支持 `usage`（RFC 6979 / RFC 8037）；JWT/JWE/JWS/JWK
协议 usage 条目因 quote 截断未合并。

## 工具接口

`m2agent/knowledge.py` 提供：

- `KnowledgeBase(path)`：加载 JSONL，校验条目/quote；
- `lookup(query, kind="any", context=..., top_k=3)`：结构化匹配
  `calls_any` / `imports_any` / `context_any`，返回 `KnowledgeEvidence`；
- `verify_knowledge_evidence(kb, item)`：检查 kb_id、exact quote span、
  supports、assertions、do_not_assert、license。

`m2agent/tools.py` 新增 `lookup_knowledge` 工具（需要配置 KB）。
S0 在 `knowledge_base` 配置时自动注入 top-k 知识证据到 prompt，并将
`kind="knowledge"` 证据写入结果；知识证据**不能**作为 crypto 字段的源码证据。

## 约束

- `supports` 只能是 `primitive/mode/curve/key_size/usage`；
- 非空 assertion 必须有对应 support；
- `do_not_assert` 不能与 assertion 重叠；
- 知识不能替代源码证据；
- key_size 不允许由“默认值/常见值”直接填；
- KB 内容冻结，S5 只改检索策略。

## 污染控制

- 未索引 W4-heldout / test_v1 源码；
- 未写入 300 条共识标签；
- 未写入任何 ticket ID；
- 条目来自公开标准/API 文档的逐字短引用。

## 复现/校验

在主工作区 `data-module/tools/` 中生成与校验后，将 v1 与 `sources/*.txt`
同步到本目录。服务器端测试：

```bash
cd deploy/m2-server
conda run -n Q-EvoAudit_env python -m pytest tests/test_knowledge.py -q
```
