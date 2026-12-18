# E08 — Pilot4：m2.v3 mode 可见性

> **状态**：完成（2026-12-09 15:06）　**代码**：m2.v3
> **记录规则**：每次实验新增一份，不要改历史文件；结论变化写新 step。

## 问题

修正 mode 过度推断后，20 条能否同时满足 usage ≥0.5 与 mode ≥0.8。

## 设置

- 模型同上；同一批 20 条
- 代码：m2.v3（PROMPT_VERSION=m2.v3，mode 仅在可见时填）
- meta 记录 `git_commit=113a746` / `git_dirty_files=1`；本次 `MODEL_HASH` 未设置（unknown），下次务必 `export`

## 命令

```bash
RUN=pilot4 LIMIT=20 MAX_TOOL_STEPS=6 TICKETS=data/tickets_dev.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama BASE_URL=http://localhost:11434 \
bash scripts/run_batch.sh
```

## 结果

| 指标 | 实际 | 通过线 |
|------|-----:|-------:|
| 覆盖 | 95%（19 success + 1 abstain） | ≥0.75 ✅ |
| 生产 usage | **0.90** | ≥0.50 ✅ |
| 生产 mode（原始输出） | 0.20 | ≥0.80 ❌ |
| 生产 mode（加 HMAC 证据守卫后重算） | **1.00** | ≥0.80 ✅ |
| L4 误报 | **0/10** | 0 ✅ |
| Verifier fail | 0 | 0 ✅ |

原始 mode 低的原因：7 条 `rfc6979.py` 的 `hmac.new(..., hash_func)` 被填成 `HMAC-SHA256`，
引用行里没有哈希证据。已加确定性守卫：`HMAC-<HASH>` 仅在引用行含 sha/HS token 时保留，
否则存 null。用 pilot4 的原始输出重算：生产 mode **10/10**，元组 **9/10**（仅 930004 usage=Unknown）。

## 结论

运行完成：usage 与 L4 达标；mode 的问题不是模型“不知道”，而是“证据不足还硬填”，
已由守卫在 harness 层修正。直接进入 E09 dev_v3（138 条，含守卫），先看前 20 条是否复现 10/10 mode。

## 决策 / 下一步

- **进入 E09 dev_v3**（138 条，m2.v3 + HMAC 证据守卫），不单独再跑 pilot5。
- 若 dev_v3 前 20 条的 mode 未复现 10/10 → 查 git_commit 与守卫是否生效。
- usage 仍 <0.5 → E10 dev_v3_14b（14B AWQ，同一批 138 条）。

## 产物

- `results/pilot4/`（已生成）
- `data-module/eval/m2_pilot4_report.md`
