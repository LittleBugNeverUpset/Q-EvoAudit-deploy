# E17 — W3：策略资产 + 确定性 Guard

> **日期**：2026-12-10（D1 + heldout 完成）
> **问题**：把 W2 失败的 prompt-only 卡改成**确定性策略**后，能否在
> repo-disjoint 的 W3-heldout 上降低过度解析，同时不把覆盖率打穿？
> **结论**：**H1 被拒绝**。P4 在 heldout 上触发 **0 次**，R1 与 R0 逐条相同；
> prompt-card 对照也无增益。失败在策略跨仓库迁移，不在 guard。
> **红线**：不使用 test_v1；不使用 python-jose / jjwt；W3-heldout 只跑了一次。

---

## 1. 划分

| 集合 | 仓库 | tickets | 生产 | Complete | Insufficient | L4 |
|------|------|--------:|-----:|---------:|-------------:|---:|
| W3-dev | otr4j、hybrid_jose、javacard_fido2、kafka_e2ee | 109 | 69 | 58 | 11 | 40 |
| W3-heldout | javacard_myst、jwskate、jeap_crypto、spring_ruoyi | 53 | 41 | 21 | 20 | 12 |

工单：`data/tickets_rsi_w3_{dev,heldout}.jsonl`；
划分报告：`data-module/eval/w3_split_report.{json,md}`。

---

## 2. D1：跑 W3-dev 基线

```bash
cd deploy/m2-server
git pull

# 8 个仓库（已有会校验 HEAD）
python scripts/fetch_repos.py --only \
  unseen_otr4j,unseen_hybrid_jose,unseen_javacard_fido2,unseen_kafka_e2ee,\
unseen_javacard_myst,unseen_jwskate,unseen_jeap_crypto,unseen_spring_ruoyi

export MODEL_HASH=$(curl -s http://localhost:11434/api/tags | python -c \
"import sys,json; d=json.load(sys.stdin); print(next(m['digest'] for m in d['models'] if m['name'].startswith('qwen2.5-coder:14b')))")
export MODEL_QUANT=q4_K_M

VARIANT=w3_r0_dev bash scripts/run_rsi_w3.sh
```

输出：`results/m4_w3_r0_dev/{traces.jsonl,summary.json,meta.txt}`。
检查 trace：`prompt_version=m2.v6`、`policies_loaded=0`、`cards_loaded=0`。

回传：

```bash
cd deploy
git add results/m4_w3_r0_dev && git commit -m "results: W3-dev R0" && git push
```

---

## 3. D1：本地合成策略 + Gate v3

```bash
cd /path/to/RSI

python system-module/rsi/policy_synth.py \
  --traces deploy/results/m4_w3_r0_dev/traces.jsonl \
  --tickets deploy/m2-server/data/tickets_rsi_w3_dev.jsonl \
  --labels "data-module/annotations/pilot/adjudicated_real_batch*.jsonl" \
  --cards deploy/m2-server/data/experience_cards.jsonl \
  --out data-module/distilled/policies.jsonl \
  --report data-module/eval/m4_w3_policy_synthesis.json

python system-module/rsi/w3_gate.py \
  --traces deploy/results/m4_w3_r0_dev/traces.jsonl \
  --tickets deploy/m2-server/data/tickets_rsi_w3_dev.jsonl \
  --labels "data-module/annotations/pilot/adjudicated_real_batch*.jsonl" \
  --cards deploy/m2-server/data/experience_cards.jsonl \
  --policies data-module/distilled/policies.jsonl \
  --deploy-out deploy/m2-server/data/policies.jsonl \
  --records data-module/distilled/gate_records_w3.jsonl \
  --out data-module/eval/m4_w3_gate_report.json \
  --md data-module/eval/m4_w3_gate_report.md
```

`w3_gate` 的行为：

- 只对 W3-dev 做准入；
- 准入：`net_gain ≥ 5`、误弃权率 ≤10%、L4 误弃权 =0；
- 在通过的策略中选 dev 平衡充分性最高者，其余标记 `rejected`；
- 写出 `deploy/m2-server/data/policies.jsonl`（只含一个 `passed`）。

**检查 gate 报告后**再提交策略：

```bash
git add data-module/distilled/policies.jsonl data-module/distilled/gate_records_w3.jsonl \
        data-module/eval/m4_w3_* deploy/m2-server/data/policies.jsonl
git commit -m "w3: admit policy" && git push
```

> 若 `w3_gate` 返回非 0（没有策略通过），**停止**：不要跑 heldout；
> 记录 H0 并分析为什么（这是有效的负结果）。

---

## 3.1 D1 结果（已回传）

`results/m4_w3_r0_dev/`：109 条，生产 69、L4 40，14B，66/66 零工具步。

| 指标 | 值 |
|------|----|
| 生产覆盖 | 94.2% |
| usage（全部生产） | 0.6232 |
| 过度解析 | 10 |
| 欠解析 | 3 |
| 平衡充分性 | 0.565 |
| L4 FP | 0/40 |

策略准入：

| policy | fixed | false | net | coverage | balanced | 结论 |
|--------|------:|------:|----:|---------:|---------:|------|
| P2 card | 1 | 0 | 1 | 92.8% | 0.565 | rejected |
| **P4 w3_key_material** | **7** | **0** | **7** | **84.1%** | **0.8378** | **passed** |

P4 的三个条件：ECDSA+AuthSig+KeyBuilder；AES+At_Rest+key_size+KeyBuilder；
AES+key_size null+evidence 含 `new secretkeyspec`/`cipher_type`。
策略哈希 `2209c745…a91338`。详见
[w3-dev-results.md](../../docs/analysis/w3-dev-results.md)。

## 3.2 W3-heldout 结果（已回传）

53 条（生产 41、L4 12）：

| 指标 | R0 | R1 (P4) | prompt-card |
|------|----:|--------:|------------:|
| 生产覆盖 | 97.56% | 97.56% | 100% |
| usage（全部生产） | 0.5366 | 0.5366 | 0.561 |
| 充分性判定 | 0.5366 | 0.5366 | 0.5122 |
| 平衡充分性 | 0.525 | 0.525 | 0.500 |
| 过度解析 | 19 | 19 | 20 |
| L4 FP | 0/12 | 0/12 | 0/12 |
| 工具步数 | 0 | 0 | 0 |

- `policy_guard` 出现 **0 次**；19 条过度解析全部 `no_condition`；
- P4 条件写入了 W3-dev 的 usage 关联，heldout 的同形状标签相反
  （fido2 KeyBuilder EC Key_Exchange=Complete vs myst=Insufficient）；
- 事后宽形状规则（KeyBuilder/EC keygen/通用工厂）在 heldout 上 net +6~+8，
  但这是看了 heldout 才选的，不能作为 W3 结果。

**H1 拒绝**。完整分析：[w3-results.md](../../docs/analysis/w3-results.md)。

## 4. D2：W3-heldout（已执行，保留作复现）

服务器：

```bash
cd deploy/m2-server
git pull

VARIANT=w3_r0_held bash scripts/run_rsi_w3.sh
VARIANT=w3_r1_held bash scripts/run_rsi_w3.sh
VARIANT=w3_prompt_card bash scripts/run_rsi_w3.sh   # 复现 W2 失败
```

输出：

- `results/m4_w3_r0_held/`
- `results/m4_w3_r1_held/`
- `results/m4_w3_prompt_card/`

检查 R1：`policies_loaded=1`，部分轨迹 `abstain_reason` 以 `policy_guard:` 开头。

回传三组后本地分析：

```bash
python data-module/tools/m4_round_compare.py \
  --r0 deploy/results/m4_w3_r0_held/traces.jsonl \
  --r1 deploy/results/m4_w3_r1_held/traces.jsonl \
  --labels "data-module/annotations/pilot/adjudicated_real_batch*.jsonl" \
  --tickets deploy/m2-server/data/tickets_rsi_w3_heldout.jsonl \
  --repos unseen_javacard_myst,unseen_jwskate,unseen_jeap_crypto,unseen_spring_ruoyi \
  --out data-module/eval/m4_w3_heldout.json \
  --md data-module/eval/m4_w3_heldout.md
```

通过线（预注册）：平衡充分性 +10 点、过度解析 ≤50%、覆盖率 ≥60%、
误弃权率 ≤10%、L4 FP =0。

---

## 5. 产物

- 划分：`data-module/eval/w3_split_report.*`
- 策略合成：`data-module/eval/m4_w3_policy_synthesis.json`、`data-module/distilled/policies.jsonl`
- Gate：`data-module/eval/m4_w3_gate_report.*`、`data-module/distilled/gate_records_w3.jsonl`
- 轨迹：`results/m4_w3_*`
- 报告：`docs/analysis/w3-results.md`（待结果）
