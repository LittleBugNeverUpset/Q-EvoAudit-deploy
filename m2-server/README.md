# M2 Agent — 服务器运行版

> **2026-12-21 状态提示：本文档主要描述早期 M2/14B 运行方式，部分内容已过时。**
> 当前 W5 本地主策略为 27B，推荐式 RSI 的运行、快照资产、trial 和编译命令请直接看 data/experience/README.md；总状态见主工作区 AGENTS.md 和 docs/reports/HANDOFF-2026-12-21.md。

本地小模型（7B/14B）驱动的密码迁移核验 Agent。**推理在自己机器的模型服务里跑，
本目录只是客户端 + 工具 + 证据校验**；代码不离开内网。

> 来源：从主仓库 `system-module/agent/` 与 `data-module/schemas/` 打包（2026-12-09，freeze v2.1）。
> 与主仓库的差异：去掉了 monorepo 的相对路径，新增 vLLM/Ollama 适配器与批量 CLI。

> **当前配置**：14B（qwen2.5-coder:14b，q4_K_M）。
> * **R0 基线（m2.v4）**：dev 生产 usage 0.731、元组 0.615、L4 误报 0；
>   test_v1 留出 usage 0.524、primitive 0.857、mode 0.929、L4 0。
> * **R1（m2.v5 + 经验卡/Playbook）**：`data/experience_cards.jsonl` 与
>   `data/playbooks.jsonl` 已加入（Gate v2 通过），在 **RSI-heldout**
>   （python-jose、jjwt）上跑 `scripts/run_rsi_r1.sh`。
>   M2 的 R0 基线保持不变；R1 只用于 M4 W2 对比。

## 目录

```text
deploy/                        # git 仓库根
├── m2-server/                 # 代码（本地 / 服务器同一份，git 同步）
│   ├── m2agent/
│   │   ├── runner.py          # ticket → 模型 ↔ 工具 → JSON → Verifier → Trace
│   │   ├── tools.py           # 5 个只读工具
│   │   ├── cards.py           # m2.v5 经验卡/Playbook 检索与注入
│   │   ├── evidence_verifier.py
│   │   ├── models.py          # vLLM / Ollama 适配器 + DummyModel
│   │   ├── cli.py
│   │   └── schemas/
│   ├── data/                  # 工单与仓库清单（代码的一部分）
│   ├── scripts/
│   ├── tests/
│   ├── requirements.txt
│   └── pyproject.toml
└── results/                   # 实验结果（按 run 分目录，git 跟踪）
    ├── smoke/{traces.jsonl}
    ├── pilot/{traces.jsonl, summary.json, meta.txt}
    └── dev/{traces.jsonl, summary.json, meta.txt}
```

> 代码与结果分离：`m2-server/` 只放可执行代码与工单；所有运行产物写到 `../results/<RUN>/`。
> `repos/`、`.venv/`、`__pycache__/` 不进入 git。

## 1. 环境

- Python ≥ 3.10
- **模型服务：Ollama（当前使用）**；vLLM 仅作为可选替代。
- 显存参考（Ollama 默认量化）：7B ≈ 4.7 GB；14B q4_K_M ≈ 9 GB；均可在 4090 24G 上跑。

```bash
cd m2-server
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# 可选：pip install -e .   （安装 m2-agent 命令与 dev 依赖用 pip install -e ".[dev]"）
```

## 2. 启动模型服务（Ollama）

```bash
ollama serve                     # 默认 11434
ollama pull qwen2.5-coder:7b     # 已完成
ollama list                      # 记录 digest，填到 MODEL_HASH
```

### 单卡 4090 24G 跑 14B（Ollama）

```bash
ollama pull qwen2.5-coder:14b    # 默认 q4_K_M，约 9 GB，24G 显存足够
```

| 模型 | 默认量化 | 权重 | 8k 上下文 | 结论 |
|------|----------|-----:|-----------|------|
| qwen2.5-coder:7b | q4_K_M | ~4.7 GB | 宽裕 | 已在用 |
| qwen2.5-coder:14b | q4_K_M | ~9 GB | 宽裕 | E10 用这个 |

本任务 prompt 很短（系统提示 + 工单 + 窗口 ≈ 1.5–2k tokens），8k 上下文足够。
Ollama 客户端使用 `format="json"`；不做 JSON Schema 约束解码（vLLM 才支持 `guided_json`）。

<details>
<summary>可选：vLLM（不建议，除非需要 schema 约束解码）</summary>

```bash
vllm serve Qwen/Qwen2.5-Coder-7B-Instruct --port 8000 --max-model-len 16384
# 14B 需 4-bit：Qwen/Qwen2.5-Coder-14B-Instruct-AWQ --quantization awq
```
调用时用 `--backend openai --base-url http://localhost:8000/v1`。
</details>

## 3. 准备仓库（按 pin 克隆）

```bash
python scripts/fetch_repos.py --only seed_pyjwt          # 冒烟只取一个
python scripts/fetch_repos.py                            # 全部 13 个（约 100MB）
```

脚本会 `git clone` 后 `checkout` 到 `data/repos.yaml` 里的 commit，并核对 HEAD。
仓库放在 `repos/<repo_id>/`。

## 4. 冒烟（1 条）

```bash
# 结果写到 ../results/smoke/
RUN=smoke LIMIT=1 TICKETS=data/tickets_sample.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama bash scripts/run_batch.sh
```

或 `BASE_URL=... MODEL=... bash scripts/smoke.sh`（默认输出 `../results/smoke/traces.jsonl`）。

## 5. 批量运行

所有运行都通过 `scripts/run_batch.sh`，结果自动落到 `../results/<RUN>/`：

```bash
RUN=dev_full TICKETS=data/tickets_dev.jsonl MODEL=qwen2.5-coder:14b BACKEND=ollama MAX_TOOL_STEPS=6 bash scripts/run_batch.sh
```

每次运行生成：

| 文件 | 内容 |
|------|------|
| `traces.jsonl` | 每条 ticket 一条 Trace（工具步骤、结论、证据、Verifier、outcome） |
| `summary.json` | outcome/verifier 计数、错误列表、耗时 |
| `meta.txt` | 日期、主机、GPU、模型/量化/后端、工单文件、预算 |

可用环境变量：`TICKETS`、`RUN`、`RESULTS_DIR`、`OUT`、`MODEL`、`BASE_URL`、`BACKEND`、
`MAX_TOOL_STEPS`、`JSON_MODE`、`MODEL_HASH`、`MODEL_QUANT`、`LIMIT`、`REPO_ROOT`。

## 5.1 代码与结果怎么同步（git，不用手工拷文件）

本仓库（`deploy/`）用 git 在本地与服务器之间同步：

```bash
# 本地：改代码后
git add -A && git commit -m "m2: ..." && git push

# 服务器：拉代码 → 跑实验（结果写进 ../results/<RUN>/）
git pull
cd m2-server
RUN=pilot2 LIMIT=20 MAX_TOOL_STEPS=6 TICKETS=data/tickets_dev.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama BASE_URL=http://localhost:11434 \
bash scripts/run_batch.sh
cd ..
git add results/pilot2 && git commit -m "results: pilot2" && git push

# 本地：拉结果 → 回主工作区（RSI 根目录）分析
git pull
cd /path/to/RSI
python data-module/tools/eval_agent.py \
  --traces deploy/results/pilot2/traces.jsonl \
  --out data-module/eval/m2_pilot2_metrics.json \
  --md data-module/eval/m2_pilot2_report.md
```

不要提交：`m2-server/repos/`、`.venv/`、`__pycache__/`（已在 `.gitignore`）。
结果目录**要提交**，这样两边工作区靠 `git pull` 就能拿到同一份数据。

## 5.2 M4 W2：RSI-heldout 上的 R0 / R1

**R0 不需要再跑**：`results/dev_v4_14b/` 已经包含 RSI-heldout 的 66 条
（python-jose 25 + jjwt 41）；主工作区已筛成 `results/m4_r0_heldout/traces.jsonl`。

R1 在服务器上跑（结果自动写 `../results/m4_r1_all/`）：

```bash
cd m2-server
VARIANT=r1_all MODEL=qwen2.5-coder:14b BACKEND=ollama \
BASE_URL=http://localhost:11434 bash scripts/run_rsi_r1.sh
```

消融：

```bash
VARIANT=r1_card  ... bash scripts/run_rsi_r1.sh   # 只加卡
VARIANT=r0_v5    ... bash scripts/run_rsi_r1.sh   # m2.v5 prompt，无资产
```

`run_rsi_r1.sh` 固定 `TICKETS=data/tickets_rsi_heldout.jsonl`、`MAX_TOOL_STEPS=6`，
并把 `prompt_version=m2.v5` 写进 trace。提交结果后，在主工作区跑：

```bash
python data-module/tools/m4_round_compare.py \
  --r0 deploy/results/m4_r0_heldout/traces.jsonl \
  --r1 deploy/results/m4_r1_all/traces.jsonl \
  --labels "data-module/annotations/pilot/adjudicated_real_batch*.jsonl" \
  --tickets deploy/m2-server/data/tickets_rsi_heldout.jsonl \
  --repos unseen_python_jose,unseen_jjwt \
  --out data-module/eval/m4_round1_heldout.json \
  --md data-module/eval/m4_round1_heldout.md
```

经验卡/Playbook 资产由主工作区生成并 Gate v2 通过后复制到 `data/`；
只使用 `status="passed"` 的资产。`--no-cards` 可关闭注入（R0 prompt 行为）。

## 5.3 W3：策略 + 确定性 guard

W3 不再改 prompt，而是在模型输出后执行 `data/policies.jsonl` 中 `status=passed`
的策略（零工具步 + 条件成立 → `Abstain`）。prompt 版本为 `m2.v6`，B0/B1 完全相同。

```bash
# 1) W3-dev 基线（无卡、无策略）
VARIANT=w3_r0_dev bash scripts/run_rsi_w3.sh

# 2) 主工作区 policy_synth + w3_gate 后，把 policies.jsonl 同步回来

# 3) W3-heldout（策略冻结后只跑一次）
VARIANT=w3_r0_held     bash scripts/run_rsi_w3.sh
VARIANT=w3_r1_held     bash scripts/run_rsi_w3.sh
VARIANT=w3_prompt_card bash scripts/run_rsi_w3.sh   # W2 失败复现
```

`w3_r1_held` 会检查 `policies.jsonl` 中至少有一个 `passed`，否则拒绝运行。
`--no-policy` 可关闭 guard（B0）。完整流程见
[E17](../experiments/E17-w3-policy.md)。

## 5.4 W4：S0 最小证据归纳循环

W4 的 S0 原型：E0（候选窗口 + 仓库 map）→ synthesis 输出 fact/field_evidence/gaps →
gap 定向工具任务 → EvidenceUnit → 从头重合成 → 字段级证据接受。

当前状态：**v8 40 条过门**：accepted 20、resolved 18、crypto 18/20（90%）、
usage 18/20（90%）、full 16/20（80%）、over 1、L4 FP 0/6、coverage 63%。
S0 输出 `crypto_fact + usage_candidates`，`usage_policy.py` 已接进 `run_s0`；
`resolution_status` 区分 resolved / manual_review / abstain。

D6.5 起 `run_s0` 支持 scaffold config（`--scaffold-config`）：
`max_rounds`、`max_tool_calls`、`max_tasks_per_round`、`gap_task_templates`、
`from_file_required`。6 个候选用 `data/w4_candidate_configs/` 下的配置，
`scripts/run_s0_candidate.sh` 按领域 ticket 子集跑 2 次。

```bash
cd m2-server
# 10 条 smoke
bash scripts/run_s0_smoke.sh
# 40 条 balanced dev smoke
RUN=m4_w4_s0_smoke40 TICKETS=data/tickets_w4_smoke40.jsonl LIMIT=0 \
  MODEL=qwen2.5-coder:14b bash scripts/run_s0_smoke.sh
# 可选：CONSTRUCTOR_MODEL=qwen2.5-coder:7b

# D6.5 候选（示例）
CONFIG=data/w4_candidate_configs/scaffold_s0_crypto_error_jwt.json \
TICKETS=data/tickets_w4_smoke40_jwt.jsonl \
RUN_BASE=m4_w4_d65_s0_crypto_jwt REPS=2 \
  bash scripts/run_s0_candidate.sh

# D7 强候选（示例；需先跑 v9 baseline）
CONFIG=data/w4_candidate_configs_d7/scaffold_s2_gap_unclosed_general.json \
TICKETS=data/tickets_w4_smoke40_general.jsonl \
RUN_BASE=m4_w4_d7_s2_gap_general REPS=2 \
  bash scripts/run_s0_candidate.sh

# D8 证据/常量候选（需先跑 v10 baseline）
CONFIG=data/w4_candidate_configs_d8/scaffold_s2_gap_unclosed_general.json \
TICKETS=data/tickets_w4_smoke40_general.jsonl \
RUN_BASE=m4_w4_d8_s2_gap_general REPS=2 \
  bash scripts/run_s0_candidate.sh

# D9 语义/modulus 候选（需先跑 v11 baseline）
CONFIG=data/w4_candidate_configs_d9/scaffold_s2_gap_unclosed_general.json \
TICKETS=data/tickets_w4_smoke40_general.jsonl \
RUN_BASE=m4_w4_d9_s2_gap_general REPS=2 \
  bash scripts/run_s0_candidate.sh

# D10 递归常量候选（需先跑 v12 baseline）
CONFIG=data/w4_candidate_configs_d10/scaffold_s2_gap_unclosed_general.json \
TICKETS=data/tickets_w4_smoke40_general.jsonl \
RUN_BASE=m4_w4_d10_s2_gap_general REPS=2 \
  bash scripts/run_s0_candidate.sh
```

D13.2 起 S0 支持可选知识层（默认关闭；无 KB baseline 行为不变）：

```bash
# 带 KB v1 运行（每次自动注入 top-k 知识证据）
RUN=m4_w4_s0_smoke120_d13_kb \
TICKETS=data/tickets_w4_power120.jsonl LIMIT=0 \
MODEL=qwen2.5-coder:14b NUM_CTX=8192 \
KNOWLEDGE_BASE=data/knowledge/crypto_kb_v1.jsonl KNOWLEDGE_TOP_K=3 \
  bash scripts/run_s0_smoke.sh

# 也支持 CLI 直接指定：
# --knowledge-base data/knowledge/crypto_kb_v1.jsonl --knowledge-top-k 3
```

知识证据以 `kind="knowledge"` 写入 `results.jsonl` 的 `evidence`，可用于
usage/API 语义参考，但不能替代 crypto 字段的源码证据。`meta.txt` 会记录
`knowledge_base` / `knowledge_top_k` / `knowledge_kind`。

输出：`../results/<RUN>/{results.jsonl,summary.json,meta.txt}`。
看 `status`、`rounds`、`tool_calls`、`gaps`、`evidence`，并与
`data-module/annotations/pilot/adjudicated_real_batch*.jsonl` 对齐统计。

代码：`m2agent/s0.py`（RepoMap/EvidenceUnit/EvidenceGap/run_s0）、
`m2agent/s0_cli.py`；测试 `tests/test_s0.py`。

## 6. Trace 输出

```json
{
  "run_id": "T-2026-510001-1a2b3c4d",
  "ticket_id": "T-2026-510001",
  "model": {"name": "...", "hash": "sha256:...", "quant": "awq-int4",
            "backend": "openai-compat", "backend_version": "..."},
  "prompt_version": "m2.v0",
  "steps": [{"step": 1, "tool": "inspect_code_window",
             "args": {"file": "...", "line": 494}, "observation": "..."}],
  "output": {"primitive": "HMAC", "mode": null, "key_size": 256,
             "usage": "Token_Signing", "resolution": "Resolved",
             "evidence_file_line": "jwt/algorithms.py:494",
             "evidence_quote": "...", "evidence_status": "passed",
             "tool_steps": 1, "confidence": 0.86},
  "verifier": {"status": "passed", "checks": [...]},
  "outcome": "success",
  "cost": {"latency_ms": 3210}
}
```

- `resolution=Resolved` 必须带证据，且 `verifier.status=passed`；否则为
  `Failed_Evidence` 或 `Abstain`，**不会进入 M3**。
- `outcome`：`success` / `fail` / `abstain`。

## 7. 模型与工具协议

模型每轮只回一个 JSON：

```json
{"action": "tool", "tool": "inspect_code_window", "args": {"file": "a.py", "line": 10}}
{"action": "final", "primitive": "AES", "mode": "GCM", "key_size": 256,
 "usage": "Data_At_Rest_Encryption", "confidence": 0.9,
 "evidence_file_line": "a.py:10", "evidence_quote": "..."}
{"action": "final", "resolution": "Abstain", "abstain_reason": "value is runtime-configurable"}
```

工具：`inspect_code_window` / `grep_repo` / `trace_symbol_def` / `find_calls` / `lookup_config`；
D13.2 起可选 `lookup_knowledge`（仅在配置 KB 时可用）。
每条 ticket 最多 4 次工具调用（初始窗口不计）。

## 8. 隐私与安全

- 只读工具，路径限制在 `repos/<repo_id>/` 内；不执行仓库代码、不联网。
- 模型服务若监听 `0.0.0.0`，请用防火墙限制；本客户端默认连 `localhost`。
- 不要把 `--base-url` 指向公网 API，否则代码会离开内网。

## 9. 常见问题

| 现象 | 处理 |
|------|------|
| `400` + `response_format` | 客户端自动降级 `json_object`；仍失败用 `--json-mode none` |
| `CUDA out of memory` | 降 `--max-model-len`、用量化权重、或换 7B |
| 模型一直调工具 | 正常，预算 4 次后会被要求 final；仍不 final 则弃权 |
| `skip ... missing` | 没克隆该仓库；`python scripts/fetch_repos.py --only <id>` |
| 输出无 `passed` | 看 `verifier.checks` 里哪一项失败（路径/行号/引文） |

## 10. 本地分析

`results/` 里的 Trace 是分析输入；主工作区的评测脚本直接读它：

```bash
python data-module/tools/eval_agent.py \
  --traces deploy/results/dev/traces.jsonl \
  --out data-module/eval/m2_dev_metrics.json \
  --md data-module/eval/m2_dev_report.md
```

评测会输出：覆盖率、字段准确率（primitive/mode/key_size/usage）、元组全对率、
弃权原因分布、生产/L4 分层、L4 误报率、分仓库统计。

## 11. 下一轮实验 Runbook（E09 → E10 14B 消融）

### 11.1 本轮代码改了什么（pilot2 之后）

| 修正 | 行为 |
|------|------|
| **L4 硬约束** | L4/TEST_CODE 且 `usage != Test_Vector`：重试一次；仍不遵守 → `Abstain`。L4 误报最坏为 0 |
| **mode/curve 归一化** | 模型输出 `"Unknown"`/代码表达式（如 `self.curve`）→ 存为 `null` |
| **usage 定义** | AuthSig（含签名实现内部 HMAC）、Token_Signing、At_Rest/In_Transit、Key_Exchange |
| **mode 约定** | HMAC→`HMAC-<HASH>`；AES→GCM/CBC；EC→curve；RSA→填充 |
| **探索提示** | 窗口看不到外层函数/取值来源时，先调 `inspect_code_window`/`grep_repo` |

测试：主仓库 **96 passed**，本包 **5 passed**。

### 11.2 Step 0：同步代码

本地（工作区 `deploy/`）：

```bash
cd deploy
git add -A
git commit -m "m2: L4 hard rule + mode normalisation + usage/mode guidance"
git push
```

服务器：

```bash
cd deploy && git pull
cd m2-server
python -m pytest tests -q        # 期望 5 passed
```

### 11.3 Step 1：环境自检

```bash
# 模型在跑
curl -s http://localhost:11434/api/tags | head
# dev 需要的 5 个仓库都在
ls repos/seed_pyjwt repos/seed_python_rsa repos/seed_python_ecdsa \
   repos/unseen_python_jose repos/unseen_jjwt
# 记录模型 digest（pilot2 用的是这个）
export MODEL_HASH=sha256:dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364
export MODEL_QUANT=gguf-q4_k_m
```

### 11.3.1 当前结果（截至 pilot3）

| 运行 | 覆盖 | 生产 usage | L4 误报 | 说明 |
|------|-----:|-----------:|--------:|------|
| pilot3（20） | 95% | **0.80** | 0 | L4 硬约束与归一化生效 |
| dev_v2（138） | 89% | 0.489 | 0 | 中间版本，含旧 mode 输出 |
| pilot4（20） | 95% | **0.90** | 0 | mode 原始 0.20，HMAC 守卫后 1.00 |
| dev_v3（138） | 87% | **0.674** | 0 | 7B 验收通过（m2.v3） |
| dev_v3_14b（138） | 26% | 0.629 | 0 | 102 弃权（~83 L4），prompt 冲突，不作数 |
| dev_v4（138，7B） | 94% | 0.648 | 0 | 生产覆盖 98.2%、mode 0.907 |
| dev_v4_14b（138，14B） | 51% | **0.731** | 0 | 生产覆盖 94.5%、元组 0.615；主模型 |
| test_premature（162） | 86% | 0.451 | 5/52 | **提前跑，已污染**，仅诊断 |

**E11/E12（m2.v4）对比**：14B 生产 usage 0.731、元组 0.615、生产覆盖 94.5%；7B usage 0.648、生产覆盖 98.2%。
两者 L4 误报都是 0；14B 在 L4 上更倾向弃权（62/83）。**主模型选 14B**，7B 作小模型对照。

### 11.4 当前状态：M2 配置已定

| 项 | 值 |
|----|----|
| 模型 | `qwen2.5-coder:14b`（Ollama q4_K_M） |
| 代码 | m2.v4 |
| dev 结果 | 生产 usage 0.731、元组 0.615、生产覆盖 94.5%、L4 0 |

**M2 已完成**：test_v1 结果见 `results/test_v1/`。下一步 M3，不在服务器上跑：

```bash
cd m2-server
export MODEL_HASH=<14B digest> MODEL_QUANT=q4_K_M
RUN=test_v1 MAX_TOOL_STEPS=6 TICKETS=data/tickets_test_v1.jsonl \
MODEL=qwen2.5-coder:14b BACKEND=ollama BASE_URL=http://localhost:11434 \
bash scripts/run_batch.sh
```

### 11.7 不要做

- 不要跑 `tickets_test.jsonl`：`test_premature` 已提前跑过、已污染，不能再当留出集；
  等 prompt 冻结后只能用全新命名（如 `test_v1`）跑一次，并在论文中说明。
- 不要跳过 pilot 验证直接跑 test；dev 已由 E08 的 pilot 结论放行。
- 不要提交 `repos/`、模型权重、`.venv/`。
- 不要修改 `results/` 里的历史目录；每次实验用新的 `RUN`。

### 11.8 命名约定

| 实验 | RUN |
|------|-----|
| 7B dev（m2.v3） | `dev_v3` |
| 7B dev（m2.v4） | `dev_v4` |
| 14B dev（m2.v4） | `dev_v4_14b` |
| 干净 test（新仓库） | `test_v1` |
