# Q-EvoAudit · M2 Agent 部署仓库

> **2026-12-21 状态提示：本文档中的 E11–E14 状态是历史记录，不代表当前 W5 RSI 进度。**
> 当前本地主策略为 27B，主研究线为推荐式 RSI；请以主工作区的 AGENTS.md、docs/reports/HANDOFF-2026-12-21.md、docs/plans/W5-Recommender-RSI-Plan.md v2.0 和 m2-server/data/experience/README.md 为准。

这个仓库只做一件事：把 **M2 核验 Agent 的代码** 和 **它跑出来的实验结果** 放到同一棵
git 树里，让本地与服务器通过 `git pull/push` 同步，不再手工拷文件。

主研究工作区（数据、标注、论文材料）不在这里；本仓库是 `deploy/m2-server` 的独立副本。

## 当前状态（先看这里）

| 项 | 值 |
|----|----|
| 当前步骤 | **E11/E12 完成**：7B usage 0.648；**14B usage 0.731、元组 0.615**，L4 0 |
| 当前代码 | m2.v4（L4=可解析答案 + HMAC 证据守卫 + mode 归一化） |
| 主模型 | **14B（Ollama q4_K_M）**，m2.v4；7B 为小模型对照 |
| 留出结果 | **E14 test_v1**：生产 usage **0.524**、primitive 0.857、mode 0.929、L4 0 |
| 下一步 | **E15**：M3 最小引擎（矩阵判定 + 替换建议 + 报告） |
| 完整记录 | [EXPERIMENTS.md](EXPERIMENTS.md)（每步一份报告 + 原始结果目录） |
| 污染警告 | `results/test_premature/` 是提前跑的 test，**不能再当留出集** |

## 目录

```text
deploy/
├── m2-server/                 # 代码：可直接在服务器上跑
│   ├── m2agent/               # runner / tools / verifier / model 适配器 / CLI
│   ├── data/                  # repos.yaml + 三份工单（dev/test/all）
│   ├── scripts/               # fetch_repos.py / run_batch.sh / smoke.sh
│   ├── tests/                 # DummyModel 冒烟测试（5 个，无需 GPU）
│   ├── requirements.txt
│   ├── pyproject.toml
│   └── README.md              # 安装、起模型、跑批、下一步
└── results/                   # 结果：按 run 分目录，git 跟踪
    ├── smoke/                 # 1 条冒烟
    ├── pilot/                 # 首轮 20 条
    ├── dev/                   # 首轮 138 条（7B + 旧 prompt）
    └── <RUN>/                 # 以后每次实验：traces.jsonl + summary.json + meta.txt
```

**原则**：代码在 `m2-server/`，产物在 `results/<RUN>/`；`repos/`、`.venv/`、缓存不进 git。

## Git 同步流程

```bash
# 本地：改代码
cd deploy
git add -A && git commit -m "m2: prompt fix" && git push

# 服务器：拉代码 → 跑实验
cd deploy
git pull
cd m2-server
RUN=pilot2 LIMIT=20 MAX_TOOL_STEPS=6 TICKETS=data/tickets_dev.jsonl \
MODEL=qwen2.5-coder:7b BACKEND=ollama BASE_URL=http://localhost:11434 \
bash scripts/run_batch.sh          # 结果写到 ../results/pilot2/
cd ..
git add results/pilot2 && git commit -m "results: pilot2" && git push

# 本地：拉结果 → 分析
cd deploy && git pull
cd ..
python data-module/tools/eval_agent.py \
  --traces deploy/results/pilot2/traces.jsonl \
  --out data-module/eval/m2_pilot2_metrics.json \
  --md data-module/eval/m2_pilot2_report.md
```

- 不要在服务器上 `git add repos/`：仓库由 `python m2-server/scripts/fetch_repos.py` 就地克隆，
  已在 `.gitignore` 中排除。
- 模型权重不在仓库里；服务器用 Ollama 本地加载。

## 结果索引

| run | 日期 | 模型 | 内容 | 备注 |
|-----|------|------|------|------|
| smoke | 2026-12-09 | qwen2.5-coder:7b (ollama q4) | 1 条 | 链路通 |
| pilot | 2026-12-09 | 同上 | 20 条 dev | 首轮 |
| dev | 2026-12-09 | 同上 | 138 条 dev | 旧 prompt：覆盖 53.6%，生产 usage 0.259，L4 误报 56.6% |

每次运行的 `meta.txt` 记录模型/量化/GPU/命令参数；`summary.json` 记录 outcome 计数。

## 下一步（完整 runbook 见 m2-server/README.md §11；记录见 EXPERIMENTS.md）

1. **同步代码**：本地 `git add -A && commit && push`；服务器 `git pull`，`pytest tests` 应 5 passed。
2. **E13**：数据侧新增 2–3 个仓库并标注，构造干净 `test_v1`；服务器在新仓库上跑 14B。
3. 在 E13 的干净 test 上确认 14B 结果；然后进入 M3 接口与错误分析。
4. **test 集**：`test_premature` 已污染，不能当留出集；prompt 冻结后另起 `test_v1` 跑一次。
5. 每次实验：服务器 commit `results/<RUN>/` → push；本地 pull 后跑 `eval_agent.py`。
