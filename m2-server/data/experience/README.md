# W5 Recommender-RSI experience assets

This directory is the server-side home for the recommender-style RSI loop.
It follows the frozen split in `w5_rsi_dev_split.json`:

- cumulative seen scan batches: `batch1` (48 tickets), `batch1+2` (99),
  `batch1+2+3` (146);
- fixed unseen-dev measurement set: 154 tickets;
- W4-heldout 152 and `test_v1` remain sealed and are never inputs here.

## Current artifacts

| artifact | meaning |
|---|---|
| `w5_rsi_dev_split.json` | portable frozen repo/ticket split |
| `w5_rsi_failure_cards_batch1.jsonl` | 17 de-identified seen-batch failure cards |
| `w5_rsi_failure_cards_batch1_2.jsonl` | 39 cumulative failure cards |
| `w5_rsi_failure_cards_batch1_2_3.jsonl` | 53 cumulative failure cards |
| `w5_rsi_candidates_batch*.jsonl` | deterministic bootstrap candidates, all `candidate` |
| `w5_rsi_memory_batch*.jsonl` | proposal memory; no validated keep/reject yet |
| `trials/batch1_deterministic/` | three single-asset trial stores and manifest |

The deterministic candidates are an infrastructure/runtime smoke baseline.
They are not the B1/B2 teacher result and must not be reported as an RSI gain.
Candidate assets are not retrieved by default: S0 retrieves only `kept/passed`
unless a trial explicitly sets `EXPERIENCE_INCLUDE_CANDIDATES=1`.

All failure cards are filtered to seen repositories before results/labels are
loaded. They contain structural features, verifier feedback and non-sensitive
target summaries only; repository ids, file paths, ticket ids and raw source
code are removed.

## Batch1 server trial

On the server after `git pull`:

```bash
cd m2-server
python scripts/prepare_rsi_batches.py

TRIAL_DIR=data/experience/trials/batch1_deterministic \
RUN_BASE=m4_w5_rsi_det_trials_batch1 \
TICKETS=data/rsi_batches/batch1.jsonl \
MODEL=qwen2.5-coder:14b \
REPS=2 SEEDS=11,22 \
bash scripts/run_rsi_trial_matrix.sh
```

The trial results are written under
`../results/m4_w5_rsi_det_trials_batch1/<asset_id>/rep1/results.jsonl` and
`rep2/results.jsonl`.
Commit and push those results, then pull them locally.

## Compile seen-batch trials

Run locally from `deploy/m2-server` with the adjudicated W5-dev labels:

```bash
python scripts/compile_experience_assets.py \
  --candidates data/experience/w5_rsi_candidates_batch1.jsonl \
  --trial-manifest data/experience/trials/batch1_deterministic/trial_manifest.json \
  --baseline-results ../results/m4_w5_u2_2_crypto_v2_dev300_14b/rep1/results.jsonl \
  --tickets data/tickets_w4_dev.jsonl \
  --labels ../../data-module/annotations/pilot/w5_v1/adjudicated_real_w5_v1.jsonl \
  --through-batch batch1 \
  --out-assets data/experience/w5_experience_assets_batch1.jsonl \
  --out-memory data/experience/w5_experience_memory_batch1.jsonl \
  --out-report data/experience/w5_rsi_compile_batch1.json
```

The compiler applies hard safety gates before Pareto selection. Passing single
trials become `passed`; failed/dominated candidates become `rejected`. Only an
explicit combined trial can promote a passed set to `kept`.

## Local-teacher proposals (B1/B2)

Use the local Ollama service; no private source is sent to a cloud API:

```bash
python scripts/propose_experience_assets.py \
  --cards data/experience/w5_rsi_failure_cards_batch1.jsonl \
  --through-batch batch1 \
  --mode ollama \
  --model <local-27b-model> --think false \
  --proposer-role local_27b \
  --out data/experience/w5_rsi_b2_candidates_batch1.jsonl \
  --out-memory data/experience/w5_rsi_b2_memory_batch1.jsonl \
  --summary data/experience/w5_rsi_b2_candidates_batch1.summary.json
```

For B1, replace the model with the 14B policy model and set
`--proposer-role same_policy_14b`. For B3, generate one-shot assets from the
same cards without iterative memory updates.

## Fixed unseen-dev learning curve

Unseen-dev is only measured after a candidate/library is frozen. Prepare its
ticket list on the server with:

```bash
python scripts/prepare_rsi_batches.py --include-unseen-eval
```

Run each frozen stage with `scripts/run_w5_rsi_candidate.sh` and two fixed
seeds (`SEEDS=11,22 REPS=2`), then write an evaluation manifest whose
`evaluation_set` is `unseen_eval` and evaluate it with
`scripts/evaluate_rsi_learning_curve.py`. Do not use unseen-dev results to
select or revise assets.

The final W4-heldout 152 run is allowed only after the unseen-dev learning
curve passes all preregistered gates and a new heldout protocol is frozen.
