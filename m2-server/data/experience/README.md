# W5 Recommender-RSI experience assets

This directory is the server-side home for the recommender-style RSI loop.
It follows the frozen split in w5_rsi_dev_split.json:

- cumulative seen scan batches: batch1 (48 tickets), batch1+2 (99),
  batch1+2+3 (146);
- fixed unseen-dev measurement set: 154 tickets;
- W4-heldout 152 and test_v1 remain sealed and are never inputs here.

## Current mainline (2026-12-22)

The main local policy model is 27B:

~~~text
modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest
~~~

The W5 run scripts force think=false for 27B strict JSON. 14B is now only a
lightweight transfer/history control. The earlier 14B deterministic smoke is
kept for reproducibility, not as the current main experiment.

Current 27B baseline (U2.2+crypto-fix-v2, W4-dev 300, two seeds):
BS .8733, resolved 168, joint 147, over 1, L4 FP 0.

No RSI positive result exists yet. Do not treat the baseline or the historical
14B deterministic smoke as evidence that the RSI loop works.

B1 round 1 on batch1 produced 2 candidates and both were rejected. One had a
+0.0312 BS pseudo-gain from assuming the default HS256 algorithm with zero tools
and no explicit source evidence; the new evidence_policy_clean gate rejected it.
The forced-tool diagnostic, formal pre_abstain route, and grep revision are
complete. Both formal pre-abstain candidates failed only crypto_non_decrease:
the grep revision retrieved the literal `return "secret"` fixture, but the
model still emitted key_size=null. The user-message bundle trial also failed
only crypto_non_decrease and dropped mode on one ticket. S0 v3 now injects
retrieved evidence_hints as a system-level checklist only when assets are
present (the no-asset A0 prompt is byte-identical). The first systemhint run
made the model fill key_size, but it counted quotes (64 instead of 48). It also
exposed a label-policy drift: W5-dev-v1 left 12 of 19 same-file key() fixture
HMAC tickets at null although annotation guide v0.13 section 6.12 requires 48.
W5-dev-v1 is preserved; W5-dev-v2 corrects only those 12 labels. The
systemhint v2 bundle trial with revised hint exp_631bdbf87f5a and W5-dev-v2
labels has now passed all 13 seen-batch gates: resolved 19→31, BS .75→.9375,
joint 11→19, crypto .5789→.6129, over 1→1, L4 FP 0. Both assets are kept.
This is the first batch1 seen-batch pass, not yet an unseen-dev learning-curve
or autonomous-proposer result. The cumulative batch1_2 comparison has since
completed under the label-corrected W5-dev-v3: A0 → A5_batch1 gives resolved
60→72, BS .8725→.9525, joint 26→50, crypto .4333→.6944, with 24 joint gains
and 0 losses; 16 gains are in batch2 seed_pyjwt. The A5_batch2 proposer has
returned two valid candidates (RSA and AES usage hints) and two schema-rejected
proposals. Their incremental trials completed and both were rejected: neither
changed any fact/status, and each only removed one tool call. The active store
remains A5_batch1. The proposer output shape was fixed to show distinct
evidence_hint and tool_route schemas. Round 2 then produced a valid executable
tool_route `exp_8b516f01eb41` (usage gap -> inspect_code_window radius 50) and
a near-duplicate hint that was locally rejected. The route-only trial then
executed on all 3 RSA tickets but changed no fact/status (tools increased), so
it was rejected. Root cause was `evidence_v2` not treating same-file class
declarations/docstrings plus `def sign`/`wrap_key` as direct evidence; `w5-usage-evidence-v3`
now handles those classes, while generic RSAJwk generation stays Unknown.
Because the verifier changed, old A0/A5_batch1 v2 results are historical. The
usage_v3 corrected reruns completed: A0 resolved 62 / joint 28, A5_batch1
resolved 74 / joint 52, 24 gains and 0 losses, all gates passed. The RSA64 L4
test-key threshold bug is fixed. The 26-ticket HMAC v3 diagnostic then completed:
26/26 recalled and 4 grep routes executed, but joint stayed 5 and crypto stayed
.1923. The broadened trigger fixed recall, while the model still produced null,
64, 192, or regressed values. All 21 HMAC key_size failures trace to explicit
same-file Python literals (4 direct, 6 local-variable, 11 fixture). `w5-crypto-fix-v3`
now parses those literals deterministically, fixes both null and wrong values,
and records source evidence + audit rules; v1/v2 remain frozen. A new
`allow_pre_resolution` tool_route flag is also implemented (default off; legacy
asset rendering is byte-identical). The `u2_2_crypto_fix_v3` corrected reruns
then completed (commit `5e804f5`): A0 joint 61 / A5 joint 73, 12 gains and 0
losses, all 12 gates passed. The 12 gains are all in batch1
`unseen_python_jose`; batch2 transfer disappeared after verifier correction
(old `seed_pyjwt` 16-gain claim retracted). Only 3 batch1_2 errors remain:
`T-960002` over-resolution, `T-340048` HMAC mode, and `T-195003` AES at-rest
usage. The 47-ticket batch3 transfer check then completed (commit `d028192`):
both A0 and A5_batch1 scored resolved 30 / joint 29 / BS .9054 because the two
kept assets matched **0/47** batch3 tickets (they only target Python
`jwt.encode` L4 HMAC; batch3 is Python `SigningKey.generate` plus Java
FIDO2/Spring). The combined 146-ticket result is A0 joint 90 / A5 joint 102,
still only the 12 batch1 gains. The first batch3 27B proposer returned 2 valid
candidates and 4 schema rejections. Both valid candidates are inert under
`only_missing=True` (their matching tickets already have a valid usage tool or
no usage gap), so they were locally rejected pre-trial. Root cause of the 4
schema rejections was missing per-tool args examples in the proposer prompt;
the prompt now includes all five tool arg schemas and an explicit no-inert-route
rule. Round-2 proposer then completed via the JSON fallback: chunk 2 was
truncated at `eval_count=2048` (`done_reason=length`) and was split into four
single-card calls. It produced 5 new candidates and 2 schema rejections. Two
`tool_route` candidates were locally rejected as inert under `only_missing`;
three candidates (`exp_35d24f64e18a`, `exp_530ef2012092`, `exp_ff87b88d1f62`)
were packaged into batch3 incremental trials. Results are in: `exp_35d24f64e18a`
passed all gates and fixed `T-130047/230046` (ECDSA NIST192p) with +2 joint gain;
`exp_530ef2012092` was rejected (no gain and an ECDSA→ECDH primitive regression);
`exp_ff87b88d1f62` fixed `T-430004` key_size to 512 but triggered only one ticket
and failed `triggered_minimum`. The active library is now A5_batch3 (3 kept
assets). Next is the frozen unseen-dev learning curve (A0 / A5_batch1 / A5_batch3).
The fixed unseen-dev learning curve has now run and is a **negative result**:
A0, A5_batch1, A5_batch2, and A5_batch3 are identical on all 154 tickets
(resolved 78, BS .8456, joint 77, under 31, over 1, L4 FP 0), because the assets
matched **0/154** unseen-dev tickets (0 retrievals, 0 routes). Safety and asset
privacy gates passed, but every acquisition/trend/repo-direction gate failed.
Current RSI is not proven; W4-heldout 152 remains sealed. Next work is seen-batch
leave-one-repo-out retrieval/asset coverage, not tuning on unseen-dev per-ticket
results.

Two-stage retrieval is now implemented as an optional mode (`strict` remains
the default for historical reproducibility; `two_stage` is enabled by
`u2_2_crypto_fix_v3_two_stage.json` or `--experience-retrieval-mode two_stage`).
It broadens recall over semantic anchors (primitive/API/call/source tokens)
while rejecting concrete primitive conflicts and leaving final decisions to the
verifier/evidence gates. Nine seen-repo LORO folds are materialized under
`data/rsi_batches/loro/`; each fold trains only on A0 failure cards from the
other eight seen repos and evaluates on the held-out seen repo. Local retrieval
preflight shows A5_batch3 recall coverage rising from 49/146 (strict) to 67/146
(two_stage) on seen tickets.

The 27B proposer + two_stage LORO v1 then completed and is a **negative
result**: pooled joint 90→89 (0 gain / 1 loss), BS .8960 unchanged, crypto
.9677→.9570. Fifty-six tickets retrieved/injected candidate assets, but only
two routes executed. Fold 1 recalled a passive `when_gap=mode` JWT route on 20
tickets whose actual failures emitted `primitive` gaps or abstained without a
gap; the single regression `T-2026-140040` came from S0 v3 injecting that
passive route into the system checklist and perturbing an already supported
mode. Raw v1 outputs remain in `results/m4_w5_rsi_loro_27b/` and
`data/experience/loro/`.

Post-LORO fixes are in place: S0 v4 keeps passive two_stage tool_routes out of
the system checklist while still allowing programmatic gap fallback and audits
`injected_asset_ids` / `programmatic_only`; `map_hash_to_key_size` blocks unsafe
hash-to-key-size hints; proposer prompts forbid `when.gap`, constrain
`expected_support`, require trigger grounding, prefer `{ticket.call_symbol}`,
and direct abstain-without-gap clusters to `allow_pre_abstain`. The LORO
evaluator now reports retrieved, injected, and route-execution counts
separately. Do not rerun unseen-dev or W4-heldout after the failed LORO v1.

LORO v2 (versioned under `data/experience/loro_v2/` and
`results/m4_w5_rsi_loro_v2_27b/`) is also a **negative result**: 51 retrieved /
36 injected / 8 route executions, pooled joint 90→90 (0 gain / 0 loss). The v1
regression is gone and Java routes now execute, but only 1 of 20 baseline
under-resolution tickets retrieved a candidate and none executed a route; all
eight executed routes landed on tickets that were already correct or
appropriately abstained. All 20 under-resolution errors occur in only one seen
repo each, so strict LORO training folds have no cross-repo support for them.
The next priority is B2 external-teacher distillation on de-identified failure
cards (local 27B still audits) or expanding seen data so failure patterns repeat
across repos; do not run another LORO v3 alpha-tuning pass on the same folds.

## Current artifacts

| artifact | meaning |
|---|---|
| w5_rsi_dev_split.json | portable frozen repo/ticket split |
| w5_rsi_failure_cards_27b_batch1.jsonl | 18 de-identified 27B main-policy failure cards |
| w5_rsi_failure_cards_27b_batch1_2.jsonl | 36 cumulative 27B failure cards |
| w5_rsi_failure_cards_27b_batch1_2_3.jsonl | 44 cumulative 27B failure cards |
| w5_rsi_failure_cards_batch*.jsonl | 17/39/53 historical 14B failure cards |
| w5_rsi_candidates_batch*.jsonl | historical 14B deterministic bootstrap candidates |
| trials/batch1_deterministic/ | historical 14B single-asset trial stores |
| w5_experience_assets_batch1.jsonl | historical 14B compiled statuses: 3 rejected |
| w5_experience_memory_batch1.jsonl | historical 14B proposal + rejected memory |
| w5_rsi_compile_batch1.json | historical 14B paired fixed-seed report |
| deploy/results/m4_w5_rsi_27b_a0_batch1/ | 27B batch1 A0 control (two seeds) |
| w5_rsi_b1_candidates_27b_batch1.jsonl | B1 round 1 raw proposer output (2 new candidates) |
| w5_experience_assets_27b_batch1.jsonl | compiled B1 round 1 assets: 5/5 rejected |
| w5_experience_memory_27b_batch1.jsonl | B1 round 1 proposal + rejected memory |
| w5_rsi_compile_27b_batch1.json | B1 round 1 paired compile report |
| w5_rsi_b1_r2_candidates_27b_batch1.jsonl | B1 round 2 raw proposer output (1 new candidate) |
| w5_experience_assets_27b_batch1_r2.jsonl | compiled B1 round 2 assets: 6/6 rejected |
| w5_experience_memory_27b_batch1_r2.jsonl | B1 round 2 proposal + rejected memory |
| w5_rsi_compile_27b_batch1_r2.json | B1 round 2 paired compile report |
| w5_rsi_forced_tool_trace_jwt_batch1.json | forced-tool diagnostic subset comparison |
| w5_rsi_preabstain_route_candidate_27b_batch1.jsonl | formal pre_abstain tool_route candidate |
| trials/batch1_preabstain_route_27b/ | prepared formal candidate trial manifest |
| w5_experience_assets_preabstain_route_27b_batch1.jsonl | formal pre_abstain candidate compile: rejected by crypto_non_decrease |
| w5_rsi_preabstain_grep_candidate_27b_batch1.jsonl | revised pre-abstain grep candidate exp_cbba771b402b |
| trials/batch1_preabstain_grep_27b/ | prepared revised candidate trial manifest |
| w5_experience_assets_preabstain_grep_27b_batch1.jsonl | grep revision compile: rejected by crypto_non_decrease |
| w5_experience_memory_preabstain_grep_27b_batch1.jsonl | grep revision proposal and negative memory |
| w5_rsi_preabstain_bundle_candidates_27b_batch1.jsonl | bundle candidates: grep route + literal key-size evidence_hint |
| w5_rsi_preabstain_bundle_memory_27b_batch1.jsonl | bundle proposal memory |
| trials/batch1_preabstain_bundle_27b/ | prepared bundle trial manifest and combined asset store |
| w5_experience_assets_preabstain_bundle_27b_batch1.jsonl | user-message bundle compile: both assets rejected by crypto_non_decrease |
| w5_experience_memory_preabstain_bundle_27b_batch1.jsonl | user-message bundle proposal and negative memory |
| trials/batch1_preabstain_bundle_systemhint_27b/ | S0 v3 systemhint trial manifest and combined asset store |
| w5_experience_assets_preabstain_bundle_systemhint_27b_batch1.jsonl | systemhint v1 compile: rejected because key_size was counted as 64 |
| w5_rsi_compile_preabstain_bundle_systemhint_w5v2_27b_batch1.json | systemhint v1 rescored with corrected W5-dev-v2 labels |
| w5_rsi_preabstain_bundle_v2_candidates_27b_batch1.jsonl | bundle v2: grep route + revised hint exp_631bdbf87f5a |
| w5_rsi_preabstain_bundle_v2_memory_27b_batch1.jsonl | bundle v2 proposal memory |
| trials/batch1_preabstain_bundle_systemhint_v2_27b/ | prepared systemhint v2 trial manifest and combined asset store |
| w5_experience_assets_preabstain_bundle_systemhint_v2_27b_batch1.jsonl | systemhint v2 compiled store: 2 kept assets (A5_batch1) |
| w5_experience_memory_preabstain_bundle_systemhint_v2_27b_batch1.jsonl | systemhint v2 memory with kept bundle |
| w5_rsi_compile_preabstain_bundle_systemhint_v2_27b_batch1.json | systemhint v2 paired compile: all gates passed |
| w5_rsi_a5_batch1_seen_batch1_2_eval.json | A0 vs A5_batch1 on batch1_2 under W5-v3 (and W5-v2 sensitivity) |
| w5_rsi_failure_cards_27b_a5_batch1_2.jsonl | 26 A5_batch1 batch1_2 failure cards for A5_batch2 proposal |
| w5_rsi_failure_cards_27b_a5_batch1_2.summary.json | failure-card summary and input hashes |
| w5_rsi_a5_batch2_candidates_27b_batch1_2.jsonl | proposer output: 2 new evidence_hint candidates + 2 kept base assets |
| w5_rsi_a5_batch2_candidates_27b_batch1_2.summary.json | proposer summary (2 valid / 2 schema rejected) |
| w5_rsi_a5_batch2_rejected_27b_batch1_2.jsonl | rejected malformed tool_route proposals |
| w5_rsi_a5_batch2_memory_27b_batch1_2.jsonl | A5_batch2 proposal memory |
| trials/batch1_2_a5_batch2_incremental/ | incremental trial stores and manifest (A5_batch1 + each candidate) |
| w5_experience_assets_a5_batch2_27b_batch1_2.jsonl | A5_batch2 incremental compile: 2 kept base + 2 rejected candidates |
| w5_experience_memory_a5_batch2_27b_batch1_2.jsonl | A5_batch2 memory including rejected incremental candidates |
| w5_rsi_compile_a5_batch2_27b_batch1_2.json | A5_batch2 incremental compile report |
| w5_rsi_a5_batch2_r2_candidates_27b_batch1_2.jsonl | round 2 proposer output (2 valid candidates) |
| w5_rsi_a5_batch2_r2_local_review_memory_27b_batch1_2.jsonl | local review rejection of duplicate hint |
| trials/batch1_2_a5_batch2_r2_incremental/ | route-only incremental trial (A5_batch1 + exp_8b516f01eb41) |
| w5_rsi_a5_batch1_seen_batch1_2_usage_v3_eval.json | A0 vs A5_batch1 under usage_v3 (24 gains, 0 losses) |
| w5_rsi_failure_cards_27b_a5_batch1_2_usage_v3.jsonl | 24 failure cards after usage_v3 |
| w5_rsi_a5_batch1_seen_batch1_2_crypto_fix_v3_eval.json | A0 vs A5_batch1 under crypto-fix-v3 (12 gains, 0 losses; all in batch1) |
| w5_rsi_failure_cards_27b_a5_batch1_2_crypto_fix_v3.jsonl | 3 remaining failure cards after crypto-fix-v3 |
| w5_rsi_a5_batch1_seen_batch1_2_3_crypto_fix_v3_eval.json | cumulative 146-ticket eval (12 gains, batch3 delta 0) |
| w5_rsi_batch3_transfer_check_crypto_fix_v3.json | batch3 0/47 asset recall, A0=A5, 8 failed tickets |
| w5_rsi_failure_cards_27b_a5_batch1_2_3_crypto_fix_v3.jsonl | 11 cumulative failure cards (batch1 2 / batch2 1 / batch3 8) |
| w5_experience_memory_cumulative_27b_batch1_2_3.jsonl | merged kept/rejected memory for the batch3 proposer |
| w5_rsi_batch3_candidates_27b_batch1_2_3.jsonl | round-1 proposer output: 2 new candidates + 3 existing assets |
| w5_rsi_batch3_rejected_27b_batch1_2_3.jsonl | round-1 schema rejections (4 invalid tool arg proposals) |
| w5_rsi_batch3_r1_local_review_memory_27b_batch1_2_3.jsonl | local pre-trial rejection of the 2 inert candidates |
| w5_experience_memory_cumulative_batch3_r2_27b.jsonl | cumulative 11-entry memory for corrected round-2 proposer |
| w5_rsi_batch3_r2_candidates_27b_batch1_2_3.jsonl | r2 proposer output: 5 new candidates + kept/rejected context |
| w5_rsi_batch3_r2_rejected_27b_batch1_2_3.jsonl | r2 schema rejections (2 unsafe evidence_hint fields) |
| w5_rsi_batch3_r2_reviewed_assets_27b_batch1_2_3.jsonl | reviewed 3 trial candidates + 2 local rejected + 2 kept base |
| w5_rsi_batch3_r2_local_review_memory_27b_batch1_2_3.jsonl | local pre-trial rejection of 2 inert r2 routes |
| trials/batch3_r2_incremental/ | incremental trial stores for 3 batch3 candidates (base A5_batch1 + candidate) |
| w5_rsi_compile_batch3_r2_incremental_27b.json | formal compile report: exp_35d24 kept; exp_530/ff87 rejected |
| w5_experience_assets_batch3_r2_compiled_27b_batch1_2_3.jsonl | reviewed/compiled batch3 asset store |
| w5_experience_assets_a5_batch3_27b.jsonl | active library: 3 kept assets (A5_batch1 + exp_35d24f64e18a) |
| w5_experience_memory_a5_batch3_compiled_27b.jsonl | compiled evolution memory including batch3 trial outcomes |
| w5_rsi_a5_batch3_seen_batch1_2_3_crypto_fix_v3_eval.json | cumulative 146-ticket A0/A5_batch1/A5_batch3 eval |
| w5_rsi_unseen_eval_manifest_crypto_fix_v3.json | frozen fixed unseen-dev learning-curve manifest |
| deploy/results/w5_rsi_unseen_eval_learning_curve_crypto_fix_v3.json | completed unseen-dev learning curve (negative: 0/154 retrievals) |
| deploy/results/w5_rsi_unseen_eval_learning_curve_crypto_fix_v3.md | human-readable unseen-dev learning curve report |
| w5_rsi_hmac_v3_candidates_27b_batch1_2.jsonl | HMAC trigger/quote revision assets |
| trials/hmac_v3_diagnostic_27b_batch1_2/ | 26-ticket HMAC v3 diagnostic bundle |
| deploy/results/m4_w5_rsi_hmac_v3_diagnostic_27b_batch1_2/ | completed 26-ticket HMAC v3 diagnostic (2 seeds, no net gain) |
| deploy/results/m4_w5_rsi_27b_a0_batch1_2_crypto_fix_v3/ | corrected A0 on batch1_2 (2 seeds, joint 61) |
| deploy/results/m4_w5_rsi_a5_batch1_seen_batch1_2_crypto_fix_v3/ | corrected A5_batch1 on batch1_2 (2 seeds, joint 73) |
| deploy/results/m4_w5_rsi_27b_a0_batch3_crypto_fix_v3/ | batch3 A0 (2 seeds, resolved 30 / joint 29) |
| deploy/results/m4_w5_rsi_a5_batch1_seen_batch3_crypto_fix_v3/ | batch3 A5_batch1 (0/47 recall, identical to A0) |
| m2-server/data/rsi_batches/batch3.jsonl | derived 47-ticket batch3 transfer slice (batch1_2_3 minus batch1_2) |
| m2-server/data/rsi_batches/batch3.manifest.json | source hashes, repo counts, and heldout/unseen exclusion for batch3 slice |
| m2-server/data/w5_candidate_configs/u2_2_crypto_fix_v3.json | frozen scaffold config with deterministic HMAC literal key_size rule |
| m2-server/data/w5_candidate_configs/u2_2_crypto_fix_v3_two_stage.json | same frozen v3 config with two-stage retrieval enabled |
| data/rsi_batches/loro/ | 9 seen-repo LORO folds: train tickets, eval_repo, A0 training cards, baseline subsets |
| w5_rsi_loro_retrieval_preflight.json | local strict vs two_stage retrieval coverage preflight (seen only) |
| loro_deterministic/ | deterministic bootstrap candidates per fold (preflight only; not kept) |
| loro/fold_*/candidates.jsonl | LORO v1 27B candidate assets (negative result; kept for audit) |
| deploy/results/m4_w5_rsi_loro_27b/ | LORO v1 per-fold two-seed trial results |
| deploy/results/w5_rsi_loro_eval.{json,md} | LORO v1 evaluation: 0 gain / 1 loss, failed gates |
| loro_v2/fold_*/candidates.jsonl | LORO v2 27B candidate assets (negative result; kept for audit) |
| deploy/results/m4_w5_rsi_loro_v2_27b/ | LORO v2 per-fold two-seed trial results |
| deploy/results/w5_rsi_loro_v2_eval.{json,md} | LORO v2 evaluation: 0 gain / 0 loss; headroom 1/20 retrieved, 0 executed |
| w5_experience_assets_a5_batch2_r2_27b_batch1_2.jsonl | route-only compile: route rejected, 2 kept base assets |
| w5_experience_memory_a5_batch2_r2_27b_batch1_2.jsonl | route-only compile memory with route rejection |
| w5_rsi_compile_a5_batch2_r2_27b_batch1_2.json | route-only incremental compile report |

Candidate assets are not retrieved by default: S0 retrieves only kept/passed
unless a trial explicitly sets EXPERIENCE_INCLUDE_CANDIDATES=1.

All failure cards filter to seen repositories before results/labels are used.
They contain structural features, verifier feedback and non-sensitive target
summaries only; repository ids, file paths, ticket ids and raw source code are
removed.

The 27B cards were built from the 27B v2 rep1 (seed 11) results; rep2 (seed 22)
has the same seen-batch failure distribution. Formal RSI trials still use both
fixed seeds 11 and 22.

## Current 27B mainline commands

On the server after git pull:

~~~bash
cd m2-server
python scripts/prepare_rsi_batches.py
~~~

### Step 1: same-code 27B batch1 A0 control (completed; reuse)

~~~bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v2.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_27b_a0_batch1 \
TICKETS=data/rsi_batches/batch1.jsonl \
REPS=2 SEEDS=11,22 \
bash scripts/run_w5_phase1_candidate.sh
~~~

Outputs:

~~~text
../results/m4_w5_rsi_27b_a0_batch1/rep1/results.jsonl
../results/m4_w5_rsi_27b_a0_batch1/rep2/results.jsonl
~~~

Commit and push those results, then pull locally.

This control is already complete and valid (two seeds: resolved 19, BS .7500).
Reuse it unless the model, code, or runtime environment changes.

### Step 2: B1 round 3 27B self-proposer

Round 2 proposer and trial have already completed: exp_9672c13e6d73 was
policy-clean but produced no metric change and was rejected. Proceed to round 3
using the compiled round 2 rejected assets/memory and the strengthened prompt.

Use only seen batch1 failure cards plus the compiled B1 round 1 rejected assets
and memory as negative feedback.

~~~bash
python scripts/propose_experience_assets.py \
  --cards data/experience/w5_rsi_failure_cards_27b_batch1.jsonl \
  --through-batch batch1 \
  --mode ollama \
  --model modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
  --think false \
  --proposer-role main_policy_27b \
  --max-assets 4 \
  --existing-assets data/experience/w5_experience_assets_27b_batch1_r2.jsonl \
  --memory data/experience/w5_experience_memory_27b_batch1_r2.jsonl \
  --rejected-out data/experience/w5_rsi_b1_r3_rejected_27b_batch1.jsonl \
  --out data/experience/w5_rsi_b1_r3_candidates_27b_batch1.jsonl \
  --out-memory data/experience/w5_rsi_b1_r3_memory_27b_batch1.jsonl \
  --summary data/experience/w5_rsi_b1_r3_candidates_27b_batch1.summary.json
~~~

The proposer compresses repeated failure cards into cluster summaries and
automatically splits clusters across calls when the prompt budget is exceeded.
Defaults are --num-ctx 8192 and --max-tokens 2048; use --num-ctx 16384 if a
future batch still needs more context.

### Step 3: prepare and run 27B B1 round 3 trials

~~~bash
python scripts/prepare_experience_trials.py \
  --candidates data/experience/w5_rsi_b1_r3_candidates_27b_batch1.jsonl \
  --out-dir data/experience/trials/batch1_b1_27b_r3 \
  --run-base m4_w5_rsi_b1_27b_trials_batch1_r3 \
  --through-batch batch1 --seeds 11,22

TRIAL_DIR=data/experience/trials/batch1_b1_27b_r3 \
RUN_BASE=m4_w5_rsi_b1_27b_trials_batch1_r3 \
TICKETS=data/rsi_batches/batch1.jsonl \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
REPS=2 SEEDS=11,22 \
bash scripts/run_rsi_trial_matrix.sh
~~~

Results are written to:

~~~text
../results/m4_w5_rsi_b1_27b_trials_batch1_r3/<asset_id>/rep1/results.jsonl
../results/m4_w5_rsi_b1_27b_trials_batch1_r3/<asset_id>/rep2/results.jsonl
~~~

### Step 4: compile locally against the same-run 27B A0 control

~~~bash
python scripts/compile_experience_assets.py \
  --candidates data/experience/w5_rsi_b1_r3_candidates_27b_batch1.jsonl \
  --trial-manifest data/experience/trials/batch1_b1_27b_r3/trial_manifest.json \
  --baseline-results \
    ../results/m4_w5_rsi_27b_a0_batch1/rep1/results.jsonl \
    ../results/m4_w5_rsi_27b_a0_batch1/rep2/results.jsonl \
  --tickets data/tickets_w4_dev.jsonl \
  --labels ../../data-module/annotations/pilot/w5_v1/adjudicated_real_w5_v1.jsonl \
  --through-batch batch1 \
  --input-memory data/experience/w5_rsi_b1_r3_memory_27b_batch1.jsonl \
  --out-assets data/experience/w5_experience_assets_27b_batch1_r3.jsonl \
  --out-memory data/experience/w5_experience_memory_27b_batch1_r3.jsonl \
  --out-report data/experience/w5_rsi_compile_27b_batch1_r3.json
~~~

The compiler requires every fixed-seed repeat to pass hard gates and compares
each seed to the matching baseline seed. Passing single trials become passed;
failed/dominated candidates become rejected. Only an explicit combined trial
can promote a passed set to kept.

## B1 round 2 result

exp_9672c13e6d73 was policy-clean but produced no change in resolved, BS, joint,
coverage, over, L4 FP, or tools on either fixed seed. It was rejected on
mechanism_improves and multi_ticket_gain; all 6 assets in the round 2 compiled
store are rejected. The proposer prompt now asks for a concrete first evidence
step when a failure cluster is abstain/manual_review with empty gap_types.

## B1 round 1 result

B1 round 1 generated two candidates; both were rejected after pairing against
the 27B batch1 A0 control:

- exp_b5351dfa5355: BS +0.0312 and joint +2 on paper, but both gains were
  zero-tool answers based on "assume the library default HS256" with no explicit
  source evidence. evidence_policy_clean rejected it.
- exp_e24cb15466bc: no metric gain, and its checklist told the model to set
  key_size to 256/384/512 from the hash length. Rejected.

All 5 assets in w5_experience_assets_27b_batch1.jsonl are rejected. The detailed
analysis is in the main workspace at
docs/analysis/w5-rsi-batch1-b1-27b-results.md.

## Historical 14B deterministic smoke

The 14B batch1 deterministic trial is already complete and compiled. All three
candidates were rejected:

- one L4 evidence hint caused a Complete ticket to regress from resolved to abstain;
- one usage hint changed no final decision;
- one find_calls route reduced tools but did not resolve usage, and the old
  runtime semantics overwrote a more specific caller inspect.

The trial validated the execution/compilation chain and led to two fixes:
fixed-seed paired compilation and tool_route fill_missing/fallback semantics.
It is not an RSI gain. See docs/analysis/w5-rsi-batch1-deterministic-results.md
in the main workspace for details.

## Forced-tool diagnostic

The prepared 20-ticket subset is data/rsi_batches/forced_tool_jwt_batch1.jsonl.
It contains the seen batch1 tickets that matched exp_9672c13e6d73.

The diagnostic flag is default-off. When set, S0 executes one read-only tool
before the first model call, adds the result as a diagnostic EvidenceUnit, and
records diagnostic_audit in the result row.

~~~bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v2.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_forced_tool_trace_jwt_batch1 \
TICKETS=data/rsi_batches/forced_tool_jwt_batch1.jsonl \
REPS=2 SEEDS=11,22 \
FORCED_DIAGNOSTIC_TOOL=trace_symbol_def \
bash scripts/run_w5_phase1_candidate.sh
~~~

Local comparison against the same-ticket A0 slice:

~~~bash
python scripts/evaluate_forced_tool_diagnostic.py \
  --baseline-results \
    ../results/m4_w5_rsi_27b_a0_batch1/rep1/results.jsonl \
    ../results/m4_w5_rsi_27b_a0_batch1/rep2/results.jsonl \
  --diagnostic-results \
    ../results/m4_w5_forced_tool_trace_jwt_batch1/rep1/results.jsonl \
    ../results/m4_w5_forced_tool_trace_jwt_batch1/rep2/results.jsonl \
  --tickets data/tickets_w4_dev.jsonl \
  --labels ../../data-module/annotations/pilot/w5_v1/adjudicated_real_w5_v1.jsonl \
  --subset data/rsi_batches/forced_tool_jwt_batch1.jsonl \
  --seeds 11,22 --forced-tool trace_symbol_def \
  --out-json data/experience/w5_rsi_forced_tool_trace_jwt_batch1.json \
  --out-md ../../docs/analysis/w5-rsi-forced-tool-trace-jwt-batch1.md
~~~

Diagnostic result: both seeds gave BS .1842→.5000, joint 4→12, resolved 8→20,
under-resolution 12→0, over-resolution 1→1, L4 FP 0, and 19/20 successful
trace_symbol_def calls. The remaining 8 crypto errors are mainly missing
key_size=48 evidence and one mode conflict.

Formal candidate exp_dd4c1b47612d completed on all 48 batch1 tickets:
resolved 19→31, BS .75→.9375, joint 15→23, under 14→2, over 1→1, L4 FP 0.
It failed only crypto_non_decrease because 4 newly resolved tickets lacked
key_size=48. The gate was not loosened.

The revised candidate exp_cbba771b402b (parent exp_dd4c1b47612d) completed on
all 48 batch1 tickets. It retained the pre_abstain gain (resolved 19→31,
BS .75→.9375, joint 15→23) but still failed crypto_non_decrease
(.7895→.7419): four newly resolved HMAC test tickets returned key_size=null even
though grep evidence contained the six-byte literal `"secret"` (48 bits).

The companion evidence_hint exp_5692986efc8f now forms a bundle with the grep
route. It asks the model to derive key_size from an explicit string/bytes literal
or fixture definition and to leave key_size null for dynamic or unseen keys.
Both assets are retrieved together on all 20 matched batch1 tickets. The
first bundle run (user-message hint) completed and compiled: both assets were
rejected because crypto_accuracy stayed .7419 and one mode regressed to null.

S0 v3 now injects the same two assets as a system-level evidence-handling
checklist only when assets are present. Run the systemhint bundle on all 48
batch1 tickets. The first systemhint run completed and was rejected: the model
filled key_size=64 by counting quote delimiters instead of 48. The revised hint
exp_631bdbf87f5a explicitly excludes quotes and binds the literal to a same-file
fixture. Run the systemhint v2 bundle on all 48 batch1 tickets:

~~~bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v2.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_preabstain_bundle_systemhint_v2_trials_batch1 \
TICKETS=data/rsi_batches/batch1.jsonl \
REPS=2 SEEDS=11,22 \
EXPERIENCE_ASSETS=data/experience/trials/batch1_preabstain_bundle_systemhint_v2_27b/assets/bundle.jsonl \
EXPERIENCE_INCLUDE_CANDIDATES=1 \
EXPERIENCE_TOP_K=3 \
bash scripts/run_w5_phase1_candidate.sh
~~~

After the results are synced back, compile the systemhint v2 bundle against the
existing 27B A0 control using the corrected W5-dev-v2 labels:

~~~bash
python scripts/compile_experience_assets.py \
  --candidates data/experience/w5_rsi_preabstain_bundle_v2_candidates_27b_batch1.jsonl \
  --trial-manifest data/experience/trials/batch1_preabstain_bundle_systemhint_v2_27b/trial_manifest.json \
  --baseline-results \
    ../results/m4_w5_rsi_27b_a0_batch1/rep1/results.jsonl \
    ../results/m4_w5_rsi_27b_a0_batch1/rep2/results.jsonl \
  --tickets data/tickets_w4_dev.jsonl \
  --labels ../../data-module/annotations/pilot/w5_v2/adjudicated_real_w5_v2.jsonl \
  --through-batch batch1 \
  --input-memory data/experience/w5_rsi_preabstain_bundle_v2_memory_27b_batch1.jsonl \
  --out-assets data/experience/w5_experience_assets_preabstain_bundle_systemhint_v2_27b_batch1.jsonl \
  --out-memory data/experience/w5_experience_memory_preabstain_bundle_systemhint_v2_27b_batch1.jsonl \
  --out-report data/experience/w5_rsi_compile_preabstain_bundle_systemhint_v2_27b_batch1.json
~~~

The systemhint v2 bundle passed all gates under W5-dev-v2, so both assets in
`w5_experience_assets_preabstain_bundle_systemhint_v2_27b_batch1.jsonl` are
`kept` (A5_batch1). The cumulative batch1_2 A0 and A5_batch1 runs have completed:
under W5-dev-v3, A5_batch1 has 24 joint gains and 0 losses, including 16 in
batch2 `seed_pyjwt` (W5-v2 sensitivity is recorded in the evaluation JSON).

The same-code batch1_2 A0 control was:

~~~bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v2.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_27b_a0_batch1_2 \
TICKETS=data/rsi_batches/batch1_2.jsonl \
REPS=2 SEEDS=11,22 \
bash scripts/run_w5_phase1_candidate.sh
~~~

The frozen A5_batch1 library run was:

~~~bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v2.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_a5_batch1_seen_batch1_2 \
TICKETS=data/rsi_batches/batch1_2.jsonl \
REPS=2 SEEDS=11,22 \
EXPERIENCE_ASSETS=data/experience/w5_experience_assets_preabstain_bundle_systemhint_v2_27b_batch1.jsonl \
EXPERIENCE_TOP_K=3 \
bash scripts/run_w5_rsi_candidate.sh
~~~

usage_v3 corrected runs completed (seeds identical):

- A0: resolved 62, BS .8858, joint 28, crypto .4516;
- A5_batch1: resolved 74, BS .9658, joint 52, crypto .7027;
- 24 gains / 0 losses, all gates passed; T-160005/160008 resolved, T-160010 Unknown.

The RSA64 L4 threshold fix and HMAC v3 26-ticket diagnostic are complete. The
diagnostic recalled 26/26 and executed 4 grep routes, but produced no net
metric gain (joint 5→5, crypto .1923→.1923). The HMAC key_size failures are
therefore an engineering verifier problem, not an asset-recall problem.

`w5-crypto-fix-v3` now resolves explicit same-file Python literals (direct,
same-function local, module constant, and zero-arg fixture) and corrects both
null and mis-counted values. `w5-crypto-fix-v1/v2` remain frozen. The optional
`allow_pre_resolution` tool_route mechanism is also available, but does not
change legacy prompts unless an asset explicitly sets it.

Historical HMAC v3 diagnostic command (already completed; do not reuse for new claims):

~~~bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v2.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_hmac_v3_diagnostic_27b_batch1_2 \
TICKETS=data/rsi_batches/hmac_v3_diagnostic_batch1_2.jsonl \
REPS=2 SEEDS=11,22 \
EXPERIENCE_ASSETS=data/experience/trials/hmac_v3_diagnostic_27b_batch1_2/assets/bundle.jsonl \
EXPERIENCE_INCLUDE_CANDIDATES=1 \
EXPERIENCE_TOP_K=3 \
bash scripts/run_w5_rsi_candidate.sh
~~~

The A5_batch2 proposer was run with the 26 batch1_2 failure cards, the kept
store and memory. It returned two valid candidates:

- `exp_10ca00c637a8`: RSA usage from caller context (3 batch1_2 hits);
- `exp_4a0a9cda4c52`: AES usage from cipher/config context (3 batch1_2 hits).

Two malformed tool_route proposals were rejected by schema. The candidates were
packaged into incremental trial stores with the A5_batch1 kept pair. Run both
incremental trials on batch1_2 (99 tickets, two seeds; sequential):

~~~bash
TRIAL_DIR=data/experience/trials/batch1_2_a5_batch2_incremental \
RUN_BASE=m4_w5_rsi_a5_batch2_incremental_27b_batch1_2 \
TICKETS=data/rsi_batches/batch1_2.jsonl \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
REPS=2 SEEDS=11,22 \
EXPERIENCE_TOP_K=3 \
bash scripts/run_rsi_trial_matrix.sh
~~~

After results are synced back, compile incrementally against A5_batch1 (not A0):

~~~bash
python scripts/compile_experience_assets.py \
  --candidates data/experience/trials/batch1_2_a5_batch2_incremental/candidates.jsonl \
  --trial-manifest data/experience/trials/batch1_2_a5_batch2_incremental/trial_manifest.json \
  --baseline-results \
    ../results/m4_w5_rsi_a5_batch1_seen_batch1_2/rep1/results.jsonl \
    ../results/m4_w5_rsi_a5_batch1_seen_batch1_2/rep2/results.jsonl \
  --tickets data/tickets_w4_dev.jsonl \
  --labels ../../data-module/annotations/pilot/w5_v3/adjudicated_real_w5_v3.jsonl \
  --through-batch batch2 \
  --input-memory data/experience/w5_experience_memory_preabstain_bundle_systemhint_v2_27b_batch1.jsonl \
  --out-assets data/experience/w5_experience_assets_a5_batch2_27b_batch1_2.jsonl \
  --out-memory data/experience/w5_experience_memory_a5_batch2_27b_batch1_2.jsonl \
  --out-report data/experience/w5_rsi_compile_a5_batch2_27b_batch1_2.json
~~~

The incremental trials completed and both candidates were rejected with
`mechanism_improves` and `multi_ticket_gain`: no fact/status changed and only one
tool call was removed on one ticket per candidate. The proposer was then fixed
to provide separate evidence_hint and tool_route action schemas. Round 2 ran
and produced the executable route `exp_8b516f01eb41`; its near-duplicate hint
`exp_81e59e50faf3` is locally recorded as rejected and not trialed again.

The route-only trial was run and compiled (route rejected; active store remains
A5_batch1). `w5-usage-evidence-v3` and the RSA64 fix completed the previous
corrected rerun, and the `w5-crypto-fix-v3` batch1_2 corrected reruns have now
also completed (commit `5e804f5`):

- A0: resolved 63, BS .8925, joint 61, crypto .9683, under 13, over 1, L4 FP 0;
- A5_batch1: resolved 75, BS .9725, joint 73, crypto .9733, under 1, over 1, L4 FP 0;
- 12 joint gains / 0 losses, 12 gates passed; all 12 gains are in batch1
  `unseen_python_jose`, while batch2 transfer is 0;
- 3 failure cards remain: `T-960002`, `T-340048`, `T-195003`.

The batch3 transfer check has since completed (commit `d028192`): A0 and
A5_batch1 are identical on all 47 batch3 tickets (resolved 30 / joint 29 / BS
.9054) because the two kept assets matched 0/47 batch3 tickets. Combined 146
tickets remain 12 gains / 0 losses, all from batch1. Do not rerun batch3 A0/A5
for the current library.

Round-2 proposer completed through the single-card fallback. It produced 5 new
candidates and 2 schema rejections. Reviewed candidates:

- keep for trial: `exp_35d24f64e18a` (SigningKey.generate curve -> trace_symbol_def),
  `exp_530ef2012092` (EC buildKey usage hint), `exp_ff87b88d1f62` (HMAC key_size hint);
- locally rejected pre-trial: `exp_7c0a78c8365e` and `exp_af6bf2a9abc0` (inert under
  `only_missing=True` because matching gaps already carry valid tools).

The three batch3 incremental trials have completed (commit `3c79945`):

- `exp_35d24f64e18a`: 11 triggered, 5 routes, **+2 joint gain / 0 loss**
  (`T-130047/230046` resolved with NIST192p); all gates passed -> kept;
- `exp_530ef2012092`: no metric gain, and `T-620004` primitive regressed from
  ECDSA to ECDH -> rejected;
- `exp_ff87b88d1f62`: fixed `T-430004` key_size to 512 but triggered only one
  ticket -> rejected by `triggered_minimum`.

Formal compilation is complete:

```text
data/experience/w5_rsi_compile_batch3_r2_incremental_27b.json
data/experience/w5_experience_assets_a5_batch3_27b.jsonl
```

The active library is A5_batch3 with three kept assets (A5_batch1 + `exp_35d24f64e18a`).
Next is the frozen fixed unseen-dev learning-curve run:

```bash
python scripts/prepare_rsi_batches.py --include-unseen-eval

CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v3.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_27b_a0_unseen_eval_crypto_fix_v3 \
TICKETS=data/rsi_batches/unseen_eval.jsonl \
REPS=2 SEEDS=11,22 \
bash scripts/run_w5_phase1_candidate.sh

CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v3.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_a5_batch1_unseen_eval_crypto_fix_v3 \
TICKETS=data/rsi_batches/unseen_eval.jsonl \
REPS=2 SEEDS=11,22 \
EXPERIENCE_ASSETS=data/experience/w5_experience_assets_preabstain_bundle_systemhint_v2_27b_batch1.jsonl \
EXPERIENCE_TOP_K=3 \
bash scripts/run_w5_rsi_candidate.sh

CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v3.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
RUN_BASE=m4_w5_rsi_a5_batch3_unseen_eval_crypto_fix_v3 \
TICKETS=data/rsi_batches/unseen_eval.jsonl \
REPS=2 SEEDS=11,22 \
EXPERIENCE_ASSETS=data/experience/w5_experience_assets_a5_batch3_27b.jsonl \
EXPERIENCE_TOP_K=3 \
bash scripts/run_w5_rsi_candidate.sh
```

## Optional external teacher B2/B3

External teachers such as DeepSeek are not needed for B1 and are not yet wired
into propose_experience_assets.py. If B2/B3 is enabled later:

- only privacy-scanned, de-identified failure cards and de-identified memory may
  be sent to the external teacher;
- raw repository source, file paths, repository ids, ticket ids, raw evidence,
  unseen-dev rows and heldout rows must never be sent;
- the external teacher only proposes assets; the local 27B model still audits
  repositories;
- B2 is iterative external-teacher evolution and B3 is one-shot external-teacher
  asset generation; both must be compared against B1 and A5;
- all proposed assets must pass schema, Ring 0, forbidden-field and privacy checks.

## Seen-repo LORO and two-stage retrieval

The 9 seen-repo folds are under `data/rsi_batches/loro/`; each fold's
`train_failure_cards.jsonl` excludes that fold's held-out seen repo.  To run the
LORO v1 baseline (already completed; preserved for reproducibility):

```bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v3_two_stage.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
bash scripts/run_rsi_loro_all.sh
```

Evaluate the resulting held-out seen-repo trials:

```bash
python scripts/evaluate_rsi_loro.py \
  --labels ../../data-module/annotations/pilot/w5_v3/adjudicated_real_w5_v3.jsonl \
  --out-json ../results/w5_rsi_loro_eval.json \
  --out-md ../results/w5_rsi_loro_eval.md
```

The script writes per-fold candidates under `data/experience/loro/<fold>/` and
trial results under `results/m4_w5_rsi_loro_27b/<fold>/`.  LORO must not use
`unseen_eval` or W4-heldout.  Deterministic bootstrap candidates in
`data/experience/loro_deterministic/` are preflight artifacts only and are not
promoted as kept assets.

LORO v2 was run after the S0 v4 / proposer scaffold fixes into separate
directories and is already complete (negative: 0 gain / 0 loss; headroom 1/20
retrieved, 0 executed). Reproduce only if explicitly auditing the frozen
protocol; do not overwrite v1:

```bash
FORCE_PROPOSER=1 \
OUT_ROOT=data/experience/loro_v2 \
RUN_BASE=m4_w5_rsi_loro_v2_27b \
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v3_two_stage.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
bash scripts/run_rsi_loro_all.sh
```

Evaluate v2 separately:

```bash
python scripts/evaluate_rsi_loro.py \
  --candidates-root data/experience/loro_v2 \
  --results-root ../results/m4_w5_rsi_loro_v2_27b \
  --labels ../../data-module/annotations/pilot/w5_v3/adjudicated_real_w5_v3.jsonl \
  --out-json ../results/w5_rsi_loro_v2_eval.json \
  --out-md ../results/w5_rsi_loro_v2_eval.md
```

Do not tune thresholds or run another LORO v3 alpha-tuning pass on the same
folds. The evidence indicates candidate generation and single-repo training
signal sparsity, not retrieval breadth. Next priority: B2 external-teacher
distillation on de-identified failure cards (local 27B audits), or expand seen
data so the same failure pattern occurs in at least two repositories. Evaluate
structural + semantic/embedding recall only after relevant candidates exist,
while keeping verifier/evidence gates strict.

## Fixed unseen-dev learning curve

Unseen-dev is only measured after a candidate/library is frozen. Prepare its
ticket list on the server with:

~~~bash
python scripts/prepare_rsi_batches.py --include-unseen-eval
~~~

Run each frozen stage with scripts/run_w5_rsi_candidate.sh and two fixed seeds
(SEEDS=11,22 REPS=2), then write an evaluation manifest whose evaluation_set is
unseen_eval and evaluate it with scripts/evaluate_rsi_learning_curve.py.
Do not use unseen-dev results to select or revise assets.

The frozen manifest for the current library is
`data/experience/w5_rsi_unseen_eval_manifest_crypto_fix_v3.json` (A0,
A5_batch1, A5_batch2 reused from A5_batch1, A5_batch3). After the three runs
complete, evaluate with:

```bash
python scripts/evaluate_rsi_learning_curve.py \
  --evaluation-manifest data/experience/w5_rsi_unseen_eval_manifest_crypto_fix_v3.json \
  --labels ../../data-module/annotations/pilot/w5_v3/adjudicated_real_w5_v3.jsonl \
  --out-json ../results/w5_rsi_unseen_eval_learning_curve_crypto_fix_v3.json \
  --out-md ../results/w5_rsi_unseen_eval_learning_curve_crypto_fix_v3.md
```

Completed result: **negative / flat curve**. All four stages scored resolved
78, BS .8456, joint 77, under 31, over 1, L4 FP 0; A5_batch1 and A5_batch3 had
0/154 asset retrievals. All acquisition/trend/repo-direction gates failed;
safety and privacy gates passed. Do not rerun the current library on unseen-dev
and do not tune triggers from unseen-dev per-ticket outputs. Return to seen
batch1-3 leave-one-repo-out validation and broadened candidate retrieval first.

The final W4-heldout 152 run is allowed only after the unseen-dev learning curve
passes all preregistered gates and a new heldout protocol is frozen.

## Seen expansion A0 (2026-12-23)

The original 240 A0 in `results/m4_w5_rsi_27b_a0_seen_expansion240/` is
historical: the legacy schema did not support `PBKDF2`, `HKDF`, `scrypt`,
`bcrypt`, `Argon2`, or `Hybrid`, affecting 32 tickets and causing 19
schema-induced under-resolutions.

The `expansion-v1` rerun in
`results/m4_w5_rsi_27b_a0_seen_expansion240_expv1/` completed with both seeds
identical: resolved 69, BS .7438, joint 39, under 31, over 20, usage .9855,
L4 FP 0. It is diagnostic rather than the final LORO baseline because a
post-return audit found and fixed an empty-seed bug for literal algorithm
values (PQC/EC/AES normalization is now included).

The unified 386-ticket batch completed in
`results/m4_w5_rsi_27b_a0_seen_expansion386_expv1/`: resolved 159, BS .8053,
joint 131, under 54, over 21, usage 1.0000, L4 FP 0; both seeds are identical.
The 19 repo-level folds are in `data/rsi_batches/loro_seen_expansion_v1/`.

Combined engineering rerun (completed 2026-12-25):
`results/m4_w5_rsi_27b_a0_seen_expansion386_pqc_name_v1/` uses
`u2_2_pqc_name_fix_v1_expansion_v1.json` (`w5-pqc-name-fix-v1` inherits
`w5-crypto-fix-v3.1` Python EC curve binding plus strict PQC/Hybrid name
rules). Both seeds (11,22) are byte-identical, 0 errors, 0 invalid JSON lines,
and all rows have `rules_version=w5-pqc-name-fix-v1`. Result: resolved
159→161, joint 131→133, BS .8053→.8105, crypto .8239→.8323, usage
1.0000→.9938, under 54→52, over 21 unchanged, L4 FP 0. This is the adopted
current 386-pool A0 engineering baseline; gains (`T-2027-100012` v3.1 EC and
`T-2027-200002` PQC name) are engineering fixes and never RSI gains. The old
`m4_w5_rsi_27b_a0_seen_expansion386_expv1/` and old LORO folds remain frozen;
rebuild versioned failure cards/folds from this baseline before a new LORO/B2
round. Validate any interrupted run with
`python scripts/validate_run_artifacts.py ../results/<run-dir> --config ... --tickets ... --reps 2 --seeds 11,22`.

Seen expansion v2 merge (2026-12-26, local prep, pending A0): the frozen
`exp_targeted_01` batch (80 tickets, 11 repos, including 4 new pinned repos) is
merged into the versioned v2 pool at
`data-module/expansion/seen_expansion_pool_v2/seen_expansion_pool_v2.jsonl` (workspace root)
(466 tickets / 23 repos; audit report
`docs/analysis/seen-expansion-pool-v2-audit.md` (workspace root)). Versioned artifacts:

- combined projections: `seen_expansion_466_tickets.jsonl` / `seen_expansion_466_labels.jsonl`
  under `data-module/expansion/seen_expansion_pool_v2/` (workspace root);
- server ticket batch: `data/rsi_batches/seen_expansion_466.jsonl` and
  `seen_expansion_466.manifest.json` (the 386-ticket subset is byte-identical
  to `seen_expansion_386.jsonl`);
- pinned registry for all 23 repos: `data/repos_seen_expansion_23_v2.yaml`;
- A0 wrapper: `scripts/run_seen_expansion_v2_a0.sh` (same frozen config
  `u2_2_pqc_name_fix_v1_expansion_v1.json`, 27B, `think=false`, seeds 11,22).

Versioned failure cards and 23-repo LORO folds (`loro_seen_expansion_pqc_name_v2`)
require the 466-ticket A0 results first; after results return run the commands in
`docs/plans/W5-SeenExpansion-466-Runbook.md` (workspace root). Historical v1 pool, 386
results, and v1 folds remain untouched.

The 19-repo 27B LORO v1 completed in
`results/m4_w5_rsi_loro_seen_expansion_v1_27b/` and is a **negative result**:
97 candidates, 76 retrieved/injected, 9 route executions, under-resolution
retrieval 3/54 and route 0. Asset-attributable joint gain/loss is 0/0. The raw
pooled joint 131→132 / BS .8053→.8104 came from untouched-ticket run-to-run
drift (3 raw gains, 2 raw losses, 23 untouched outcomes changed).

`scripts/evaluate_rsi_loro.py` is now v2 and separates asset-attributable metrics
from untouched drift; do not report raw pooled deltas as RSI gains. LORO v2
protocol fixes are now implemented:

- `run_rsi_loro_all.sh` runs an adjacent no-asset A0 control per fold under
  `$RUN_BASE/$fold_id/a0_control/` (default `RUN_BASELINE_CONTROL=1`);
- the evaluator auto-prefers that control and requires `paired_session_control`;
- `propose_experience_assets.py --coverage-aware` rotates failure clusters by
  target family, exposes `target_family_coverage` in the prompt, and selects a
  diverse portfolio; the LORO runner defaults to `COVERAGE_AWARE=1` and
  `MAX_ASSETS=12`.

Run LORO v2 without overwriting v1:

```bash
CONFIG=data/w5_candidate_configs/u2_2_crypto_fix_v3_two_stage_expansion_v1.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
FOLDS_DIR=data/rsi_batches/loro_seen_expansion_v1 \
OUT_ROOT=data/experience/loro_seen_expansion_v2 \
RUN_BASE=m4_w5_rsi_loro_seen_expansion_v2_27b \
THROUGH_BATCH=none RUN_BASELINE_CONTROL=1 COVERAGE_AWARE=1 MAX_ASSETS=12 \
REPS=2 SEEDS=11,22 bash scripts/run_rsi_loro_all.sh
```

LORO v2 completed in `results/m4_w5_rsi_loro_seen_expansion_v2_27b/` and is a
**negative result**: 19/19 same-session controls, untouched drift 0, 172
retrieved / 162 injected / 51 route executions, under-resolution retrieval 9/53
and target-family retrieval 2/53. Label-aware `correct_gain/correct_loss = 0/4`;
pooled BS .8104→.8027, over 20→23, crypto .8365→.8210. Do not rerun only with
more alpha/assets on these folds; first fix target-family candidate coverage and
trigger/gap alignment, then add true stochasticity for statistical testing,
then use the failure-family matrix to choose B2 teacher distillation or targeted
expansion.

## B2 external-teacher interface and LORO diagnostics

The offline B2 interface is implemented but no hosted API call is made by the
test suite:

```bash
python scripts/propose_experience_assets.py \
  --cards <de-identified-cards.jsonl> \
  --mode deepseek \
  --model deepseek-v4-pro \
  --think true \
  --num-ctx 32768 \
  --max-tokens 4096 \
  --max-assets 12 \
  --coverage-aware \
  --out <candidates.jsonl> \
  --rejected-out <rejected.jsonl> \
  --summary <summary.json>
```

DeepSeek mode refuses cards that fail `privacy_scan_failure_cards()` before
constructing a client, sends a minimized card projection, omits memory, and
still applies the same evidence-policy and grounding checks. The API key is
read from `DEEPSEEK_API_KEY` and is never written to summaries.

For post-run LORO analysis use:

```bash
python scripts/diagnose_rsi_loro.py \
  --folds-dir data/rsi_batches/loro_seen_expansion_v1 \
  --candidates-root data/experience/loro_seen_expansion_v2 \
  --results-root ../results/m4_w5_rsi_loro_seen_expansion_v2_27b \
  --tickets ../../data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_tickets.jsonl \
  --labels ../../data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_labels.jsonl \
  --out-json ../results/w5_rsi_loro_seen_expansion_v2_diagnostics.json \
  --out-md ../results/w5_rsi_loro_seen_expansion_v2_diagnostics.md
```

It reports per-fold same-session control completeness, asset-triggered counts,
target-family availability/recall, route execution rates, asset-attributable
label-aware correct gain/loss (plus legacy joint diagnostics), and untouched
outcome drift.

## Statistical protocol upgrade (2026-12-25, evaluator v4)

The legacy `SEEDS=11,22` / `temperature=0.0` protocol produced byte-identical
repeats, so `all_repeats_identical` only measured deterministic execution, not
statistical power. Evaluator v4 (`scripts/evaluate_rsi_loro.py`, report version
`w5-rsi-loro-eval-v4`) keeps deterministic identity gates for temperature=0
runs and switches to paired stochastic gates when temperature>0:

- requires >=3 independent seeds, same seed list in control and trial;
- requires `stat_protocol.json` + `stat_schedule.jsonl` proving back-to-back
  paired control/trial runs with alternating order;
- replaces `all_repeats_identical` / `untouched_tickets_unchanged` with
  `statistical_protocol_valid`, `stochastic_temperature_positive`,
  `independent_seeds`, `min_reps`, `paired_seed_controls`,
  `interleaved_control_trial`, and `untouched_not_materially_worse`;
- reports per-seed paired statistics and bootstrap 95% CI over seed resamples.

Temperature plumbing is implemented in `m2agent/s0_cli.py` (`--temperature`),
`scripts/run_s0_smoke.sh` (`TEMPERATURE`), and all candidate runners; `meta.txt`
and `summary.json` record temperature and seed. `scripts/validate_run_artifacts.py`
accepts `--stochastic` to validate completeness/metadata without requiring
row-identical repeats.

The versioned new-baseline folds are tracked at
`data/rsi_batches/loro_seen_expansion_pqc_name_v1/` (19 folds built from the
adopted `m4_w5_rsi_27b_a0_seen_expansion386_pqc_name_v1` baseline; old v3-derived
folds remain untouched). The runner has two phases: it first proposes/checks all
fold candidate stores and aborts before GPU trials if any fold is empty, then
runs interleaved pairs. Completed folds get `fold_complete.json` markers so an
interrupted run resumes with `RESUME=1` without mixing candidate stores.

One-command server run (3-seed first pass, validation included):

```bash
bash scripts/run_server_rsi_stat_v1.sh
```

Equivalent explicit form (all variables are overridable):

```bash
CONFIG=data/w5_candidate_configs/u2_2_pqc_name_fix_v1_expansion_v1.json \
MODEL=modelscope.cn/AtomicChat/Qwen3.6-27B-UDT-MTP-GGUF:latest \
FOLDS_DIR=data/rsi_batches/loro_seen_expansion_pqc_name_v1 \
OUT_ROOT=data/experience/loro_stat_v1 \
RESULTS_ROOT=../results \
RUN_BASE=m4_w5_rsi_stat_protocol_27b_v1 \
THROUGH_BATCH=none COVERAGE_AWARE=1 MAX_ASSETS=12 \
SEEDS=101,102,103 TEMPERATURE=0.3 RESUME=1 \
bash scripts/run_rsi_stat_protocol.sh
```

After results return (labels are local), evaluate with evaluator v4:

```bash
python scripts/evaluate_rsi_loro.py \
  --folds-dir data/rsi_batches/loro_seen_expansion_pqc_name_v1 \
  --candidates-root data/experience/loro_stat_v1 \
  --results-root ../results/m4_w5_rsi_stat_protocol_27b_v1 \
  --tickets ../../data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_tickets.jsonl \
  --labels ../../data-module/expansion/seen_expansion_pool_v1/seen_expansion_386_labels.jsonl \
  --out-json ../results/w5_rsi_stat_protocol_27b_v1_eval.json \
  --out-md ../results/w5_rsi_stat_protocol_27b_v1_eval.md
```

Do not reuse old v3-derived folds for this run. Start with 3 seeds; expand to 5
seeds only after reviewing the 3-seed result and only if the candidate libraries
show directional/exercisable effects. See
`docs/analysis/statistical-protocol-v4-2026-12-25.md`.

### 3-seed stochastic LORO v1 result (2026-12-26, negative)

The 3-seed run completed all 19 folds and passed every stochastic protocol,
pairing, safety, privacy, and drift gate, but failed the effectiveness gates
(`crypto_non_decrease`, `final_beats_baseline_bs`, `multi_ticket_gain`,
`no_joint_loss`, `positive_repo_directions`). Pooled control→trial:
resolved 160.67→160.33, joint 136→135, BS .8113→.8122, crypto .8527→.8482,
usage .9917→.9938, under 52→52, over 20.67→20.33, L4 FP 0. Only 3 tickets
changed outcomes (T-200061 +1 over-resolution correction; T-100018 net -1 from
PBKDF2 checklist perturbation; T-200006 -2 from an unrelated Python HKDF hint
leaking onto Java ChaCha20 via a generic anchor token). 122/386 tickets were
retrieved, 231 injected events and 88 route events occurred, but only 9/52
under-resolution tickets were retrieved and 0/52 closed. Do not rerun these
folds for alpha or seed tuning; fix trigger/retrieval precision and flagged
route checklist injection first. Results:
`deploy/results/w5_rsi_stat_protocol_27b_v1_eval.{json,md}`; analysis:
`docs/analysis/seen-expansion-loro-stat-v1-results.md`.


## Zero-GPU retrieval/checklist fixes and B2 round 2 prereg (2026-12-26)

- `is_valid_call_family()` now rejects malformed code-like call_family values in
  asset validation and clears them from ticket features.
- Two-stage primitive aliases cover HKDF/PBKDF2/Argon2/ChaCha20/SHA-224/
  ConcatKDF/bcrypt/scrypt; generic vocabulary tokens cannot anchor a match alone.
- Flagged tool_routes (`allow_pre_abstain`/`allow_pre_resolution`) are rendered
  into the S0 system checklist only when `when_gap` intersects the ticket's
  missing fields. Programmatic hooks are unchanged; no-asset prompts remain
  byte-identical.
- Offline audit artifacts:
  `../../../../data-module/expansion/seen_expansion_pool_v1/pre_abstain_asset_audit.json`
  and `zero_gpu_experience_fixes_preflight.json`.
- B2 round-2 prereg is frozen at
  `../../../../docs/plans/W5-B2-Teacher-Round2-Prereg-v1.md`. It keeps the same
  23 cards and same transport (`--think false --num-ctx 32768 --max-tokens 16384`,
  `DEEPSEEK_TIMEOUT=600`), with actionability constraints as the sole new
  variable. The prerequisite round-2 run was later executed once (see the result
section below); no GPU run has been made.


### B2 round-2 offline result (2026-12-26)

Ran once under `docs/plans/W5-B2-Teacher-Round2-Prereg-v1.md` with the same 23
cards/transport (2 model calls, privacy 23 cards / 612 strings / 0 violations,
memory omitted). Four new candidates were accepted and four rejected (unsafe/
empty evidence guidance, map_hash_to_key_size). All four passed schema,
evidence-policy, privacy, and shape gates, but `floor_met=false`: only the
ECDSA route `exp_d7c9545192e8` was route-actionable on frozen 386 (excluded
family, already covered by a kept asset); ML-KEM `exp_12bdb1ad4c68` is inert
because S0 pre-resolution accepts only primitive/mode/curve/key_size, not usage;
MD5/SHA-512 evidence hints render on 7/10 tickets but do not satisfy the prereg
section 5.6 route-actionability definition, and `exp_fd52bd63b525` has a strict
cross-primitive precision flag. Per prereg, pause the B2 external-teacher lane
and move to P1 targeted data expansion. Evaluation:
`../../../results/w5_b2_round2_local_eval.json`; analysis:
`../../../../docs/analysis/b2-teacher-round2-results-2026-12-26.md`.

## Seen-expansion v2 v5 freeze, non-under audit, fold04 gap, and GPU stochastic LORO prereg (2026-12-27)

The deterministic v5 23-fold store is frozen at
`data/experience/loro_seen_expansion_pqc_name_v2_deterministic_v5/` together with
the baseline config `data/w5_candidate_configs/u2_2_pqc_name_fix_v1_expansion_v1.json`
and `two_stage_tool_route_exact_language_v1` under
`data/experience/loro_seen_expansion_pqc_name_v2_deterministic_v5/freeze_manifest.json`
(version `w5-rsi-v5-freeze-v1`, 23 folds, 630 rows / 31 unique assets: 262
evidence_hint + 368 tool_route; sha256
`4766408480e92522d967fe78ad1d25781cc27dcf7db023e8b28144880c3fbf1d`). The manifest
pins all candidate/fold/config/runtime/baseline hashes and the no-asset prompt
hashes (`expansion-v1` system `7d56be34...`, legacy `c5869c30...`, no-asset
messages `b317dc7a...`). Preconditions are checked by
`scripts/verify_v5_freeze.py`; no-asset prompt byte identity is also covered by
`tests/test_expansion_schema.py::test_build_messages_no_asset_prompt_is_byte_identical`
(passed). Do not change candidates, alpha, retrieval policy, runtime top-k,
temperature, seeds, config, or S0 hooks for this run.

The 15 same-language non-under fallback events are frozen in
`data/experience/loro_seen_expansion_pqc_name_v2_deterministic_v5/non_under_fallback_audit.json`
(15 tickets / 8 folds / 6 action assets; phases fallback 13 + pre_abstain 2;
checklist rendered 14/15; all label `Insufficient`, baseline correct abstain,
zero correct-gain upside). The audit fixes allowed exact tuples, forbids any
other non-under event, cross-language route, new resolution, correct loss, or
checklist drift, and budgets at most 1 event/ticket/seed, 15/seed, 45 total
across 3 seeds. Runtime enforcement is `scripts/audit_v5_non_under_fallback.py`
(`w5-rsi-v5-non-under-audit-v1`; gates `allowlisted_non_under_events_only`,
`non_under_event_budget_valid`, `cross_language_routes_zero`,
`non_under_outcome_guard`, `checklist_matches_preflight`,
`all_folds_reps_present`).

Fold 04 (`exp_argon2_cffi`) has zero Python Argon2 training failure cards and
zero same-language Python Argon2 candidates; the two Python Argon2 cards in the
pool come from the held-out repo and are correctly excluded from fold04
training. This is recorded as `OPEN_COVERAGE_GAP` in
`../../../../data-module/expansion/seen_expansion_pool_v2/fold04_argon2_coverage_gap.json`;
no repo-specific trigger and no cross-language route was added. Resolution is
P1 targeted data expansion plus future candidate regeneration/preflight.

Evaluator v5 (`scripts/evaluate_rsi_loro.py`, report version
`w5-rsi-loro-eval-v5`) adds asset-attributable under-resolution closure
(`--min-under-closed`, default 2, plus majority-seed support; mean per-seed
closure count) and keeps the stochastic paired-protocol, label-aware
correct gain/loss, BS, crypto/usage non-decrease, over guard, L4 FP=0, and
untouched-tolerance gates. The one-command server launcher for the
pre-registered run is `scripts/run_server_rsi_stat_v2.sh` (23 folds, seeds
101/102/103, temperature 0.3, interleaved paired same-session control/trial,
runtime top-k=3, `FORCE_PROPOSER=0`, freeze verification + stochastic validation;
outputs `../results/m4_w5_rsi_stat_protocol_27b_v2`). It has not been run on
GPU yet. The frozen prereg is
`../../../../docs/plans/W5-SeenExpansion-466-GPU-Stochastic-LORO-Prereg-v1.md`
(plus freeze record `...Prereg-v1.freeze.json`). Run once after freeze; if
negative, do not rerun the same folds for alpha/seed tuning; W4-heldout 152
stays sealed, test_v1 disabled, unseen-dev 154 not mined.


### Resume after interruption (2026-12-28)

The pre-registered v5 run `m4_w5_rsi_stat_protocol_27b_v2` was interrupted on
the server after 8/23 folds and 50/138 arms. The fold-level runner restarts a
partial fold from scratch, so use the arm-level resumer instead:

~~~bash
# from deploy/m2-server after git pull and conda activate Q-EvoAudit_env
DRY_RUN=1 bash scripts/resume_server_rsi_stat_v2.sh   # inspect plan, no model call
nohup setsid bash scripts/resume_server_rsi_stat_v2.sh \
  >> ../results/m4_w5_rsi_stat_protocol_27b_v2/resume_driver.log 2>&1 < /dev/null &
echo $! > ../results/m4_w5_rsi_stat_protocol_27b_v2/resume.pid
~~~

It verifies the frozen manifest, skips complete folds, preserves complete arms
inside an interrupted fold, quarantines an incomplete arm under
`../results/m4_w5_rsi_stat_protocol_27b_v2/_interrupted_partial/`, reruns only
missing arms, appends schedule events in frozen order, marks the fold complete,
and runs stochastic validation for all folds. Do not rerun completed arms or
change candidates/config/seed/temperature/alpha.
