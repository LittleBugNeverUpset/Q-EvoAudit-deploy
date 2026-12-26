# Seen-repo leave-one-repo-out (LORO) transfer

> Evaluator version: **w5-rsi-loro-eval-v4** (stochastic, temperature=0.3, reps=3)
> Passed all criteria: **False**
> Same-session A0 controls: 19/19
> Asset-attributable correct gains/losses: 0.0351/0.0702; asset-positive repos: 0
> Pooled BS delta across seeds: mean 0.0009 (95% bootstrap CI [0.0, 0.0026], positive seeds 1/3)
> Legacy pooled joint-metric gains/losses (diagnostic): 0.0175/0.0702; raw-positive repos: 1
> Untouched outcome changes: 0 (mean correct-rate delta 0.0)
> Retrieved/injected/route executions: 6.4211/3.0526/1.5439
> Under-resolution targeted retrieved/injected/route executions: 0.4737/0.4737/0.3684 of 2.7368

| fold / heldout repo | tickets | touched | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | asset correct g/l | asset legacy joint g/l | untouched drift | asset positive |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| fold_01_exp_apache_commons_codec | 44 | 12 | 12 | 12 | 0 | 0.6535 | 0.6535 | 2.0 | 2.0 | 0/0 | 0/0 | 0 | False |
| fold_02_exp_apache_shiro | 26 | 4 | 4 | 4 | 0.3333 | 0.787 | 0.787 | 5.0 | 5.0 | 0/0 | 0/0 | 0 | False |
| fold_03_exp_aws_encryption_sdk_java | 16 | 9 | 9 | 8 | 4 | 0.5417 | 0.5417 | 2.0 | 2.0 | 0/0 | 0/0 | 0 | False |
| fold_04_exp_aws_encryption_sdk_python | 24 | 8 | 8 | 8 | 3 | 0.5833 | 0.5833 | 1.0 | 1.0 | 0/0 | 0/0 | 0 | False |
| fold_05_exp_bc_java | 16 | 7 | 7 | 7 | 6 | 0.5 | 0.5167 | 6.3333 | 6.3333 | 0.3333/0 | 0/0 | 0 | False |
| fold_06_exp_django | 24 | 0 | 0 | 0 | 0 | 0.5 | 0.5 | 10.0 | 10.0 | 0/0 | 0/0 | 0 | False |
| fold_07_exp_netty | 12 | 0 | 0 | 0 | 0 | 0.6296 | 0.6296 | 1.0 | 1.0 | 0/0 | 0/0 | 0 | False |
| fold_08_exp_pyca_cryptography | 26 | 9 | 9 | 5 | 4 | 0.8584 | 0.8584 | 9.6667 | 9.3333 | 0.3333/0.6667 | 0.3333/0.6667 | 0 | False |
| fold_09_exp_tink_java | 16 | 3 | 3 | 1 | 2 | 0.9 | 0.9 | 6.6667 | 6.0 | 0/0.6667 | 0/0.6667 | 0 | False |
| fold_10_exp_tink_py | 36 | 7 | 7 | 0 | 0 | 0.7278 | 0.7278 | 2.0 | 2.0 | 0/0 | 0/0 | 0 | False |
| fold_11_seed_pyjwt | 31 | 28 | 28 | 0 | 0 | 1.0 | 1.0 | 30.0 | 30.0 | 0/0 | 0/0 | 0 | False |
| fold_12_seed_python_ecdsa | 30 | 1 | 1 | 1 | 0 | 0.9615 | 0.9615 | 24.0 | 24.0 | 0/0 | 0/0 | 0 | False |
| fold_13_seed_python_rsa | 11 | 11 | 11 | 0 | 3 | 1.0 | 1.0 | 8.0 | 8.0 | 0/0 | 0/0 | 0 | False |
| fold_14_unseen_javacard_fido2 | 13 | 0 | 0 | 0 | 0 | 0.8125 | 0.8125 | 5.0 | 5.0 | 0/0 | 0/0 | 0 | False |
| fold_15_unseen_jeap_crypto | 9 | 7 | 7 | 3 | 2 | 0.9 | 0.9 | 4.0 | 4.0 | 0/0 | 0/0 | 0 | False |
| fold_16_unseen_jwskate | 19 | 7 | 7 | 0 | 1 | 0.9286 | 0.9286 | 12.0 | 12.0 | 0/0 | 0/0 | 0 | False |
| fold_17_unseen_kafka_e2ee | 4 | 4 | 4 | 4 | 4 | 0.5 | 0.5 | 0.0 | 0.0 | 0/0 | 0/0 | 0 | False |
| fold_18_unseen_python_jose | 25 | 4 | 4 | 4 | 0 | 0.6833 | 0.6833 | 7.3333 | 7.3333 | 0/0 | 0/0 | 0 | False |
| fold_19_unseen_spring_ruoyi | 4 | 1 | 1 | 1 | 0 | 0.6667 | 0.6667 | 0.0 | 0.0 | 0/0 | 0/0 | 0 | False |

## Gates

- `completed_all_folds`: **True**
- `paired_session_control`: **True**
- `positive_repo_directions`: **False**
- `multi_ticket_gain`: **False**
- `no_joint_loss`: **False**
- `final_beats_baseline_bs`: **False**
- `l4_fp_zero`: **True**
- `over_non_increase`: **True**
- `crypto_non_decrease`: **False**
- `usage_non_decrease`: **True**
- `asset_privacy_valid`: **True**
- `no_fold_material_regression`: **True**
- `statistical_protocol_valid`: **True**
- `stochastic_temperature_positive`: **True**
- `independent_seeds`: **True**
- `min_reps`: **True**
- `paired_seed_controls`: **True**
- `interleaved_control_trial`: **True**
- `untouched_not_materially_worse`: **True**

Failed gates: crypto_non_decrease, final_beats_baseline_bs, multi_ticket_gain, no_joint_loss, positive_repo_directions
