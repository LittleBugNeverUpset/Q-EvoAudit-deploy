# Seen-repo leave-one-repo-out (LORO) transfer

> Evaluator version: **w5-rsi-loro-eval-v5** (stochastic, temperature=0.3, reps=3)
> Passed all criteria: **False**
> Same-session A0 controls: 23/23
> Asset-attributable correct gains/losses: 0.5507/0.087; asset-positive repos: 1
> Pooled BS delta across seeds: mean 0.0253 (95% bootstrap CI [0.0204, 0.0311], positive seeds 3/3)
> Legacy pooled joint-metric gains/losses (diagnostic): 0.5652/0.029; raw-positive repos: 2
> Untouched outcome changes: 0 (mean correct-rate delta 0.0)
> Retrieved/injected/route executions: 9.2609/7.5652/2.2609
> Under-resolution targeted retrieved/injected/route executions: 1.2899/1.0725/0.8841 of 2.7391
> Asset-attributable under-resolution closures: 0.5507/2.7391 (positive seeds 3/3, min 2)

| fold / heldout repo | tickets | touched | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | asset under closed | asset correct g/l | asset legacy joint g/l | untouched drift | asset positive |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| fold_01_exp_apache_commons_codec | 48 | 13 | 13 | 12 | 0 | 0.7868 | 0.7868 | 6.0 | 6.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_02_exp_apache_commons_crypto | 2 | 0 | 0 | 0 | 0 | 0.5 | 0.5 | 0.0 | 0.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_03_exp_apache_shiro | 28 | 12 | 12 | 8 | 0.6667 | 0.7936 | 0.7936 | 5.0 | 5.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_04_exp_argon2_cffi | 9 | 0 | 0 | 0 | 0 | 0.75 | 0.75 | 2.0 | 2.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_05_exp_aws_encryption_sdk_java | 18 | 8 | 8 | 8 | 3 | 0.5536 | 0.5536 | 2.0 | 2.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_06_exp_aws_encryption_sdk_python | 24 | 7 | 7 | 7 | 0 | 0.5833 | 0.5833 | 1.0 | 1.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_07_exp_bc_java | 25 | 17 | 17 | 15 | 6.6667 | 0.4222 | 0.4 | 8.3333 | 8.6667 | 0 | 0/0.6667 | 0.3333/0 | 0 | False |
| fold_08_exp_django | 26 | 9 | 9 | 3 | 1 | 0.5208 | 0.5208 | 12.0 | 12.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_09_exp_keycloak | 28 | 14 | 14 | 10 | 5 | 0.6625 | 0.6625 | 3.0 | 3.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_10_exp_netty | 12 | 3 | 3 | 3 | 1 | 0.6296 | 0.6296 | 1.0 | 1.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_11_exp_pyca_bcrypt | 3 | 0 | 0 | 0 | 0 | 0.5 | 0.5 | 1.0 | 1.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_12_exp_pyca_cryptography | 32 | 10 | 10 | 8 | 2 | 0.8915 | 0.8796 | 11.6667 | 11.6667 | 0 | 0/0.3333 | 0/0 | 0 | False |
| fold_13_exp_tink_java | 29 | 21 | 21 | 10 | 9 | 0.8824 | 0.8824 | 11.6667 | 11.6667 | 0 | 0/0 | 0/0 | 0 | False |
| fold_14_exp_tink_py | 36 | 0 | 0 | 0 | 0 | 0.7278 | 0.7278 | 2.0 | 2.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_15_seed_pyjwt | 31 | 31 | 31 | 30 | 1 | 1.0 | 1.0 | 30.0 | 30.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_16_seed_python_ecdsa | 30 | 17 | 17 | 10 | 1 | 0.9615 | 0.9615 | 24.0 | 24.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_17_seed_python_rsa | 11 | 0 | 0 | 0 | 0 | 1.0 | 1.0 | 8.0 | 8.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_18_unseen_javacard_fido2 | 13 | 10 | 10 | 10 | 2 | 0.8125 | 0.8125 | 5.0 | 5.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_19_unseen_jeap_crypto | 9 | 1 | 1 | 1 | 1 | 0.9 | 0.9 | 4.0 | 4.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_20_unseen_jwskate | 19 | 10 | 10 | 10 | 3.3333 | 0.9286 | 0.9286 | 12.0 | 12.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_21_unseen_kafka_e2ee | 4 | 2 | 2 | 2 | 2 | 0.5 | 0.5 | 0.0 | 0.0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_22_unseen_python_jose | 25 | 25 | 25 | 24 | 13.3333 | 0.6833 | 0.9667 | 7.3333 | 19.3333 | 12.6667 | 12.6667/1.0 | 12.6667/0.6667 | 0 | True |
| fold_23_unseen_spring_ruoyi | 4 | 3 | 3 | 3 | 0 | 0.6667 | 0.6667 | 0.0 | 0.0 | 0 | 0/0 | 0/0 | 0 | False |

## Gates

- `completed_all_folds`: **True**
- `paired_session_control`: **True**
- `positive_repo_directions`: **False**
- `multi_ticket_gain`: **False**
- `no_joint_loss`: **False**
- `final_beats_baseline_bs`: **True**
- `under_resolution_closure`: **False**
- `l4_fp_zero`: **True**
- `over_non_increase`: **False**
- `crypto_non_decrease`: **True**
- `usage_non_decrease`: **False**
- `asset_privacy_valid`: **True**
- `no_fold_material_regression`: **False**
- `statistical_protocol_valid`: **True**
- `stochastic_temperature_positive`: **True**
- `independent_seeds`: **True**
- `min_reps`: **True**
- `paired_seed_controls`: **True**
- `interleaved_control_trial`: **True**
- `untouched_not_materially_worse`: **True**

Failed gates: multi_ticket_gain, no_fold_material_regression, no_joint_loss, over_non_increase, positive_repo_directions, under_resolution_closure, usage_non_decrease
