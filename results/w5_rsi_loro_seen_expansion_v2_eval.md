# Seen-repo leave-one-repo-out (LORO) transfer

> Passed all criteria: **False**
> Same-session A0 controls: 19/19
> Asset-attributable correct gains/losses: 0/4; asset-positive repos: 0
> Legacy pooled joint-metric gains/losses (diagnostic): 1/1; raw-positive repos: 1
> Untouched outcome changes: 0
> Retrieved/injected/route executions: 172/162/51
> Under-resolution targeted retrieved/injected/route executions: 9/9/2 of 53

| fold / heldout repo | tickets | touched | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | asset correct g/l | asset legacy joint g/l | untouched drift | asset positive |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| fold_01_exp_apache_commons_codec | 44 | 1 | 1 | 0 | 0 | 0.6535 | 0.6535 | 2 | 2 | 0/0 | 0/0 | 0 | False |
| fold_02_exp_apache_shiro | 26 | 4 | 4 | 4 | 2 | 0.7782 | 0.7782 | 5 | 5 | 0/0 | 0/0 | 0 | False |
| fold_03_exp_aws_encryption_sdk_java | 16 | 8 | 8 | 8 | 2 | 0.5417 | 0.5417 | 2 | 2 | 0/0 | 0/0 | 0 | False |
| fold_04_exp_aws_encryption_sdk_python | 24 | 5 | 5 | 5 | 5 | 0.5833 | 0.5833 | 1 | 1 | 0/0 | 0/0 | 0 | False |
| fold_05_exp_bc_java | 16 | 9 | 9 | 3 | 5 | 0.55 | 0.5 | 6 | 7 | 0/1 | 1/0 | 0 | False |
| fold_06_exp_django | 24 | 5 | 5 | 5 | 0 | 0.5 | 0.5 | 9 | 9 | 0/0 | 0/0 | 0 | False |
| fold_07_exp_netty | 12 | 1 | 1 | 0 | 1 | 0.6111 | 0.6111 | 1 | 1 | 0/0 | 0/0 | 0 | False |
| fold_08_exp_pyca_cryptography | 26 | 12 | 12 | 12 | 3 | 0.8375 | 0.8375 | 9 | 8 | 0/1 | 0/1 | 0 | False |
| fold_09_exp_tink_java | 16 | 6 | 6 | 6 | 3 | 0.85 | 0.85 | 5 | 5 | 0/0 | 0/0 | 0 | False |
| fold_10_exp_tink_py | 36 | 36 | 36 | 36 | 15 | 0.7333 | 0.7 | 2 | 2 | 0/2 | 0/0 | 0 | False |
| fold_11_seed_pyjwt | 31 | 31 | 31 | 31 | 1 | 1.0 | 1.0 | 30 | 30 | 0/0 | 0/0 | 0 | False |
| fold_12_seed_python_ecdsa | 30 | 13 | 13 | 13 | 1 | 0.9615 | 0.9615 | 24 | 24 | 0/0 | 0/0 | 0 | False |
| fold_13_seed_python_rsa | 11 | 11 | 11 | 11 | 3 | 1.0 | 1.0 | 8 | 8 | 0/0 | 0/0 | 0 | False |
| fold_14_unseen_javacard_fido2 | 13 | 6 | 6 | 6 | 0 | 0.8125 | 0.8125 | 5 | 5 | 0/0 | 0/0 | 0 | False |
| fold_15_unseen_jeap_crypto | 9 | 6 | 6 | 6 | 2 | 0.9 | 0.9 | 4 | 4 | 0/0 | 0/0 | 0 | False |
| fold_16_unseen_jwskate | 19 | 14 | 14 | 14 | 6 | 0.9286 | 0.9286 | 12 | 12 | 0/0 | 0/0 | 0 | False |
| fold_17_unseen_kafka_e2ee | 4 | 2 | 2 | 0 | 0 | 0.5 | 0.5 | 0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_18_unseen_python_jose | 25 | 0 | 0 | 0 | 0 | 0.7 | 0.7 | 8 | 8 | 0/0 | 0/0 | 0 | False |
| fold_19_unseen_spring_ruoyi | 4 | 2 | 2 | 2 | 2 | 0.6667 | 0.6667 | 0 | 0 | 0/0 | 0/0 | 0 | False |

## Asset attribution

- Asset-triggered tickets: 172
- Asset-attributable correct gains/losses: 0/4
- Asset-attributable joint gains/losses: 1/1
- Non-asset correct gains/losses: 0/0
- Non-asset joint gains/losses: 0/0
- Untouched outcome changes: 0
- Asset-positive repos: none
- Raw-positive repos (diagnostic): exp_bc_java
- Raw pooled delta: {"balanced_sufficiency": -0.0077, "coverage": 0.0, "over_resolution": 3.0, "under_resolution": 0.0, "crypto_accuracy": -0.0155, "usage_accuracy": 0.0, "joint_correct_resolved": 0.0, "strict_coverage": 0.0, "tool_calls_mean": 0.161}
- Asset-triggered pooled delta: {"balanced_sufficiency": -0.0181, "coverage": 0.0, "over_resolution": 3.0, "under_resolution": 0.0, "crypto_accuracy": -0.0276, "usage_accuracy": 0.0, "joint_correct_resolved": 0.0, "strict_coverage": 0.0, "tool_calls_mean": 0.361}

## Headroom targeting

| fold / heldout repo | base under | under retrieved | under injected | under route exec |
|---|---:|---:|---:|---:|
| fold_01_exp_apache_commons_codec | 4 | 0 | 0 | 0 |
| fold_02_exp_apache_shiro | 2 | 0 | 0 | 0 |
| fold_03_exp_aws_encryption_sdk_java | 3 | 1 | 1 | 0 |
| fold_04_exp_aws_encryption_sdk_python | 5 | 0 | 0 | 0 |
| fold_05_exp_bc_java | 3 | 1 | 1 | 0 |
| fold_06_exp_django | 6 | 1 | 1 | 0 |
| fold_07_exp_netty | 2 | 0 | 0 | 0 |
| fold_08_exp_pyca_cryptography | 2 | 1 | 1 | 0 |
| fold_09_exp_tink_java | 3 | 0 | 0 | 0 |
| fold_10_exp_tink_py | 3 | 3 | 3 | 1 |
| fold_11_seed_pyjwt | 0 | 0 | 0 | 0 |
| fold_12_seed_python_ecdsa | 2 | 0 | 0 | 0 |
| fold_13_seed_python_rsa | 0 | 0 | 0 | 0 |
| fold_14_unseen_javacard_fido2 | 3 | 1 | 1 | 0 |
| fold_15_unseen_jeap_crypto | 1 | 0 | 0 | 0 |
| fold_16_unseen_jwskate | 0 | 0 | 0 | 0 |
| fold_17_unseen_kafka_e2ee | 0 | 0 | 0 | 0 |
| fold_18_unseen_python_jose | 12 | 0 | 0 | 0 |
| fold_19_unseen_spring_ruoyi | 2 | 1 | 1 | 1 |

## Gates

- `all_repeats_identical`: False
- `asset_privacy_valid`: True
- `completed_all_folds`: True
- `crypto_non_decrease`: False
- `final_beats_baseline_bs`: False
- `l4_fp_zero`: True
- `multi_ticket_gain`: False
- `no_fold_material_regression`: False
- `no_joint_loss`: False
- `over_non_increase`: False
- `paired_session_control`: True
- `positive_repo_directions`: False
- `untouched_tickets_unchanged`: True
- `usage_non_decrease`: True
