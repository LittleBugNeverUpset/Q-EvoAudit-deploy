# Seen-repo leave-one-repo-out (LORO) transfer

> Passed all criteria: **False**
> Asset-attributable joint gains/losses: 0/0; asset-positive repos: 0
> Raw pooled joint gains/losses: 3/2; raw-positive repos: 2
> Untouched outcome changes: 23
> Retrieved/injected/route executions: 76/76/9
> Under-resolution targeted retrieved/injected/route executions: 3/3/0 of 54

| fold / heldout repo | tickets | touched | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | asset gains/losses | raw gains/losses | untouched drift | asset positive |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| fold_01_exp_apache_commons_codec | 44 | 0 | 0 | 0 | 0 | 0.6535 | 0.6535 | 2 | 2 | 0/0 | 0/0 | 1 | False |
| fold_02_exp_apache_shiro | 26 | 4 | 4 | 4 | 0 | 0.7782 | 0.7782 | 5 | 5 | 0/0 | 0/0 | 0 | False |
| fold_03_exp_aws_encryption_sdk_java | 16 | 9 | 9 | 9 | 0 | 0.5417 | 0.5417 | 2 | 2 | 0/0 | 0/0 | 1 | False |
| fold_04_exp_aws_encryption_sdk_python | 24 | 0 | 0 | 0 | 0 | 0.5556 | 0.5833 | 1 | 1 | 0/0 | 0/0 | 6 | False |
| fold_05_exp_bc_java | 16 | 1 | 1 | 1 | 0 | 0.55 | 0.55 | 6 | 6 | 0/0 | 1/1 | 2 | False |
| fold_06_exp_django | 24 | 1 | 1 | 1 | 0 | 0.5 | 0.5 | 9 | 9 | 0/0 | 1/1 | 3 | False |
| fold_07_exp_netty | 12 | 7 | 7 | 7 | 6 | 0.6111 | 0.6111 | 1 | 1 | 0/0 | 0/0 | 0 | False |
| fold_08_exp_pyca_cryptography | 26 | 4 | 4 | 4 | 0 | 0.8375 | 0.8375 | 8 | 8 | 0/0 | 0/0 | 1 | False |
| fold_09_exp_tink_java | 16 | 0 | 0 | 0 | 0 | 0.85 | 0.85 | 5 | 5 | 0/0 | 0/0 | 1 | False |
| fold_10_exp_tink_py | 36 | 0 | 0 | 0 | 0 | 0.7333 | 0.7333 | 2 | 2 | 0/0 | 0/0 | 1 | False |
| fold_11_seed_pyjwt | 31 | 30 | 30 | 30 | 1 | 1.0 | 1.0 | 30 | 30 | 0/0 | 0/0 | 0 | False |
| fold_12_seed_python_ecdsa | 30 | 0 | 0 | 0 | 0 | 0.9615 | 0.9615 | 24 | 24 | 0/0 | 0/0 | 0 | False |
| fold_13_seed_python_rsa | 11 | 0 | 0 | 0 | 0 | 1.0 | 1.0 | 8 | 8 | 0/0 | 0/0 | 0 | False |
| fold_14_unseen_javacard_fido2 | 13 | 6 | 6 | 6 | 0 | 0.8125 | 0.8125 | 5 | 5 | 0/0 | 0/0 | 0 | False |
| fold_15_unseen_jeap_crypto | 9 | 2 | 2 | 2 | 1 | 0.9 | 0.9 | 4 | 4 | 0/0 | 0/0 | 0 | False |
| fold_16_unseen_jwskate | 19 | 1 | 1 | 1 | 0 | 0.9286 | 0.9286 | 12 | 12 | 0/0 | 0/0 | 0 | False |
| fold_17_unseen_kafka_e2ee | 4 | 2 | 2 | 2 | 1 | 0.5 | 0.5 | 0 | 0 | 0/0 | 0/0 | 0 | False |
| fold_18_unseen_python_jose | 25 | 8 | 8 | 8 | 0 | 0.675 | 0.7 | 7 | 8 | 0/0 | 1/0 | 7 | False |
| fold_19_unseen_spring_ruoyi | 4 | 1 | 1 | 1 | 0 | 0.6667 | 0.6667 | 0 | 0 | 0/0 | 0/0 | 0 | False |

## Asset attribution

- Asset-triggered tickets: 76
- Asset-attributable joint gains/losses: 0/0
- Non-asset joint gains/losses: 3/2
- Untouched outcome changes: 23
- Asset-positive repos: none
- Raw-positive repos (diagnostic): exp_aws_encryption_sdk_python, unseen_python_jose
- Raw pooled delta: {"balanced_sufficiency": 0.0051, "coverage": 0.0052, "over_resolution": -1.0, "under_resolution": -1.0, "crypto_accuracy": 0.0063, "usage_accuracy": 0.0, "joint_correct_resolved": 1.0, "strict_coverage": 0.0052, "tool_calls_mean": 0.057}
- Asset-triggered pooled delta: {"balanced_sufficiency": 0.0, "coverage": 0.0, "over_resolution": 0.0, "under_resolution": 0.0, "crypto_accuracy": 0.0, "usage_accuracy": 0.0, "joint_correct_resolved": 0.0, "strict_coverage": 0.0, "tool_calls_mean": 0.224}

## Headroom targeting

| fold / heldout repo | base under | under retrieved | under injected | under route exec |
|---|---:|---:|---:|---:|
| fold_01_exp_apache_commons_codec | 4 | 0 | 0 | 0 |
| fold_02_exp_apache_shiro | 2 | 0 | 0 | 0 |
| fold_03_exp_aws_encryption_sdk_java | 3 | 1 | 1 | 0 |
| fold_04_exp_aws_encryption_sdk_python | 5 | 0 | 0 | 0 |
| fold_05_exp_bc_java | 3 | 0 | 0 | 0 |
| fold_06_exp_django | 6 | 1 | 1 | 0 |
| fold_07_exp_netty | 2 | 0 | 0 | 0 |
| fold_08_exp_pyca_cryptography | 2 | 0 | 0 | 0 |
| fold_09_exp_tink_java | 3 | 0 | 0 | 0 |
| fold_10_exp_tink_py | 3 | 0 | 0 | 0 |
| fold_11_seed_pyjwt | 0 | 0 | 0 | 0 |
| fold_12_seed_python_ecdsa | 2 | 0 | 0 | 0 |
| fold_13_seed_python_rsa | 0 | 0 | 0 | 0 |
| fold_14_unseen_javacard_fido2 | 3 | 1 | 1 | 0 |
| fold_15_unseen_jeap_crypto | 1 | 0 | 0 | 0 |
| fold_16_unseen_jwskate | 0 | 0 | 0 | 0 |
| fold_17_unseen_kafka_e2ee | 0 | 0 | 0 | 0 |
| fold_18_unseen_python_jose | 13 | 0 | 0 | 0 |
| fold_19_unseen_spring_ruoyi | 2 | 0 | 0 | 0 |

## Gates

- `all_repeats_identical`: False
- `asset_privacy_valid`: True
- `completed_all_folds`: True
- `crypto_non_decrease`: True
- `final_beats_baseline_bs`: False
- `l4_fp_zero`: True
- `multi_ticket_gain`: False
- `no_fold_material_regression`: True
- `no_joint_loss`: True
- `over_non_increase`: True
- `positive_repo_directions`: False
- `untouched_tickets_unchanged`: False
- `usage_non_decrease`: True
