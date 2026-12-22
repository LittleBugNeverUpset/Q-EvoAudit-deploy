# Seen-repo leave-one-repo-out (LORO) transfer

> Passed all criteria: **False**
> Joint gains/losses: 0/0; positive repos: 0
> Retrieved/injected/route executions: 51/36/8
> Under-resolution targeted retrieved/injected/route executions: 1/1/0 of 20

| fold / heldout repo | tickets | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | gains/losses | positive |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| fold_01_unseen_python_jose | 25 | 4 | 4 | 0 | 0.7 | 0.7 | 7 | 7 | 0/0 | False |
| fold_02_unseen_jwskate | 19 | 8 | 1 | 4 | 0.9286 | 0.9286 | 12 | 12 | 0/0 | False |
| fold_03_unseen_kafka_e2ee | 4 | 0 | 0 | 0 | 0.5 | 0.5 | 0 | 0 | 0/0 | False |
| fold_04_seed_pyjwt | 31 | 28 | 28 | 1 | 1.0 | 1.0 | 30 | 30 | 0/0 | False |
| fold_05_seed_python_rsa | 11 | 0 | 0 | 0 | 1.0 | 1.0 | 8 | 8 | 0/0 | False |
| fold_06_unseen_jeap_crypto | 9 | 2 | 0 | 0 | 0.9 | 0.9 | 4 | 4 | 0/0 | False |
| fold_07_seed_python_ecdsa | 30 | 6 | 0 | 1 | 0.9615 | 0.9615 | 24 | 24 | 0/0 | False |
| fold_08_unseen_javacard_fido2 | 13 | 3 | 3 | 2 | 0.8125 | 0.8125 | 5 | 5 | 0/0 | False |
| fold_09_unseen_spring_ruoyi | 4 | 0 | 0 | 0 | 0.6667 | 0.6667 | 0 | 0 | 0/0 | False |

## Headroom targeting

| fold / heldout repo | base under | under retrieved | under injected | under route exec |
|---|---:|---:|---:|---:|
| fold_01_unseen_python_jose | 12 | 0 | 0 | 0 |
| fold_02_unseen_jwskate | 0 | 0 | 0 | 0 |
| fold_03_unseen_kafka_e2ee | 0 | 0 | 0 | 0 |
| fold_04_seed_pyjwt | 0 | 0 | 0 | 0 |
| fold_05_seed_python_rsa | 0 | 0 | 0 | 0 |
| fold_06_unseen_jeap_crypto | 1 | 0 | 0 | 0 |
| fold_07_seed_python_ecdsa | 2 | 0 | 0 | 0 |
| fold_08_unseen_javacard_fido2 | 3 | 1 | 1 | 0 |
| fold_09_unseen_spring_ruoyi | 2 | 0 | 0 | 0 |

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
- `usage_non_decrease`: True
