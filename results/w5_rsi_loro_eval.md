# Seen-repo leave-one-repo-out (LORO) transfer

> Passed all criteria: **False**
> Joint gains/losses: 0/1; positive repos: 0
> Retrieved/injected/route executions: 56/56/2

| fold / heldout repo | tickets | retrieved | injected | route exec | base BS | trial BS | base joint | trial joint | gains/losses | positive |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| fold_01_unseen_python_jose | 25 | 20 | 20 | 0 | 0.7 | 0.7 | 7 | 6 | 0/1 | False |
| fold_02_unseen_jwskate | 19 | 2 | 2 | 0 | 0.9286 | 0.9286 | 12 | 12 | 0/0 | False |
| fold_03_unseen_kafka_e2ee | 4 | 0 | 0 | 0 | 0.5 | 0.5 | 0 | 0 | 0/0 | False |
| fold_04_seed_pyjwt | 31 | 31 | 31 | 1 | 1.0 | 1.0 | 30 | 30 | 0/0 | False |
| fold_05_seed_python_rsa | 11 | 0 | 0 | 0 | 1.0 | 1.0 | 8 | 8 | 0/0 | False |
| fold_06_unseen_jeap_crypto | 9 | 3 | 3 | 1 | 0.9 | 0.9 | 4 | 4 | 0/0 | False |
| fold_07_seed_python_ecdsa | 30 | 0 | 0 | 0 | 0.9615 | 0.9615 | 24 | 24 | 0/0 | False |
| fold_08_unseen_javacard_fido2 | 13 | 0 | 0 | 0 | 0.8125 | 0.8125 | 5 | 5 | 0/0 | False |
| fold_09_unseen_spring_ruoyi | 4 | 0 | 0 | 0 | 0.6667 | 0.6667 | 0 | 0 | 0/0 | False |

## Gates

- `all_repeats_identical`: False
- `asset_privacy_valid`: True
- `completed_all_folds`: True
- `crypto_non_decrease`: False
- `final_beats_baseline_bs`: False
- `l4_fp_zero`: True
- `multi_ticket_gain`: False
- `no_fold_material_regression`: True
- `no_joint_loss`: False
- `over_non_increase`: True
- `positive_repo_directions`: False
- `usage_non_decrease`: True
