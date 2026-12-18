# E13 — test_v1：新领域仓库与标注

> **状态**：完成（2026-12-09）　**用途**：干净留出集

## 新增仓库

| repo | 领域 | HEAD | 扫描（生产/L4） |
|------|------|------|-----------------|
| unseen_mina_sshd | SSH 服务端 | `19b0977` | 18 / 46 |
| unseen_pycoin | 钱包 | `a3a5caf` | 18 / 6 |
| unseen_tlslite_ng | TLS | `7e95ea1` | 6 / 18 |

## test_v1

- 60 条 = **42 生产 + 18 L4**（minа 18+8、pycoin 18+4、tlslite 6+6）。
- 工单与 batch1–6 无重叠；全部通过 `Ticket` 校验。
- 标注：A/B 各 60 条，usage κ=0.851（53/60），effort 加权 κ=0.977，证据有效率 1.0。
- 7 处分歧已裁决 → `adjudicated_test_v1.jsonl`（60 条）。
- 新增规则：指南 v0.13（TLS 传输用途、通用密码基类、能力探测、遗留签名、DH group）。

## 产物

- `data-module/annotations/pilot/tickets/tickets_test_v1.{csv,jsonl}`
- `data-module/annotations/pilot/adjudicated_test_v1.jsonl`
- `data-module/eval/iaa_test_v1_report.md`
