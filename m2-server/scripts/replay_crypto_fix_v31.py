#!/usr/bin/env python
"""Offline replay: frozen 386-pool A0 rows under w5-crypto-fix-v3 vs v3.1.

No GPU and no runtime change: it re-applies the deterministic post-verifier to
the frozen A0 result rows (already v3-repaired, so re-applying v3 is a no-op)
and reports every EC curve-field delta the new rule produces, with its source
binding.  Used to project pool impact before adopting v3.1 as a rerun baseline.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from m2agent.crypto_fix import apply_crypto_fix  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
BATCH = Path(__file__).resolve().parents[1] / "data/rsi_batches/seen_expansion_386.jsonl"
RESULTS = ROOT / "deploy/results/m4_w5_rsi_27b_a0_seen_expansion386_expv1/rep1/results.jsonl"
AUDIT = ROOT / "data-module/expansion/seen_expansion_pool_v1/kb_addressability_audit_v1.json"
REPO_ROOTS = [
    Path("/home/littlebug/WorkSpace/SearchReport/新增数据标注A/repos"),
    Path("/home/littlebug/WorkSpace/SearchReport/新增数据标注B/repos"),
    Path("/home/littlebug/WorkSpace/SearchReport/RSI/repos"),
]


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def find_repo(ticket: dict) -> Path | None:
    for root in REPO_ROOTS:
        cand = root / str(ticket.get("repo_id") or "")
        rel = str(ticket.get("file") or "")
        if cand.is_dir() and (cand / rel).is_file():
            return cand
    return None


def main() -> int:
    tickets = {t["ticket_id"]: t for t in load_jsonl(BATCH)}
    rows = {r["ticket_id"]: r for r in load_jsonl(RESULTS)}
    audit = json.loads(AUDIT.read_text(encoding="utf-8"))
    card_curve_label = {
        t["ticket_id"]: (t.get("fields") or {}).get("mode_or_curve", {})
        for t in audit["tickets"]
    }
    bucket_by_ticket = {t["ticket_id"]: t.get("bucket") for t in audit["tickets"]}

    diffs, missing_repo, no_row, unchanged_ec = [], 0, 0, 0
    for tid, t in tickets.items():
        row = rows.get(tid)
        if row is None:
            no_row += 1
            continue
        repo = find_repo(t)
        if repo is None:
            missing_repo += 1
            continue
        v3 = apply_crypto_fix(row, t, repo, rules_version="w5-crypto-fix-v3")
        v31 = apply_crypto_fix(row, t, repo, rules_version="w5-crypto-fix-v3.1")
        f3, f31 = v3["fact"], v31["fact"]
        if f3 == f31:
            if str(f3.get("primitive") or "") in {"ECDSA", "ECDH"}:
                unchanged_ec += 1
            continue
        changed_fields = {k: (f3.get(k), f31.get(k)) for k in
                          ("primitive", "mode", "curve", "key_size")
                          if f3.get(k) != f31.get(k)}
        ec_rules = sorted({c["rule"] for c in v31["crypto_fix_audit"]["corrections"]
                           if str(c.get("rule", "")).startswith("ec_python_")})
        label = card_curve_label.get(tid) or {}
        diffs.append({
            "ticket_id": tid,
            "repo_id": t.get("repo_id"),
            "bucket": bucket_by_ticket.get(tid),
            "primitive": f31.get("primitive"),
            "changed": changed_fields,
            "ec_rules": ec_rules,
            "curve_label": label.get("label"),
            "curve_model_v3": f3.get("curve"),
            "line": t.get("line"),
        })

    print(f"tickets={len(tickets)} no_row={no_row} missing_repo={missing_repo}"
          f" ec_unchanged={unchanged_ec} fact_diffs={len(diffs)}")
    for d in diffs:
        print(json.dumps(d, ensure_ascii=False))
    out = ROOT / "data-module/expansion/seen_expansion_pool_v1/crypto_fix_v31_replay.json"
    out.write_text(json.dumps({"diffs": diffs,
                               "counts": {"tickets": len(tickets), "diffs": len(diffs),
                                          "missing_repo": missing_repo,
                                          "no_row": no_row}},
                              ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
