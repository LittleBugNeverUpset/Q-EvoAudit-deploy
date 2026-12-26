#!/usr/bin/env python3
"""Clone the pinned repositories at their frozen commits.

    python scripts/fetch_repos.py --only seed_pyjwt
    python scripts/fetch_repos.py            # all 13

Uses a full clone so an arbitrary pinned SHA is always reachable. Disk usage is
modest (largest repo ~30 MB). Re-running verifies HEAD and does not re-clone.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

import yaml


def run(cmd: list[str], cwd: Path | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default="data/repos.yaml")
    ap.add_argument("--dest", default="repos")
    ap.add_argument("--only", default="", help="comma-separated repo_id list")
    ap.add_argument("--mirror", default="", help="optional URL prefix, e.g. https://ghfast.top/")
    args = ap.parse_args()

    registry = yaml.safe_load(Path(args.registry).read_text(encoding="utf-8"))
    only = {x.strip() for x in args.only.split(",") if x.strip()}
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)

    for entry in registry["repos"]:
        if entry.get("role") == "controlled":
            continue
        repo_id = entry["repo_id"]
        if only and repo_id not in only:
            continue
        target = dest / repo_id
        if target.exists():
            head = subprocess.check_output(["git", "-C", str(target), "rev-parse", "HEAD"], text=True).strip()
            if head == entry["commit"]:
                print(f"{repo_id}: ok ({head[:12]})")
                continue
            print(f"{repo_id}: HEAD {head[:12]} != pinned {entry['commit'][:12]}", file=sys.stderr)
            return 1
        clone_url = entry.get("url_ssh") or entry["url"]
        url = args.mirror + clone_url if args.mirror else clone_url
        print(f"{repo_id}: cloning {url}")
        run(["git", "clone", "--quiet", url, str(target)])
        run(["git", "-C", str(target), "checkout", "--quiet", entry["commit"]])
        head = subprocess.check_output(["git", "-C", str(target), "rev-parse", "HEAD"], text=True).strip()
        if head != entry["commit"]:
            print(f"{repo_id}: checkout mismatch {head}", file=sys.stderr)
            return 1
        print(f"{repo_id}: ok ({head[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
