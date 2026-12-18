"""Deterministic Evidence Verifier (v0).

Purpose
-------
Turn "the model cited file:line" into a mechanical check that the cited line
really contains the quote it claims. This is the difference between a prompt
instruction ("do not guess") and an enforced mechanism.

Checks
------
1. path_within_repo  - path resolves inside the repository root (no traversal)
2. file_exists       - the file exists and is a regular file
3. line_in_range     - the cited line number exists
4. quote_present     - the quoted text appears in the cited line (or window)

Usage
-----
    python evidence_verifier.py --repo /path/to/repo \
        --file-line config/prod.yaml:14 \
        --quote 'JWT_ALG: "RS256"'

    python evidence_verifier.py --repo /path/to/repo \
        --file src/x.py --line 57 --quote 'Cipher.getInstance("AES/GCM/NoPadding")'

Exit code 0 = passed, 1 = failed, 2 = bad arguments.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

VERIFIER_VERSION = "evidence-verifier/0.1.0"


@dataclass
class EvidenceCheck:
    name: str
    passed: bool
    detail: str


@dataclass
class EvidenceResult:
    passed: bool
    checks: list[EvidenceCheck] = field(default_factory=list)
    reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "reason": self.reason,
            "checks": [
                {"name": c.name, "passed": c.passed, "detail": c.detail}
                for c in self.checks
            ],
            "verifier_version": VERIFIER_VERSION,
        }


def _normalize(text: str, *, case_sensitive: bool = True) -> str:
    """Collapse whitespace so 'JWT_ALG:  \"RS256\"' matches 'JWT_ALG: \"RS256\"'."""
    normalized = re.sub(r"\s+", " ", text).strip()
    return normalized if case_sensitive else normalized.lower()


def parse_file_line(file_line: str) -> tuple[str, int, Optional[int]]:
    """Parse 'path:14' or 'path:14-16' into (path, start, end).

    The path may itself contain colons on some platforms, so split on the last
    colon. Raises ValueError on malformed input.
    """
    raw = file_line.strip()
    if not raw:
        raise ValueError("empty file_line")
    if ":" not in raw:
        raise ValueError(f"file_line must look like 'path:line', got {raw!r}")
    path, _, line_part = raw.rpartition(":")
    if not path:
        raise ValueError(f"missing path in {raw!r}")
    if "-" in line_part:
        start_s, _, end_s = line_part.partition("-")
        start, end = int(start_s), int(end_s)
    else:
        start = int(line_part)
        end = None
    if start < 1 or (end is not None and end < start):
        raise ValueError(f"invalid line range in {raw!r}")
    return path, start, end


def _resolve_within(repo_root: Path, rel_path: str) -> Path:
    root = repo_root.resolve()
    candidate = (root / rel_path).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(f"path escapes repo root: {rel_path!r}")
    return candidate


def verify_evidence(
    repo_root: str | Path,
    file: str,
    line: int,
    quote: str,
    *,
    context_lines: int = 0,
    case_sensitive: bool = True,
) -> EvidenceResult:
    """Verify one evidence citation.

    Args:
        repo_root: repository root directory.
        file: POSIX path relative to repo_root.
        line: 1-based line number.
        quote: exact (or whitespace-normalized) source text that must appear.
        context_lines: if > 0, search the quote in a window around `line`
            instead of only the exact line. Use 0 for strict single-line checks.
        case_sensitive: whether quote matching is case-sensitive.
    """
    checks: list[EvidenceCheck] = []

    # 1. path safety
    try:
        path = _resolve_within(Path(repo_root), file)
    except ValueError as exc:
        checks.append(EvidenceCheck("path_within_repo", False, str(exc)))
        return EvidenceResult(False, checks, str(exc))
    checks.append(EvidenceCheck("path_within_repo", True, str(path)))

    # 2. file exists
    if not path.is_file():
        checks.append(EvidenceCheck("file_exists", False, f"not a file: {path}"))
        return EvidenceResult(False, checks, "cited file does not exist")
    checks.append(EvidenceCheck("file_exists", True, str(path)))

    # 3. line in range
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        checks.append(EvidenceCheck("file_readable", False, str(exc)))
        return EvidenceResult(False, checks, f"cannot read file: {exc}")
    if line < 1 or line > len(lines):
        checks.append(
            EvidenceCheck(
                "line_in_range", False, f"line {line} not in 1..{len(lines)}"
            )
        )
        return EvidenceResult(False, checks, "cited line is out of range")
    checks.append(EvidenceCheck("line_in_range", True, f"line {line} of {len(lines)}"))

    # 4. quote present
    lo = max(0, line - 1 - context_lines)
    hi = min(len(lines), line + context_lines)
    window = "\n".join(lines[lo:hi])
    if not quote or not quote.strip():
        checks.append(EvidenceCheck("quote_present", False, "empty quote"))
        return EvidenceResult(False, checks, "empty evidence quote")

    haystack = _normalize(window, case_sensitive=case_sensitive)
    needle = _normalize(quote, case_sensitive=case_sensitive)
    if needle in haystack:
        checks.append(
            EvidenceCheck(
                "quote_present",
                True,
                f"quote found in lines {lo + 1}-{hi}",
            )
        )
        return EvidenceResult(True, checks, None)

    # Give a precise failure message: show the cited line (trimmed).
    cited = lines[line - 1].strip()
    if len(cited) > 200:
        cited = cited[:200] + "..."
    checks.append(
        EvidenceCheck(
            "quote_present",
            False,
            f"quote not found; cited line is: {cited!r}",
        )
    )
    return EvidenceResult(False, checks, "quote does not appear at the cited location")


def verify_file_line(
    repo_root: str | Path,
    file_line: str,
    quote: str,
    *,
    context_lines: int = 0,
    case_sensitive: bool = True,
) -> EvidenceResult:
    """Convenience wrapper for 'path:line' or 'path:start-end' strings."""
    try:
        path, start, end = parse_file_line(file_line)
    except ValueError as exc:
        return EvidenceResult(
            False, [EvidenceCheck("parse_file_line", False, str(exc))], str(exc)
        )
    if end is not None:
        context_lines = max(context_lines, end - start)
    return verify_evidence(
        repo_root,
        path,
        start,
        quote,
        context_lines=context_lines,
        case_sensitive=case_sensitive,
    )


def verify_trace_output(
    repo_root: str | Path,
    output: dict[str, Any],
    *,
    context_lines: int = 0,
) -> EvidenceResult:
    """Verify the evidence fields of a TraceOutput-like dict."""
    file_line = output.get("evidence_file_line")
    quote = output.get("evidence_quote")
    if not file_line or not quote:
        return EvidenceResult(
            False,
            [
                EvidenceCheck(
                    "required_fields",
                    False,
                    "output needs evidence_file_line and evidence_quote",
                )
            ],
            "missing evidence fields",
        )
    return verify_file_line(
        repo_root, file_line, quote, context_lines=context_lines
    )


def _main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic evidence verifier")
    parser.add_argument("--repo", required=True, help="repository root")
    parser.add_argument("--file-line", help="e.g. config/prod.yaml:14 or src/x.py:57-58")
    parser.add_argument("--file", help="path relative to repo root (alternative to --file-line)")
    parser.add_argument("--line", type=int, help="1-based line number (with --file)")
    parser.add_argument("--quote", required=True, help="exact source text")
    parser.add_argument("--context-lines", type=int, default=0)
    parser.add_argument("--case-insensitive", action="store_true")
    args = parser.parse_args(argv)

    if args.file_line:
        result = verify_file_line(
            args.repo,
            args.file_line,
            args.quote,
            context_lines=args.context_lines,
            case_sensitive=not args.case_insensitive,
        )
    elif args.file and args.line:
        result = verify_evidence(
            args.repo,
            args.file,
            args.line,
            args.quote,
            context_lines=args.context_lines,
            case_sensitive=not args.case_insensitive,
        )
    else:
        parser.error("provide --file-line, or both --file and --line")

    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(_main())
