"""Read-only toolbox for the M2 agent.

Five deterministic tools, all confined to one pinned repository:

  inspect_code_window  read a numbered window around a line
  grep_repo            literal/regex search across source and config files
  trace_symbol_def     find where a symbol is defined/assigned
  find_calls           find call sites of a symbol
  lookup_config        find a config key in yaml/json/properties/toml/env/xml

Design rules
------------
* Read-only: nothing here writes, executes, or resolves network names.
* Path-safe: every path is resolved inside `repo_root`; traversal raises.
* Deterministic: sorted file order, capped results, no randomness.
* Budgeted: `max_calls` tool invocations per ticket; the runner owns the loop.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "target", "build", "dist"}
SOURCE_SUFFIXES = {".py", ".java"}
CONFIG_SUFFIXES = {".yaml", ".yml", ".json", ".properties", ".toml", ".env", ".xml"}
MAX_RADIUS = 60


class ToolError(RuntimeError):
    """Bad arguments or a path that leaves the repository."""


class BudgetExceeded(ToolError):
    """The per-ticket tool budget is exhausted."""


@dataclass
class ToolCall:
    name: str
    args: dict[str, Any]
    observation: str


def _compile(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error:
        return re.compile(re.escape(pattern))


class Toolbox:
    def __init__(self, repo_root: str | Path, *, max_calls: int = 4,
                 knowledge_base: Any = None) -> None:
        self.repo_root = Path(repo_root).resolve()
        if not self.repo_root.is_dir():
            raise ToolError(f"repo root is not a directory: {self.repo_root}")
        self.max_calls = max_calls
        self.knowledge_base = knowledge_base
        self.calls: list[ToolCall] = []

    # -- path handling -----------------------------------------------------

    def _resolve(self, rel_path: str) -> Path:
        if not rel_path or not isinstance(rel_path, str):
            raise ToolError("path must be a non-empty string")
        candidate = (self.repo_root / rel_path).resolve()
        if not candidate.is_relative_to(self.repo_root):
            raise ToolError(f"path escapes repo root: {rel_path!r}")
        return candidate

    def _files(self, suffixes: set[str]) -> list[Path]:
        out: list[Path] = []
        for path in sorted(self.repo_root.rglob("*")):
            if not path.is_file() or path.suffix not in suffixes:
                continue
            if any(part in SKIP_DIRS for part in path.relative_to(self.repo_root).parts):
                continue
            out.append(path)
        return out

    def _rel(self, path: Path) -> str:
        return path.relative_to(self.repo_root).as_posix()

    # -- tools -------------------------------------------------------------

    def inspect_code_window(self, file: str, line: int, radius: int = 25) -> str:
        path = self._resolve(file)
        if not path.is_file():
            raise ToolError(f"not a file: {file}")
        if line < 1:
            raise ToolError("line must be >= 1")
        radius = max(1, min(int(radius), MAX_RADIUS))
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line > len(lines):
            raise ToolError(f"line {line} out of range (1..{len(lines)})")
        lo = max(1, line - radius)
        hi = min(len(lines), line + radius)
        width = len(str(hi))
        body = "\n".join(f"{i:>{width}} | {lines[i - 1]}" for i in range(lo, hi + 1))
        return f"{file}:{lo}-{hi}\n{body}"

    def grep_repo(self, pattern: str, glob: str | None = None, max_hits: int = 20) -> str:
        regex = _compile(pattern)
        hits: list[str] = []
        for path in self._files(SOURCE_SUFFIXES | CONFIG_SUFFIXES):
            rel = self._rel(path)
            if glob and not path.match(glob):
                continue
            for i, text in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
            ):
                if regex.search(text):
                    hits.append(f"{rel}:{i}: {text.strip()[:1000]}")
                    if len(hits) >= max_hits:
                        return "\n".join(hits) + f"\n(truncated at {max_hits} hits)"
        return "\n".join(hits) if hits else "(no hits)"

    def trace_symbol_def(self, symbol: str, from_file: str | None = None) -> str:
        if not symbol:
            raise ToolError("symbol must be non-empty")
        sym = re.escape(symbol)
        patterns = [
            re.compile(rf"\b(?:def|class|interface|enum)\s+{sym}\b"),
            re.compile(rf"\b{re.escape(symbol)}\s*=\s*"),
            re.compile(rf"\b[\w<>\[\], .]+\s+{re.escape(symbol)}\s*(?:=|;)"),
        ]
        ordered: list[Path] = []
        if from_file:
            ordered.append(self._resolve(from_file))
        ordered += [p for p in self._files(SOURCE_SUFFIXES) if p not in ordered]
        hits: list[str] = []
        for path in ordered:
            if not path.is_file():
                continue
            for i, text in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
            ):
                if any(p.search(text) for p in patterns):
                    hits.append(f"{self._rel(path)}:{i}: {text.strip()[:1000]}")
                    if len(hits) >= 5:
                        return "\n".join(hits)
        return "\n".join(hits) if hits else "(definition not found)"

    def find_calls(self, symbol: str, max_hits: int = 10) -> str:
        if not symbol:
            raise ToolError("symbol must be non-empty")
        call = re.compile(rf"\b{re.escape(symbol)}\s*\(")
        definition = re.compile(rf"\b(?:def|class|interface|enum)\s+{re.escape(symbol)}\b")
        java_definition = re.compile(
            rf"^\s*(?:(?:public|protected|private|static|final|abstract|"
            rf"synchronized|native|default)\s+)*"
            rf"(?!return\b|new\b|throw\b|assert\b|else\b)"
            rf"[A-Za-z_][\w<>\[\],.?]*\s+{re.escape(symbol)}\s*\("
        )
        hits: list[str] = []
        for path in self._files(SOURCE_SUFFIXES):
            for i, text in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
            ):
                if (call.search(text) and not definition.search(text)
                        and not java_definition.search(text)):
                    hits.append(f"{self._rel(path)}:{i}: {text.strip()[:1000]}")
                    if len(hits) >= max_hits:
                        return "\n".join(hits)
        return "\n".join(hits) if hits else "(no call sites)"

    def lookup_config(self, key_pattern: str, max_hits: int = 10) -> str:
        if not key_pattern:
            raise ToolError("key_pattern must be non-empty")
        regex = _compile(rf"^\s*[\"']?{key_pattern}")
        hits: list[str] = []
        for path in self._files(CONFIG_SUFFIXES):
            for i, text in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
            ):
                if regex.search(text):
                    hits.append(f"{self._rel(path)}:{i}: {text.strip()[:1000]}")
                    if len(hits) >= max_hits:
                        return "\n".join(hits)
        return "\n".join(hits) if hits else "(config key not found)"

    def lookup_knowledge(self, query: str = "", kind: str = "any",
                         context: Any = None, top_k: int = 3) -> str:
        """Retrieve structured crypto knowledge as JSON observations."""
        if self.knowledge_base is None:
            raise ToolError("knowledge base not configured")
        hits = self.knowledge_base.lookup(
            query=query or "", kind=kind or "any", context=context, top_k=top_k)
        if not hits:
            return "(no knowledge hits)"
        return json.dumps([h.to_dict() for h in hits], ensure_ascii=False)

    # -- dispatch / budget -------------------------------------------------

    _TOOLS: dict[str, Callable[..., str]] = {
        "inspect_code_window": inspect_code_window,
        "grep_repo": grep_repo,
        "trace_symbol_def": trace_symbol_def,
        "find_calls": find_calls,
        "lookup_config": lookup_config,
        "lookup_knowledge": lookup_knowledge,
    }

    def call(self, name: str, args: dict[str, Any] | None = None) -> str:
        if name not in self._TOOLS:
            raise ToolError(f"unknown tool: {name!r}")
        if len(self.calls) >= self.max_calls:
            raise BudgetExceeded(f"tool budget exhausted ({self.max_calls})")
        args = dict(args or {})
        try:
            observation = self._TOOLS[name](self, **args)
        except TypeError as exc:
            raise ToolError(f"bad arguments for {name}: {exc}") from exc
        self.calls.append(ToolCall(name=name, args=args, observation=observation))
        return observation

    def preview(self, file: str, line: int, radius: int = 25) -> str:
        """Read the initial window without consuming the tool budget."""
        return self.inspect_code_window(file, line, radius)
