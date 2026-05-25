"""Scanner: walk a path, parse Python files, run rules, collect findings."""
from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import Iterable

from vulnhunter.rules import all_rules
from vulnhunter.rules.base import Finding, Rule, SEVERITY_ORDER


class Scanner:
    def __init__(self, rules: list[Rule] | None = None) -> None:
        self.rules = rules or all_rules()

    # ---- entry points ----
    def scan_path(self, path: str | os.PathLike) -> list[Finding]:
        p = Path(path)
        if p.is_file():
            return self.scan_file(p)
        if p.is_dir():
            return self.scan_dir(p)
        raise FileNotFoundError(p)

    def scan_dir(self, root: Path) -> list[Finding]:
        out: list[Finding] = []
        for py in _python_files(root):
            out.extend(self.scan_file(py))
        return sort_findings(out)

    def scan_file(self, path: Path) -> list[Finding]:
        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return []
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError:
            return []
        out: list[Finding] = []
        for rule in self.rules:
            try:
                out.extend(rule.check(tree, source, str(path)))
            except Exception as e:  # never let one rule kill the scan
                out.append(Finding(
                    rule_id=rule.id, rule_name=f"{rule.name} (rule error)",
                    severity="info", cwe=rule.cwe, file=str(path),
                    line=0, col=0,
                    message=f"rule raised {type(e).__name__}: {e}",
                ))
        return [f for f in out if not _is_suppressed(f, source)]


def _is_suppressed(finding: Finding, source: str) -> bool:
    """Honour line-level suppressions:
        # vulnhunter: ignore                  (suppress all rules on this line)
        # vulnhunter: ignore R008             (suppress only R008)
        # noqa: VH-R008                       (alternative syntax)
    Comment can be on the same line as the offending code or the line above.
    """
    if finding.line <= 0:
        return False
    lines = source.splitlines()
    if finding.line - 1 >= len(lines):
        return False
    on_line = lines[finding.line - 1]
    above = lines[finding.line - 2] if finding.line >= 2 else ""
    for txt in (on_line, above):
        low = txt.lower()
        if "vulnhunter: ignore" in low:
            tail = low.split("vulnhunter: ignore", 1)[1]
            if not tail.strip() or finding.rule_id.lower() in tail:
                return True
        if f"noqa: vh-{finding.rule_id.lower()}" in low or "noqa: vh-all" in low:
            return True
    return False


def _python_files(root: Path) -> Iterable[Path]:
    skip_dirs = {".venv", "venv", "node_modules", "__pycache__", ".git", "build", "dist"}
    for dirpath, dirnames, filenames in os.walk(root):
        # in-place prune
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for f in filenames:
            if f.endswith(".py"):
                yield Path(dirpath) / f


def sort_findings(findings: list[Finding]) -> list[Finding]:
    def key(f: Finding) -> tuple:
        return (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line, f.rule_id)
    return sorted(findings, key=key)


def has_blocking(findings: list[Finding]) -> bool:
    """True if any CRITICAL or HIGH finding is present (used for CI exit code)."""
    return any(f.severity in ("critical", "high") for f in findings)
