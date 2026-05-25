"""R004 — Hardcoded secret / API key in source."""
from __future__ import annotations

import ast
import re

from vulnhunter.rules.base import Rule, Finding, walk_assigns

SECRET_NAMES = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|aws[_-]?secret)\b"
)
LOOKS_LIKE_SECRET = re.compile(r"[A-Za-z0-9/_+\-]{20,}")


class Rule004HardcodedSecret(Rule):
    id = "R004"
    name = "Hardcoded secret / API key"
    severity = "high"
    cwe = "CWE-798"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for assign in walk_assigns(tree):
            if not isinstance(assign.value, ast.Constant) or not isinstance(assign.value.value, str):
                continue
            val: str = assign.value.value
            if not LOOKS_LIKE_SECRET.search(val):
                continue
            for tgt in assign.targets:
                name = _target_name(tgt)
                if not name:
                    continue
                if SECRET_NAMES.search(name):
                    findings.append(self.make_finding(
                        assign, source, filename,
                        message=f"Hardcoded credential in `{name}` (length {len(val)}).",
                        fix_hint="Move to an environment variable: os.getenv('NAME').",
                    ))
                    break
        return findings


def _target_name(target: ast.AST) -> str:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""
