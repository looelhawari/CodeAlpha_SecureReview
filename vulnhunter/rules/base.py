"""Base classes for VulnHunter rules."""
from __future__ import annotations

import ast
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    cwe: str
    file: str
    line: int
    col: int
    message: str
    snippet: str = ""
    fix_hint: str = ""
    ai_explanation: str = ""
    ai_fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Rule:
    """Subclass and implement `check`."""
    id: str = "R000"
    name: str = "BASE"
    severity: str = "info"
    cwe: str = "CWE-???"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        raise NotImplementedError

    # ---- helpers for subclasses ----
    def make_finding(self, node: ast.AST, source: str, filename: str,
                     message: str, fix_hint: str = "") -> Finding:
        return Finding(
            rule_id=self.id,
            rule_name=self.name,
            severity=self.severity,
            cwe=self.cwe,
            file=filename,
            line=getattr(node, "lineno", 0),
            col=getattr(node, "col_offset", 0),
            message=message,
            snippet=_snippet(source, getattr(node, "lineno", 0)),
            fix_hint=fix_hint,
        )


def _snippet(source: str, lineno: int, context: int = 1) -> str:
    if not lineno:
        return ""
    lines = source.splitlines()
    lo = max(0, lineno - 1 - context)
    hi = min(len(lines), lineno + context)
    out = []
    for i in range(lo, hi):
        prefix = "→ " if (i + 1) == lineno else "  "
        out.append(f"{prefix}{i+1:4}: {lines[i]}")
    return "\n".join(out)


# ---- AST helpers shared by multiple rules ----
def call_callee_name(call: ast.Call) -> str:
    """Return a dotted name for the callable (e.g. 'os.system', 'cursor.execute')."""
    parts: list[str] = []
    node: Any = call.func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _references_request(node: ast.AST) -> bool:
    """Direct check: does this expression syntactically touch `request.*`?"""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute):
            cur: Any = sub
            chain = []
            while isinstance(cur, ast.Attribute):
                chain.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                chain.append(cur.id)
            if chain and chain[-1] == "request":
                return True
        if isinstance(sub, ast.Subscript):
            v = sub.value
            if isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name) and v.value.id == "request":
                return True
        if isinstance(sub, ast.Call):
            cn = call_callee_name(sub)
            if cn.startswith("request."):
                return True
    return False


# Cache of tainted names per module tree (module-scope flow analysis).
_TAINT_CACHE: dict[int, set[str]] = {}


def _tainted_names_for(tree: ast.AST) -> set[str]:
    """Tiny taint-flow pass: variables assigned from request.* are tainted.
    Propagates through pure assignments (a = b -> if b tainted, a tainted)."""
    key = id(tree)
    cached = _TAINT_CACHE.get(key)
    if cached is not None:
        return cached

    tainted: set[str] = set()

    def collect_targets(target: ast.AST) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            out: list[str] = []
            for elt in target.elts:
                out.extend(collect_targets(elt))
            return out
        return []

    # Fixed-point: re-run until no growth (handles `b = a; a = request...` ordering).
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            rhs = node.value
            rhs_tainted = _references_request(rhs) or any(
                isinstance(n, ast.Name) and n.id in tainted
                for n in ast.walk(rhs)
            )
            if not rhs_tainted:
                continue
            for tgt in node.targets:
                for name in collect_targets(tgt):
                    if name not in tainted:
                        tainted.add(name)
                        changed = True

    _TAINT_CACHE[key] = tainted
    return tainted


def is_user_controlled(node: ast.AST, tree: ast.AST | None = None) -> bool:
    """Did this expression originate (directly or via assignment) from request data?"""
    if _references_request(node):
        return True
    if tree is None:
        return False
    tainted = _tainted_names_for(tree)
    if not tainted:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return True
    return False


def walk_calls(tree: ast.AST) -> Iterable[ast.Call]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield node


def walk_assigns(tree: ast.AST) -> Iterable[ast.Assign]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            yield node
