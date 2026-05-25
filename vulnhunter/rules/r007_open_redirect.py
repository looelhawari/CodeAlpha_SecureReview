"""R007 — Open redirect: redirect() with user-controlled URL, no allow-list."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls, is_user_controlled


class Rule007OpenRedirect(Rule):
    id = "R007"
    name = "Open redirect"
    severity = "medium"
    cwe = "CWE-601"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            short = name.split(".")[-1]
            if short != "redirect":
                continue
            if not call.args:
                continue
            target = call.args[0]
            if is_user_controlled(target, tree):
                findings.append(self.make_finding(
                    call, source, filename,
                    message="redirect() target derived from request data with no allow-list.",
                    fix_hint=("Validate against an allow-list of paths/hosts before redirecting; "
                              "or use url_for() for internal navigation."),
                ))
        return findings
