"""R003 — XSS via render_template_string with concatenated user input."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls, is_user_controlled


class Rule003XssRender(Rule):
    id = "R003"
    name = "XSS via render_template_string"
    severity = "high"
    cwe = "CWE-79"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            short = name.split(".")[-1]
            if short != "render_template_string":
                continue
            if not call.args:
                continue
            tmpl = call.args[0]
            unsafe_tmpl = isinstance(tmpl, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(tmpl, ast.Call)
                and isinstance(tmpl.func, ast.Attribute)
                and tmpl.func.attr == "format"
            )
            if unsafe_tmpl or is_user_controlled(tmpl, tree):
                findings.append(self.make_finding(
                    call, source, filename,
                    message="render_template_string built from dynamic input — XSS risk.",
                    fix_hint=("Use a fixed Jinja template file and pass user data as "
                              "variables: render_template('page.html', name=name)."),
                ))
        return findings
