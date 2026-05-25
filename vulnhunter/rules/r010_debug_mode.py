"""R010 — Flask debug mode left enabled."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls, walk_assigns


class Rule010DebugMode(Rule):
    id = "R010"
    name = "Flask debug mode enabled"
    severity = "medium"
    cwe = "CWE-489"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []

        # `app.run(debug=True)` or `flask.run(debug=True)`
        for call in walk_calls(tree):
            name = call_callee_name(call)
            if name.endswith(".run"):
                for kw in call.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(self.make_finding(
                            call, source, filename,
                            message="Flask app.run(debug=True) — exposes Werkzeug debugger (RCE).",
                            fix_hint="Set debug=False in production; use FLASK_DEBUG env var locally.",
                        ))

        # `app.config['DEBUG'] = True` or `app.debug = True`
        for assign in walk_assigns(tree):
            if not (isinstance(assign.value, ast.Constant) and assign.value.value is True):
                continue
            for tgt in assign.targets:
                if isinstance(tgt, ast.Subscript):
                    s = tgt.slice
                    if isinstance(s, ast.Constant) and isinstance(s.value, str) and s.value.upper() == "DEBUG":
                        findings.append(self.make_finding(
                            assign, source, filename,
                            message="DEBUG flag set to True in app.config — unsafe in production.",
                            fix_hint="Source from env: app.config['DEBUG'] = os.getenv('FLASK_DEBUG') == '1'",
                        ))
                elif isinstance(tgt, ast.Attribute) and tgt.attr == "debug":
                    findings.append(self.make_finding(
                        assign, source, filename,
                        message="app.debug = True — exposes Werkzeug debugger (RCE).",
                        fix_hint="Use environment variables to control debug; never hardcode True.",
                    ))
        return findings
