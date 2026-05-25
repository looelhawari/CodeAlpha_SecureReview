"""R009 — Path traversal: open() / send_file() with user-controlled path."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls, is_user_controlled


class Rule009PathTraversal(Rule):
    id = "R009"
    name = "Path traversal in file open / send_file"
    severity = "high"
    cwe = "CWE-22"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            short = name.split(".")[-1]
            if short not in {"open", "send_file", "send_from_directory"}:
                continue
            # send_from_directory(dir, filename) — flag if filename is user-controlled
            arg = None
            if short == "send_from_directory" and len(call.args) >= 2:
                arg = call.args[1]
            elif call.args:
                arg = call.args[0]
            if arg is not None and is_user_controlled(arg, tree):
                findings.append(self.make_finding(
                    call, source, filename,
                    message=f"`{short}()` path derives from request data — path traversal risk.",
                    fix_hint=("Use werkzeug.utils.secure_filename() and constrain to a "
                              "base directory with os.path.commonpath checks."),
                ))
        return findings
