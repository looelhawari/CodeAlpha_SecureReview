"""R002 — Command injection: shell=True or os.system with dynamic content."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls


class Rule002CommandInjection(Rule):
    id = "R002"
    name = "Command injection (shell=True or os.system)"
    severity = "critical"
    cwe = "CWE-78"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            if name in {"os.system", "os.popen"}:
                if call.args and _is_dynamic(call.args[0]):
                    findings.append(self.make_finding(
                        call, source, filename,
                        message=f"`{name}()` invoked with dynamic data — command injection risk.",
                        fix_hint="Use subprocess.run([...], shell=False) with an arg list.",
                    ))
            elif name in {"subprocess.call", "subprocess.run", "subprocess.Popen",
                          "subprocess.check_call", "subprocess.check_output"}:
                if _has_shell_true(call):
                    findings.append(self.make_finding(
                        call, source, filename,
                        message=f"`{name}(..., shell=True)` is dangerous when input is user-controlled.",
                        fix_hint="Drop shell=True and pass a list: subprocess.run(['ls', '-la'])",
                    ))
        return findings


def _is_dynamic(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in arg.values)
    if isinstance(arg, ast.BinOp):
        return True
    if isinstance(arg, ast.Call):
        if isinstance(arg.func, ast.Attribute) and arg.func.attr in {"format", "join"}:
            return True
    return False


def _has_shell_true(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False
