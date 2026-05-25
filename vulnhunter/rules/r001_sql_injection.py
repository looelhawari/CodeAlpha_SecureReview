"""R001 — SQL injection via string formatting / f-string in execute()."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls


class Rule001SqlInjection(Rule):
    id = "R001"
    name = "SQL injection via string formatting"
    severity = "critical"
    cwe = "CWE-89"

    _EXEC_NAMES = {"execute", "executemany", "executescript"}

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            short = name.split(".")[-1]
            if short not in self._EXEC_NAMES:
                continue
            if not call.args:
                continue
            sql_arg = call.args[0]
            if _is_unsafe_sql_arg(sql_arg):
                findings.append(self.make_finding(
                    call, source, filename,
                    message=(f"Possible SQL injection: SQL string passed to "
                             f"`{name}()` is built via formatting/concatenation."),
                    fix_hint="Use parameterized queries: cursor.execute(sql, (param,))",
                ))
        return findings


def _is_unsafe_sql_arg(arg: ast.AST) -> bool:
    # f-strings -> JoinedStr
    if isinstance(arg, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in arg.values)
    # "select ... " + var
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return True
    # "select %s" % var
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
        return True
    # "select {}".format(x)
    if isinstance(arg, ast.Call):
        if isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
            return True
    return False
