"""R006 — pickle.load[s] / yaml.load / marshal.loads on user data."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls, is_user_controlled


class Rule006InsecurePickle(Rule):
    id = "R006"
    name = "Insecure deserialization (pickle / yaml.load / marshal)"
    severity = "critical"
    cwe = "CWE-502"

    DANGEROUS = {
        "pickle.load", "pickle.loads",
        "cPickle.load", "cPickle.loads",
        "marshal.loads", "marshal.load",
        "yaml.load",   # yaml.safe_load is OK
    }

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            if name in self.DANGEROUS:
                # For yaml.load, only flag when no Loader=SafeLoader given
                if name == "yaml.load":
                    if _yaml_loader_is_safe(call):
                        continue
                findings.append(self.make_finding(
                    call, source, filename,
                    message=f"`{name}()` is unsafe — arbitrary code execution if input is attacker-controlled.",
                    fix_hint=("Use yaml.safe_load() or json.loads(). For binary serialization, "
                              "use a signed format (e.g. itsdangerous) instead of pickle."),
                ))
        return findings


def _yaml_loader_is_safe(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            n = ast.unparse(kw.value) if hasattr(ast, "unparse") else ""
            if "Safe" in n:
                return True
    return False
