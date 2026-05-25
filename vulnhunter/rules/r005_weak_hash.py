"""R005 — Weak hash (MD5 / SHA1) used in credential contexts."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls

WEAK_HASHES = {"md5", "sha1", "new"}  # `new` if first arg is 'md5'/'sha1'


class Rule005WeakHash(Rule):
    id = "R005"
    name = "Weak hash (MD5/SHA1) for credentials"
    severity = "medium"
    cwe = "CWE-327"

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            short = name.split(".")[-1]
            if not name.startswith("hashlib."):
                continue
            if short == "md5" or short == "sha1":
                findings.append(self.make_finding(
                    call, source, filename,
                    message=f"`{name}()` is broken for security uses (preimage/collision).",
                    fix_hint="For passwords use bcrypt/argon2; for hashes use hashlib.sha256.",
                ))
            elif short == "new" and call.args:
                a = call.args[0]
                if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.lower() in {"md5", "sha1"}:
                    findings.append(self.make_finding(
                        call, source, filename,
                        message=f"hashlib.new('{a.value}') uses a broken algorithm.",
                        fix_hint="Pass a strong name like 'sha256' or use bcrypt/argon2 for passwords.",
                    ))
        return findings
