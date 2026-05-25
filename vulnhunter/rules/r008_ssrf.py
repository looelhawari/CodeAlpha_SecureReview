"""R008 — SSRF: requests/urlopen called with user-controlled URL."""
from __future__ import annotations

import ast

from vulnhunter.rules.base import Rule, Finding, call_callee_name, walk_calls, is_user_controlled


class Rule008Ssrf(Rule):
    id = "R008"
    name = "Server-Side Request Forgery (SSRF)"
    severity = "high"
    cwe = "CWE-918"

    HTTP_FNS = {
        "requests.get", "requests.post", "requests.put", "requests.delete",
        "requests.head", "requests.patch", "requests.request",
        "urllib.request.urlopen", "urlopen",
        "httpx.get", "httpx.post",
    }

    def check(self, tree: ast.AST, source: str, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for call in walk_calls(tree):
            name = call_callee_name(call)
            if name not in self.HTTP_FNS:
                continue
            if not call.args:
                continue
            url_arg = call.args[0]
            if is_user_controlled(url_arg, tree):
                findings.append(self.make_finding(
                    call, source, filename,
                    message=f"`{name}()` URL is user-controlled — SSRF risk.",
                    fix_hint=("Validate host against an allow-list. Block private CIDRs "
                              "(10/8, 172.16/12, 192.168/16, 127/8, 169.254/16)."),
                ))
        return findings
