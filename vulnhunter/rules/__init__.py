"""All rule modules. Import order doesn't matter; `all_rules()` discovers."""
from vulnhunter.rules.base import Rule, Finding, SEVERITY_ORDER
from vulnhunter.rules import (
    r001_sql_injection,
    r002_command_injection,
    r003_xss_render,
    r004_hardcoded_secret,
    r005_weak_hash,
    r006_insecure_pickle,
    r007_open_redirect,
    r008_ssrf,
    r009_path_traversal,
    r010_debug_mode,
)


def all_rules() -> list[Rule]:
    return [
        r001_sql_injection.Rule001SqlInjection(),
        r002_command_injection.Rule002CommandInjection(),
        r003_xss_render.Rule003XssRender(),
        r004_hardcoded_secret.Rule004HardcodedSecret(),
        r005_weak_hash.Rule005WeakHash(),
        r006_insecure_pickle.Rule006InsecurePickle(),
        r007_open_redirect.Rule007OpenRedirect(),
        r008_ssrf.Rule008Ssrf(),
        r009_path_traversal.Rule009PathTraversal(),
        r010_debug_mode.Rule010DebugMode(),
    ]
