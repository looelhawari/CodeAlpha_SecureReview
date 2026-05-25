"""End-to-end: scanning vulnerable_app should detect all 10 rules.
   Scanning fixed_app should be clean."""
from pathlib import Path

from vulnhunter.scanner import Scanner

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_vulnerable_app_has_all_ten_rules_fire():
    s = Scanner()
    findings = s.scan_path(REPO_ROOT / "vulnerable_app")
    rule_ids = {f.rule_id for f in findings}
    expected = {f"R{i:03d}" for i in range(1, 11)}
    missing = expected - rule_ids
    assert not missing, f"missing rules: {missing}"


def test_fixed_app_is_clean():
    s = Scanner()
    findings = s.scan_path(REPO_ROOT / "fixed_app")
    # fixed_app may still have INFO findings; ensure no critical/high.
    blockers = [f for f in findings if f.severity in ("critical", "high")]
    assert blockers == [], f"unexpected blockers: {[(f.rule_id, f.file, f.line) for f in blockers]}"
