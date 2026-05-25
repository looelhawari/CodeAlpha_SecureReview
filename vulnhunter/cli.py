"""VulnHunter CLI."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from vulnhunter.scanner import Scanner, has_blocking
from vulnhunter.reporter import write_html, write_json
from vulnhunter.rules.base import SEVERITY_ORDER

SEV_TAG = {
    "critical": "[CRITICAL]",
    "high":     "[HIGH    ]",
    "medium":   "[MEDIUM  ]",
    "low":      "[LOW     ]",
    "info":     "[INFO    ]",
}


def cmd_scan(args: argparse.Namespace) -> int:
    scanner = Scanner()
    findings = scanner.scan_path(args.path)

    if findings and not args.no_ai:
        try:
            from vulnhunter.ai import augment_findings
            print(f"Asking AI to explain {len(findings)} finding(s)...", file=sys.stderr)
            augment_findings(findings)
        except Exception as e:
            print(f"AI augmentation skipped: {e}", file=sys.stderr)

    # Console output
    print(f"VulnHunter v0.1.0")
    print(f"Scanning {args.path}...")
    files = sorted({f.file for f in findings})
    print(f"Found {len(findings)} finding(s) across {len(files)} file(s):")
    for f in findings:
        tag = SEV_TAG.get(f.severity, "[?       ]")
        print(f"  {tag} {f.rule_id}  {f.file}:{f.line}  {f.rule_name}")

    if args.json:
        write_json(args.json, findings, meta={"target": args.path})
        print(f"Wrote JSON report to {args.json}")

    if args.report:
        write_html(args.report, findings, meta={"target": args.path})
        print(f"Wrote HTML report to {args.report}")

    if args.fail_on_blocking and has_blocking(findings):
        return 2
    return 0


def cmd_list_rules(args: argparse.Namespace) -> int:
    from vulnhunter.rules import all_rules
    for r in all_rules():
        print(f"{r.id}  {r.severity.upper():<8}  {r.cwe:<10}  {r.name}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnhunter",
                                description="AST-based static analyzer with AI commentary.")
    sub = p.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory.")
    scan.add_argument("path", help="Path to a .py file or a directory.")
    scan.add_argument("--report", help="Write HTML report to this path.")
    scan.add_argument("--json", help="Write JSON report to this path.")
    scan.add_argument("--no-ai", action="store_true", help="Skip AI augmentation.")
    scan.add_argument("--fail-on-blocking", action="store_true",
                      help="Exit 2 if any CRITICAL/HIGH finding present (for CI).")
    scan.set_defaults(func=cmd_scan)

    lst = sub.add_parser("list-rules", help="List built-in detection rules.")
    lst.set_defaults(func=cmd_list_rules)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
