"""HTML + JSON reporters for VulnHunter findings."""
from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from vulnhunter.rules.base import Finding

SEVERITY_COLORS = {
    "critical": "#c0392b",
    "high": "#e67e22",
    "medium": "#f1c40f",
    "low": "#3498db",
    "info": "#7f8c8d",
}


def write_json(path: str, findings: list[Finding], meta: dict | None = None) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "meta": meta or {},
        "summary": _summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


def write_html(path: str, findings: list[Finding], meta: dict | None = None) -> None:
    summary = _summary(findings)
    rows = "\n".join(_render_finding(f, i) for i, f in enumerate(findings))
    counts_html = "".join(
        f'<span class="pill" style="background:{SEVERITY_COLORS.get(s, "#666")}">'
        f'{s.upper()}: {n}</span>'
        for s, n in summary["by_severity"].items()
    )
    body = HTML_TEMPLATE.format(
        title="VulnHunter Report",
        generated=datetime.now(timezone.utc).isoformat(),
        target=html.escape(str((meta or {}).get("target", "?"))),
        total=summary["total"],
        counts=counts_html,
        rows=rows or '<p style="color:#888">No findings.</p>',
    )
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(body, encoding="utf-8")


def _summary(findings: list[Finding]) -> dict:
    by_sev = Counter(f.severity for f in findings)
    by_rule = Counter(f.rule_id for f in findings)
    return {
        "total": len(findings),
        "by_severity": dict(by_sev),
        "by_rule": dict(by_rule),
    }


def _render_finding(f: Finding, idx: int) -> str:
    color = SEVERITY_COLORS.get(f.severity, "#666")
    ai_block = ""
    if f.ai_explanation or f.ai_fix:
        ai_block = f"""
        <div class="ai">
          <h4>AI analysis</h4>
          <p>{html.escape(f.ai_explanation)}</p>
          {f'<h4>Suggested fix</h4><pre><code>{html.escape(f.ai_fix)}</code></pre>' if f.ai_fix else ''}
        </div>"""
    return f"""
    <div class="finding">
      <div class="head">
        <span class="badge" style="background:{color}">{f.severity.upper()}</span>
        <span class="rule-id">{html.escape(f.rule_id)}</span>
        <span class="rule-name">{html.escape(f.rule_name)}</span>
        <span class="cwe"><a href="https://cwe.mitre.org/data/definitions/{f.cwe.replace('CWE-','')}" target="_blank">{html.escape(f.cwe)}</a></span>
      </div>
      <div class="meta">
        <code>{html.escape(f.file)}:{f.line}</code>
      </div>
      <p class="message">{html.escape(f.message)}</p>
      <pre><code>{html.escape(f.snippet)}</code></pre>
      <p class="hint"><strong>Fix hint:</strong> {html.escape(f.fix_hint)}</p>
      {ai_block}
    </div>"""


HTML_TEMPLATE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"/><title>{title}</title>
<style>
  body {{ font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
    background: #1a1f25; color: #e7eef5; margin: 0; padding: 24px; }}
  h1 {{ margin-top: 0; }}
  .summary {{ background: #232c36; border: 1px solid #2c3743;
    padding: 16px; border-radius: 8px; margin-bottom: 20px; }}
  .pill {{ display: inline-block; padding: 4px 10px; border-radius: 4px;
    color: #fff; font-weight: 700; font-size: 12px; margin-right: 8px; }}
  .finding {{ background: #232c36; border: 1px solid #2c3743;
    border-left: 4px solid #555;
    border-radius: 8px; padding: 14px 18px; margin: 14px 0; }}
  .head {{ display: flex; align-items: center; gap: 10px;
    margin-bottom: 6px; flex-wrap: wrap; }}
  .badge {{ padding: 2px 8px; border-radius: 3px; color: #fff;
    font-size: 11px; font-weight: 700; letter-spacing: .5px; }}
  .rule-id {{ color: #4cc9f0; font-family: monospace; font-weight: 700; }}
  .rule-name {{ font-weight: 600; }}
  .cwe a {{ color: #aaa; font-size: 12px; text-decoration: none; }}
  .meta code {{ color: #ffb454; }}
  .message {{ margin: 8px 0; }}
  .hint {{ color: #8da0b3; font-size: 13px; }}
  pre {{ background: #0f1419; padding: 10px; border-radius: 6px;
    overflow-x: auto; }}
  code {{ font-family: "SF Mono", Menlo, Consolas, monospace; font-size: 12px; }}
  .ai {{ background: #1a2128; border-top: 1px dashed #2c3743;
    margin-top: 12px; padding-top: 12px; }}
  .ai h4 {{ color: #4cc9f0; margin: 6px 0; font-size: 13px;
    text-transform: uppercase; letter-spacing: 1px; }}
  .ai p {{ margin: 6px 0; line-height: 1.55; }}
  small {{ color: #8da0b3; }}
</style></head>
<body>
  <h1>VulnHunter Report</h1>
  <div class="summary">
    <div><strong>Target:</strong> <code>{target}</code></div>
    <div><strong>Generated:</strong> {generated}</div>
    <div style="margin-top:10px"><strong>Findings:</strong> {total} &mdash; {counts}</div>
  </div>
  {rows}
  <p><small>Powered by VulnHunter &middot; AST analysis with AI-augmented
  explanations.</small></p>
</body></html>"""
