"""AI augmentation for findings: explain + suggest a fix."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from vulnhunter.groq_client import GroqClient, GroqError
from vulnhunter.rules.base import Finding

DEFAULT_MODEL = "qwen/qwen3-32b"

ANALYST_SYSTEM = """You are VulnHunter AI, a senior application-security engineer.
For each vulnerability finding you are given, you write:

EXPLANATION: 2-4 sentences explaining the bug, why it's exploitable, and a
concrete attacker scenario.

FIX: a short code patch (5-15 lines) showing the safe replacement. Use a
proper code fence. Do not invent unrelated APIs. Keep the patch local to
the snippet shown.

Be exact. Never speculate beyond what the snippet shows. If the snippet is
ambiguous, say so in EXPLANATION."""


def _client() -> GroqClient:
    return GroqClient.from_env(
        api_key_env="VULNHUNTER_GROQ_API_KEY",
        model_env="VULNHUNTER_GROQ_MODEL",
        default_model=DEFAULT_MODEL,
    )


def augment_findings(findings: list[Finding], max_workers: int = 4) -> list[Finding]:
    """Mutates each finding with ai_explanation and ai_fix. Safe to call when
    AI is disabled — returns the list unchanged with an offline marker."""
    client = _client()
    if not client.is_configured:
        for f in findings:
            f.ai_explanation = "(AI offline — set VULNHUNTER_GROQ_API_KEY in .env)"
        return findings

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_augment_one, client, f): f for f in findings}
        for fut in as_completed(futures):
            try:
                fut.result()  # mutation happens in _augment_one
            except Exception as e:
                f = futures[fut]
                f.ai_explanation = f"(AI error: {e})"
    return findings


def _augment_one(client: GroqClient, f: Finding) -> None:
    prompt = (
        f"Rule: {f.rule_id} {f.rule_name} ({f.cwe}, severity={f.severity})\n"
        f"File: {f.file}:{f.line}\n"
        f"Message: {f.message}\n"
        f"Fix hint: {f.fix_hint}\n\n"
        f"Snippet:\n```python\n{f.snippet}\n```\n\n"
        "Respond with two sections labelled exactly 'EXPLANATION:' and 'FIX:'."
    )
    try:
        text = client.complete(prompt, system=ANALYST_SYSTEM,
                               temperature=0.2, max_tokens=900,
                               reasoning_effort="default")
    except GroqError as e:
        f.ai_explanation = f"(AI error: {e})"
        return

    explanation, fix = _split_response(text)
    f.ai_explanation = explanation
    f.ai_fix = fix


def _split_response(text: str) -> tuple[str, str]:
    # Strip Qwen-style <think>...</think> blocks if present.
    import re
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    parts = text.split("FIX:", 1)
    if len(parts) == 2:
        exp = parts[0].replace("EXPLANATION:", "").strip()
        fix = parts[1].strip()
    else:
        exp = text.strip()
        fix = ""
    return exp, fix
