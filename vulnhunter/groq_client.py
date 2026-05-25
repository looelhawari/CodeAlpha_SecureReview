"""Thin Groq SDK wrapper."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterator

try:
    from groq import Groq
except ImportError:
    Groq = None  # type: ignore


class GroqError(RuntimeError):
    pass


@dataclass
class GroqClient:
    api_key: str | None
    model: str
    timeout_s: float = 45.0

    @classmethod
    def from_env(cls, api_key_env: str, model_env: str, default_model: str) -> "GroqClient":
        return cls(
            api_key=os.getenv(api_key_env) or os.getenv("GROQ_API_KEY"),
            model=os.getenv(model_env, default_model),
        )

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key) and Groq is not None

    def complete(self, prompt: str, *, system: str | None = None,
                 temperature: float = 0.3, max_tokens: int = 1200,
                 top_p: float = 1.0, reasoning_effort: str | None = None) -> str:
        return "".join(self.stream(
            prompt, system=system, temperature=temperature,
            max_tokens=max_tokens, top_p=top_p, reasoning_effort=reasoning_effort,
        ))

    def stream(self, prompt: str, *, system: str | None = None,
               temperature: float = 0.3, max_tokens: int = 1200,
               top_p: float = 1.0, reasoning_effort: str | None = None) -> Iterator[str]:
        if not self.is_configured:
            raise GroqError("Groq not configured. Set the project's API key in .env.")
        client = Groq(api_key=self.api_key, timeout=self.timeout_s)
        msgs = []
        if system:
            msgs.append({"role": "system", "content": system})
        msgs.append({"role": "user", "content": prompt})
        kwargs = dict(
            model=self.model, messages=msgs, temperature=temperature,
            max_completion_tokens=max_tokens, top_p=top_p, stream=True,
        )
        if reasoning_effort:
            kwargs["reasoning_effort"] = reasoning_effort
        try:
            stream = client.chat.completions.create(**kwargs)
        except Exception as e:
            raise GroqError(f"Groq API call failed: {e}") from e
        for chunk in stream:
            d = chunk.choices[0].delta.content
            if d:
                yield d
