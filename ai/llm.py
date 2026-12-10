"""LLM backends.

  ollama     (default) free, local, offline - `lab up ai` runs Ollama in Docker on your GPU.
             Model: qwen2.5-coder:7b (override with LAB_AI_MODEL).
  anthropic  Claude via the official SDK. Sign in once with `ant auth login` (or set
             ANTHROPIC_API_KEY). Model claude-opus-5-5 (override with LAB_AI_MODEL).
             Paid per token - only used when you choose it or Ollama is not running.

Choose with --backend or LAB_AI_BACKEND=ollama|anthropic|auto (auto = Ollama if reachable).
"""
from __future__ import annotations

import os
from pathlib import Path

import requests

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("LAB_AI_MODEL", "qwen2.5-coder:7b")
CLAUDE_MODEL = os.environ.get("LAB_AI_CLAUDE_MODEL", "claude-opus-5-5")


class LLMError(RuntimeError):
    pass


class Ollama:
    name = "ollama"

    def __init__(self, model: str | None = None):
        self.model = model or OLLAMA_MODEL

    def available(self) -> bool:
        try:
            tags = requests.get(f"{OLLAMA_URL}/api/tags", timeout=3).json()
            return any(m["name"] == self.model or m["name"].split(":")[0] == self.model for m in tags.get("models", []))
        except (requests.RequestException, ValueError):
            return False

    def ensure_model(self) -> None:
        if not self.available():
            print(f"Downloading {self.model} into Ollama (first use only, a few GB)...")
            r = requests.post(f"{OLLAMA_URL}/api/pull", json={"model": self.model, "stream": False}, timeout=3600)
            r.raise_for_status()

    def chat(self, system: str, messages: list[dict], max_tokens: int = 2048, attempt: int = 1) -> str:
        # first answer deterministic (same question -> same answer); re-asks get a little randomness so the
        # model can climb out of a wrong idea instead of repeating it
        temp, seed = (0, 42) if attempt <= 1 else (0.5, 42 + attempt)
        try:
            r = requests.post(f"{OLLAMA_URL}/api/chat", timeout=600, json={
                "model": self.model, "stream": False,
                "messages": [{"role": "system", "content": system}] + messages,
                "options": {"temperature": temp, "seed": seed, "num_predict": max_tokens, "num_ctx": 8192}})
            r.raise_for_status()
        except requests.RequestException as e:
            raise LLMError(f"Ollama request failed ({e}). Start it with: lab up ai") from e
        return r.json()["message"]["content"]


class Claude:
    """Claude via the official `anthropic` SDK."""

    name = "anthropic"

    def __init__(self, model: str | None = None):
        self.model = model or CLAUDE_MODEL

    @staticmethod
    def has_credentials() -> bool:
        if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
            return True
        return (Path.home() / ".config" / "anthropic").exists()  # `ant auth login` profile

    def available(self) -> bool:
        try:
            import anthropic  # noqa: F401
        except ImportError:
            return False
        return self.has_credentials()

    def chat(self, system: str, messages: list[dict], max_tokens: int = 16000, attempt: int = 1) -> str:
        import anthropic
        client = anthropic.Anthropic()
        try:
            # Opus 5.5: thinking is always on (no `thinking` param); effort set explicitly.
            # Server-side refusal fallbacks are opted in by default (re-runs a declined request on
            # another model inside the same call) - security content can trip safety classifiers.
            resp = client.beta.messages.create(
                model=self.model, max_tokens=max_tokens, system=system, messages=messages,
                output_config={"effort": "medium"},
                betas=["server-side-fallback-2026-07-01"], fallbacks="default")
        except anthropic.AuthenticationError as e:
            raise LLMError("Claude credentials rejected: run `ant auth login` (or set ANTHROPIC_API_KEY)") from e
        except anthropic.RateLimitError as e:
            raise LLMError("Claude API rate limit reached - try again shortly") from e
        except anthropic.APIStatusError as e:
            raise LLMError(f"Claude API error {e.status_code}: {e.message}") from e
        except anthropic.APIConnectionError as e:
            raise LLMError("Could not reach the Claude API (network)") from e
        if resp.stop_reason == "refusal":
            cat = resp.stop_details.category if resp.stop_details else None
            raise LLMError(f"Claude declined this request (category: {cat}). Rephrase it, or use the local backend.")
        return "".join(b.text for b in resp.content if b.type == "text")


def available_backend(preference: str | None = None, model: str | None = None):
    pref = (preference or os.environ.get("LAB_AI_BACKEND", "auto")).lower()
    if pref in ("ollama", "auto"):
        o = Ollama(model)
        try:
            requests.get(f"{OLLAMA_URL}/api/tags", timeout=3)
            reachable = True
        except requests.RequestException:
            reachable = False
        if reachable:
            return o
        if pref == "ollama":
            return None
    if pref in ("anthropic", "auto"):
        c = Claude(model if pref == "anthropic" else None)
        if c.available():
            return c
    return None


def get_backend(preference: str | None = None, model: str | None = None):
    b = available_backend(preference, model)
    if b is None:
        raise LLMError("No AI backend available. Free/local: `lab up ai` (Ollama). "
                       "Claude: `ant auth login`   # or set ANTHROPIC_API_KEY")
    if isinstance(b, Ollama):
        b.ensure_model()
    return b
