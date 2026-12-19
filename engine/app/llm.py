"""Pluggable LLM providers for the Investigation Agent.

Three providers, chosen by SYNTHETIX_LLM_PROVIDER:
  * "template" (default) - no LLM. A deterministic analyst write-up built from the
    incident's structured facts. The system is fully functional with zero setup, and
    tests are reproducible.
  * "openai"   - any OpenAI-compatible /chat/completions endpoint (Groq, OpenRouter,
    OpenAI, a local llama.cpp server). Set base_url, api_key, model.
  * "ollama"   - a local Ollama server (default http://localhost:11434). Set model.

Every provider returns a plain string. The Investigation Agent asks for JSON and parses
it defensively, so a provider that "thinks out loud" around the JSON still works.
"""

from __future__ import annotations

import json
from typing import Protocol

import httpx

DEFAULT_TIMEOUT = 60.0


class LLMProvider(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class TemplateProvider:
    """No LLM: the caller supplies a deterministic fallback via complete()'s default path.

    It returns an empty string, which signals the Investigation Agent to use its built-in
    deterministic analysis instead of parsing a model response.
    """

    name = "template"

    def complete(self, system: str, user: str) -> str:  # noqa: ARG002
        return ""


class OpenAICompatibleProvider:
    """Works with Groq, OpenRouter, OpenAI, or any server exposing /chat/completions."""

    def __init__(self, base_url: str, api_key: str, model: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.name = f"openai:{model}"

    def complete(self, system: str, user: str) -> str:
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0.2,
            "response_format": {"type": "json_object"},
        }
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        with httpx.Client(timeout=DEFAULT_TIMEOUT) as client:
            r = client.post(url, json=payload, headers=headers)
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]


class OllamaProvider:
    """Local Ollama server."""

    def __init__(self, base_url: str, model: str):
        self.base_url = (base_url or "http://localhost:11434").rstrip("/")
        self.model = model
        self.name = f"ollama:{model}"

    def complete(self, system: str, user: str) -> str:
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.2},
        }
        with httpx.Client(timeout=DEFAULT_TIMEOUT) as client:
            r = client.post(url, json=payload)
            r.raise_for_status()
            return r.json()["message"]["content"]


def make_provider(settings) -> LLMProvider:
    provider = (settings.llm_provider or "template").lower()
    if provider == "openai":
        if not (settings.llm_base_url and settings.llm_api_key and settings.llm_model):
            raise ValueError("openai provider needs SYNTHETIX_LLM_BASE_URL, _API_KEY and _MODEL")
        return OpenAICompatibleProvider(settings.llm_base_url, settings.llm_api_key, settings.llm_model)
    if provider == "ollama":
        if not settings.llm_model:
            raise ValueError("ollama provider needs SYNTHETIX_LLM_MODEL")
        return OllamaProvider(settings.llm_base_url, settings.llm_model)
    return TemplateProvider()


def extract_json(text: str) -> dict:
    """Parse a JSON object from a model response, tolerating surrounding prose/code fences."""
    text = text.strip()
    if not text:
        raise ValueError("empty response")
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return json.loads(text[start : end + 1])
    raise ValueError("no JSON object found in response")
