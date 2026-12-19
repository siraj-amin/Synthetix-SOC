"""Runtime settings, read from environment variables (see engine/.env.example)."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    ingest_token: str
    # LLM for the Investigation Agent. provider: "template" (no LLM, default),
    # "openai" (any OpenAI-compatible chat API: Groq, OpenRouter, OpenAI, local llama.cpp),
    # or "ollama" (local Ollama server).
    llm_provider: str
    llm_base_url: str
    llm_api_key: str
    llm_model: str
    # Investigate high/critical incidents automatically as alerts arrive. Off by default so
    # alert floods never block ingestion; the dashboard can trigger investigation on demand.
    auto_investigate: bool


def get_settings() -> Settings:
    return Settings(
        database_url=os.getenv("SYNTHETIX_DATABASE_URL", "sqlite:///./synthetix.db"),
        ingest_token=os.getenv("SYNTHETIX_INGEST_TOKEN", ""),
        llm_provider=os.getenv("SYNTHETIX_LLM_PROVIDER", "template").strip().lower(),
        llm_base_url=os.getenv("SYNTHETIX_LLM_BASE_URL", "").strip(),
        llm_api_key=os.getenv("SYNTHETIX_LLM_API_KEY", "").strip(),
        llm_model=os.getenv("SYNTHETIX_LLM_MODEL", "").strip(),
        auto_investigate=os.getenv("SYNTHETIX_AUTO_INVESTIGATE", "").strip().lower() in {"1", "true", "yes"},
    )
