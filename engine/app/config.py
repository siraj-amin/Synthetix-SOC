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
    # --- Response Agent ---
    # executor: "simulate" (default; records what it WOULD do, safe) or "wazuh" (real Active Response).
    response_executor: str
    # Governance zone: 1 = all manual, 2 = low-risk auto / high-risk manual, 3 = mostly auto.
    governance_zone: int
    # IPs and hosts that must never be auto-blocked/isolated (admin/home IP, the SOC server).
    protected_ips: tuple[str, ...]
    protected_hosts: tuple[str, ...]
    # Executed blocks auto-expire after this many minutes (0 = never).
    auto_unblock_minutes: int
    # Wazuh API, used only by the "wazuh" executor.
    wazuh_api_url: str
    wazuh_api_user: str
    wazuh_api_password: str


def get_settings() -> Settings:
    return Settings(
        database_url=os.getenv("SYNTHETIX_DATABASE_URL", "sqlite:///./synthetix.db"),
        ingest_token=os.getenv("SYNTHETIX_INGEST_TOKEN", ""),
        llm_provider=os.getenv("SYNTHETIX_LLM_PROVIDER", "template").strip().lower(),
        llm_base_url=os.getenv("SYNTHETIX_LLM_BASE_URL", "").strip(),
        llm_api_key=os.getenv("SYNTHETIX_LLM_API_KEY", "").strip(),
        llm_model=os.getenv("SYNTHETIX_LLM_MODEL", "").strip(),
        auto_investigate=os.getenv("SYNTHETIX_AUTO_INVESTIGATE", "").strip().lower() in {"1", "true", "yes"},
        response_executor=os.getenv("SYNTHETIX_RESPONSE_EXECUTOR", "simulate").strip().lower(),
        governance_zone=_int(os.getenv("SYNTHETIX_GOVERNANCE_ZONE"), 2, lo=1, hi=3),
        protected_ips=_csv(os.getenv("SYNTHETIX_PROTECTED_IPS"), default=("192.168.56.1",)),
        protected_hosts=_csv(os.getenv("SYNTHETIX_PROTECTED_HOSTS"), default=("synthetix-soc-server",)),
        auto_unblock_minutes=_int(os.getenv("SYNTHETIX_AUTO_UNBLOCK_MINUTES"), 60, lo=0, hi=10080),
        wazuh_api_url=os.getenv("SYNTHETIX_WAZUH_API_URL", "").strip(),
        wazuh_api_user=os.getenv("SYNTHETIX_WAZUH_API_USER", "").strip(),
        wazuh_api_password=os.getenv("SYNTHETIX_WAZUH_API_PASSWORD", "").strip(),
    )


def _int(value, default, lo=None, hi=None):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def _csv(value, default=()):
    if not value:
        return tuple(default)
    return tuple(p.strip() for p in value.split(",") if p.strip())
