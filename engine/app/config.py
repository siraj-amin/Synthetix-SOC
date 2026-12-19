"""Runtime settings, read from environment variables (see engine/.env.example)."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    ingest_token: str


def get_settings() -> Settings:
    return Settings(
        database_url=os.getenv("SYNTHETIX_DATABASE_URL", "sqlite:///./synthetix.db"),
        ingest_token=os.getenv("SYNTHETIX_INGEST_TOKEN", ""),
    )
