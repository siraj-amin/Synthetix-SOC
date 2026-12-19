"""Database tables."""

from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Alert(Base):
    """One Wazuh alert, normalised for the agents, with the original JSON kept in `raw`."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    wazuh_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    agent_id: Mapped[str | None] = mapped_column(String(16))
    agent_name: Mapped[str | None] = mapped_column(String(128), index=True)
    agent_ip: Mapped[str | None] = mapped_column(String(64))

    rule_id: Mapped[str | None] = mapped_column(String(16), index=True)
    rule_level: Mapped[int] = mapped_column(Integer, default=0, index=True)
    rule_description: Mapped[str | None] = mapped_column(Text)
    rule_groups: Mapped[list] = mapped_column(JSON, default=list)

    mitre_ids: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    mitre_tactics: Mapped[list] = mapped_column(JSON, default=list)

    category: Mapped[str] = mapped_column(String(32), index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    dst_user: Mapped[str | None] = mapped_column(String(128))
    location: Mapped[str | None] = mapped_column(String(256))
    full_log: Mapped[str | None] = mapped_column(Text)

    fim_path: Mapped[str | None] = mapped_column(Text)
    fim_event: Mapped[str | None] = mapped_column(String(32))
    fim_diff: Mapped[str | None] = mapped_column(Text)

    raw: Mapped[dict] = mapped_column(JSON)
