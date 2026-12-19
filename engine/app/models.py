"""Database tables."""

from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text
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

    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), index=True, nullable=True)


class Incident(Base):
    """A group of related alerts: same attacker (or same host, for local events) within a time window."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_name: Mapped[str | None] = mapped_column(String(128), index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open|acknowledged|resolved

    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    max_level: Mapped[int] = mapped_column(Integer, default=0)

    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(16), default="low", index=True)
    stages: Mapped[list] = mapped_column(JSON, default=list)        # kill-chain stages in order seen
    categories: Mapped[list] = mapped_column(JSON, default=list)
    mitre_ids: Mapped[list] = mapped_column(JSON, default=list)
    users: Mapped[list] = mapped_column(JSON, default=list)
    flags: Mapped[list] = mapped_column(JSON, default=list)          # e.g. successful_access, persistence
    title: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[str | None] = mapped_column(Text)
    score_reasons: Mapped[list] = mapped_column(JSON, default=list)  # explainability: why this score
    rule_counts: Mapped[dict] = mapped_column(JSON, default=dict)    # "rule_id|level|description" -> count

    # Investigation Agent output (v0.3.0)
    assessment: Mapped[str | None] = mapped_column(String(32))       # true_positive | needs_review | ...
    confidence: Mapped[int | None] = mapped_column(Integer)         # 0-100
    analysis: Mapped[str | None] = mapped_column(Text)             # analyst-style narrative
    recommended_actions: Mapped[list] = mapped_column(JSON, default=list)
    investigated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    llm_provider: Mapped[str | None] = mapped_column(String(64))
    llm_model: Mapped[str | None] = mapped_column(String(128))

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class Action(Base):
    """A recommended response action and its lifecycle (the Response Agent operates on these)."""

    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    action: Mapped[str] = mapped_column(String(32), index=True)       # vocabulary (block_ip, ...)
    target: Mapped[str | None] = mapped_column(String(256))
    rationale: Mapped[str | None] = mapped_column(Text)
    risk: Mapped[str] = mapped_column(String(8), default="medium")
    requires_approval: Mapped[bool] = mapped_column(default=True)

    # pending | auto_executed | executed | rejected | failed | rolled_back | blocked_by_policy
    status: Mapped[str] = mapped_column(String(24), default="pending", index=True)
    policy_note: Mapped[str | None] = mapped_column(Text)             # why blocked / auto / manual
    result: Mapped[str | None] = mapped_column(Text)
    decided_by: Mapped[str | None] = mapped_column(String(64))

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class AuditEntry(Base):
    """Append-only, hash-chained audit log: each entry hashes the previous one, so any
    tampering with history is detectable (tamper-evident)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    action_id: Mapped[int | None] = mapped_column(Integer, index=True)
    incident_id: Mapped[int | None] = mapped_column(Integer, index=True)
    event: Mapped[str] = mapped_column(String(32))                    # recommended|approved|executed|...
    actor: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[str | None] = mapped_column(Text)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), index=True)
