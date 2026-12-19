"""Synthetix-SOC engine API.

Phase 3 scope: receive Wazuh alerts, store them, and let the dashboard and agents read them.

Run locally:   uvicorn app.main:app --reload            (from the engine/ folder)
API docs:      http://127.0.0.1:8000/docs
"""

import logging
import secrets
from collections import Counter
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__
from app.config import get_settings
from app.db import make_session_factory
from app.models import Alert
from app.normalize import normalize_wazuh_alert

log = logging.getLogger("synthetix.engine")

SUMMARY_FIELDS = (
    "id", "wazuh_id", "timestamp", "agent_name", "rule_id", "rule_level", "rule_description",
    "category", "src_ip", "dst_user", "mitre_ids", "mitre_techniques", "fim_path",
)


def _summary(a: Alert) -> dict[str, Any]:
    return {f: getattr(a, f) for f in SUMMARY_FIELDS}


def _severity_band(level: int) -> str:
    # Same bands as the Wazuh dashboard.
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    return "low"


def create_app(database_url: str | None = None, ingest_token: str | None = None) -> FastAPI:
    settings = get_settings()
    db_url = database_url or settings.database_url
    token = settings.ingest_token if ingest_token is None else ingest_token
    session_factory = make_session_factory(db_url)

    app = FastAPI(title="Synthetix-SOC Engine", version=__version__)

    def get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/api/v1/alerts", status_code=201)
    async def ingest_alert(
        request: Request,
        response: Response,
        x_synthetix_token: str | None = Header(default=None),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not token:
            raise HTTPException(503, "Ingest token not configured on the engine (SYNTHETIX_INGEST_TOKEN).")
        if not x_synthetix_token or not secrets.compare_digest(x_synthetix_token, token):
            raise HTTPException(401, "Invalid or missing X-Synthetix-Token header.")

        try:
            payload = await request.json()
        except ValueError:
            raise HTTPException(400, "Body is not valid JSON.")
        if not isinstance(payload, dict):
            raise HTTPException(400, "Body must be a JSON object (one Wazuh alert).")
        try:
            fields = normalize_wazuh_alert(payload)
        except ValueError as exc:
            raise HTTPException(422, str(exc))

        existing = db.scalar(select(Alert).where(Alert.wazuh_id == fields["wazuh_id"]))
        if existing:
            response.status_code = 200  # already stored; nothing new created
            return {"status": "duplicate", "id": existing.id}

        alert = Alert(**fields)
        db.add(alert)
        db.commit()
        log.info("stored alert %s rule=%s level=%s", alert.id, alert.rule_id, alert.rule_level)
        return {"status": "stored", "id": alert.id, "category": alert.category}

    @app.get("/api/v1/alerts")
    def list_alerts(
        limit: int = Query(50, ge=1, le=500),
        min_level: int = Query(0, ge=0, le=16),
        agent: str | None = None,
        category: str | None = None,
        src_ip: str | None = None,
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        stmt = select(Alert).where(Alert.rule_level >= min_level)
        if agent:
            stmt = stmt.where(Alert.agent_name == agent)
        if category:
            stmt = stmt.where(Alert.category == category)
        if src_ip:
            stmt = stmt.where(Alert.src_ip == src_ip)
        stmt = stmt.order_by(Alert.timestamp.desc(), Alert.id.desc()).limit(limit)
        return [_summary(a) for a in db.scalars(stmt)]

    @app.get("/api/v1/alerts/{alert_id}")
    def get_alert(alert_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
        alert = db.get(Alert, alert_id)
        if not alert:
            raise HTTPException(404, "Alert not found.")
        detail = _summary(alert)
        detail.update(
            agent_id=alert.agent_id, agent_ip=alert.agent_ip, rule_groups=alert.rule_groups,
            mitre_tactics=alert.mitre_tactics, location=alert.location, full_log=alert.full_log,
            fim_event=alert.fim_event, fim_diff=alert.fim_diff, received_at=alert.received_at,
            raw=alert.raw,
        )
        return detail

    @app.get("/api/v1/stats")
    def stats(db: Session = Depends(get_db)) -> dict[str, Any]:
        alerts = list(db.scalars(select(Alert)))
        return {
            "total": len(alerts),
            "by_category": dict(Counter(a.category for a in alerts)),
            "by_severity": dict(Counter(_severity_band(a.rule_level) for a in alerts)),
            "top_src_ips": Counter(a.src_ip for a in alerts if a.src_ip).most_common(5),
        }

    return app


app = create_app()
