"""Synthetix-SOC engine API.

Receives Wazuh alerts, stores them, and groups them into scored, explained incidents
(Incident Builder) for the dashboard and the agents.

Run locally:   uvicorn app.main:app --reload            (from the engine/ folder)
API docs:      http://127.0.0.1:8000/docs
"""

import logging
import secrets
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from sqlalchemy.orm import Session

from pydantic import BaseModel

from app import __version__
from app.config import get_settings
from app.correlation import STAGE_LABELS, assign_alert, rebuild_all, severity_at_least, top_rules
from app.db import make_session_factory
from app.investigation import investigate
from app.models import Alert, Incident
from app.normalize import normalize_wazuh_alert

log = logging.getLogger("synthetix.engine")

SUMMARY_FIELDS = (
    "id", "wazuh_id", "timestamp", "agent_name", "rule_id", "rule_level", "rule_description",
    "category", "src_ip", "dst_user", "mitre_ids", "mitre_techniques", "fim_path", "incident_id",
)
INCIDENT_FIELDS = (
    "id", "title", "severity", "risk_score", "status", "agent_name", "src_ip", "first_seen",
    "last_seen", "alert_count", "max_level", "stages", "mitre_ids", "users", "flags",
    "assessment", "confidence", "investigated_at",
)
VALID_STATUSES = {"open", "acknowledged", "resolved"}


def _store_investigation(inc: Incident, result: dict) -> None:
    inc.assessment = result["assessment"]
    inc.confidence = result["confidence"]
    inc.analysis = result["analysis"]
    inc.recommended_actions = result["recommended_actions"]
    inc.investigated_at = result["investigated_at"]
    inc.llm_provider = result["provider"]
    inc.llm_model = result["model"]


class IncidentUpdate(BaseModel):
    status: str


def _summary(a: Alert) -> dict[str, Any]:
    return {f: getattr(a, f) for f in SUMMARY_FIELDS}


def _incident_summary(i: Incident) -> dict[str, Any]:
    d = {f: getattr(i, f) for f in INCIDENT_FIELDS}
    d["stage_labels"] = [STAGE_LABELS.get(s, s) for s in (i.stages or [])]
    return d


def _severity_band(level: int) -> str:
    # Same bands as the Wazuh dashboard.
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    return "low"


def create_app(database_url: str | None = None, ingest_token: str | None = None,
               settings=None) -> FastAPI:
    settings = settings or get_settings()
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

    def require_token(x_synthetix_token: str | None = Header(default=None)) -> None:
        if not token:
            raise HTTPException(503, "Ingest token not configured on the engine (SYNTHETIX_INGEST_TOKEN).")
        if not x_synthetix_token or not secrets.compare_digest(x_synthetix_token, token):
            raise HTTPException(401, "Invalid or missing X-Synthetix-Token header.")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/api/v1/alerts", status_code=201, dependencies=[Depends(require_token)])
    async def ingest_alert(
        request: Request,
        response: Response,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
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
        db.flush()
        incident = assign_alert(db, alert)
        # Auto-investigate high/critical incidents. The template provider is free, so it can
        # refresh every time; a paid LLM runs only once per incident to avoid flood costs.
        should_investigate = (
            incident and settings.auto_investigate and incident.severity in {"high", "critical"}
            and (settings.llm_provider == "template" or incident.investigated_at is None)
        )
        if should_investigate:
            try:
                _store_investigation(incident, investigate(incident, settings))
            except Exception:  # noqa: BLE001 - ingestion must never fail because of investigation
                log.exception("auto-investigation failed for incident %s", incident.id)
        db.commit()
        log.info("stored alert %s rule=%s level=%s incident=%s",
                 alert.id, alert.rule_id, alert.rule_level, incident.id if incident else None)
        return {
            "status": "stored",
            "id": alert.id,
            "category": alert.category,
            "incident_id": incident.id if incident else None,
        }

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

    @app.get("/api/v1/incidents")
    def list_incidents(
        limit: int = Query(50, ge=1, le=500),
        status: str | None = None,
        min_severity: str = Query("low", pattern="^(low|medium|high|critical)$"),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        stmt = select(Incident)
        if status:
            stmt = stmt.where(Incident.status == status)
        incidents = [i for i in db.scalars(stmt) if severity_at_least(i.severity, min_severity)]
        incidents.sort(key=lambda i: (i.status == "resolved", -(i.risk_score or 0), -(i.id or 0)))
        return [_incident_summary(i) for i in incidents[:limit]]

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
        inc = db.get(Incident, incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found.")
        # The most important alerts first (highest level), capped so huge incidents stay fast.
        alerts = db.scalars(
            select(Alert).where(Alert.incident_id == inc.id)
            .order_by(Alert.rule_level.desc(), Alert.timestamp, Alert.id).limit(200)
        ).all()
        detail = _incident_summary(inc)
        detail.update(
            summary=inc.summary,
            score_reasons=inc.score_reasons,
            categories=inc.categories,
            rule_breakdown=top_rules(inc),
            alerts=[_summary(a) for a in alerts],
            investigation={
                "assessment": inc.assessment,
                "confidence": inc.confidence,
                "analysis": inc.analysis,
                "recommended_actions": inc.recommended_actions or [],
                "investigated_at": inc.investigated_at,
                "provider": inc.llm_provider,
                "model": inc.llm_model,
            } if inc.investigated_at else None,
        )
        return detail

    @app.post("/api/v1/incidents/{incident_id}/investigate", dependencies=[Depends(require_token)])
    def run_investigation(incident_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
        inc = db.get(Incident, incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found.")
        _store_investigation(inc, investigate(inc, settings))
        db.commit()
        return {
            "id": inc.id,
            "assessment": inc.assessment,
            "confidence": inc.confidence,
            "analysis": inc.analysis,
            "recommended_actions": inc.recommended_actions,
            "provider": inc.llm_provider,
            "model": inc.llm_model,
        }

    @app.get("/api/v1/actions")
    def pending_actions(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        """Recommended actions from open, investigated incidents — feeds the Governance tab."""
        out = []
        stmt = select(Incident).where(Incident.status != "resolved", Incident.investigated_at.isnot(None))
        for inc in db.scalars(stmt):
            for a in (inc.recommended_actions or []):
                out.append({
                    "incident_id": inc.id,
                    "incident_title": inc.title,
                    "severity": inc.severity,
                    **a,
                })
        out.sort(key=lambda a: (not a.get("requires_approval"), a.get("risk") != "high"))
        return out

    @app.patch("/api/v1/incidents/{incident_id}", dependencies=[Depends(require_token)])
    def update_incident(incident_id: int, body: IncidentUpdate, db: Session = Depends(get_db)) -> dict[str, Any]:
        if body.status not in VALID_STATUSES:
            raise HTTPException(422, f"status must be one of {sorted(VALID_STATUSES)}")
        inc = db.get(Incident, incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found.")
        inc.status = body.status
        db.commit()
        return _incident_summary(inc)

    @app.post("/api/v1/incidents/rebuild", dependencies=[Depends(require_token)])
    def rebuild_incidents(db: Session = Depends(get_db)) -> dict[str, int]:
        return {"incidents": rebuild_all(db)}

    @app.get("/api/v1/stats")
    def stats(db: Session = Depends(get_db)) -> dict[str, Any]:
        alerts = list(db.scalars(select(Alert)))
        incidents = list(db.scalars(select(Incident)))
        correlated = sum(1 for a in alerts if a.incident_id)
        return {
            "total": len(alerts),
            "by_category": dict(Counter(a.category for a in alerts)),
            "by_severity": dict(Counter(_severity_band(a.rule_level) for a in alerts)),
            "top_src_ips": Counter(a.src_ip for a in alerts if a.src_ip).most_common(5),
            "incidents": {
                "total": len(incidents),
                "open": sum(1 for i in incidents if i.status != "resolved"),
                "by_severity": dict(Counter(i.severity for i in incidents)),
                "alerts_correlated": correlated,
                # alert-fatigue metric: how many raw alerts an analyst no longer reads one by one
                "alerts_per_incident": round(correlated / len(incidents), 1) if incidents else 0,
            },
        }

    # Serve the built React dashboard (repo-root/dist) if it exists, so one SSH tunnel to
    # port 8000 gives both the UI and its same-origin API. Mounted last, so /api and /docs win.
    dist = Path(__file__).resolve().parents[2] / "dist"
    if dist.is_dir():
        app.mount("/", StaticFiles(directory=str(dist), html=True), name="dashboard")
        log.info("serving dashboard from %s", dist)

    return app


app = create_app()
