"""Response Agent: turn recommended actions into guarded, approved, audited operations.

Lifecycle of an Action:
    recommended -> (policy) -> pending (manual) | auto_executed (auto) | blocked_by_policy
    pending -> approve -> executed | failed
    pending -> reject  -> rejected
    executed/auto_executed -> rollback -> rolled_back
Executed blocks may carry an expiry (auto-unblock).

Execution goes through a pluggable executor:
  * SimulationExecutor (default): records what it WOULD do. Safe, testable, demo-friendly.
  * WazuhExecutor: calls the Wazuh API Active Response (real firewall-drop, etc.).

Every transition is written to a hash-chained audit log (see app.models.AuditEntry).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Action, AuditEntry, Incident
from app.policy import Policy, evaluate, policy_from_settings

ROLLBACKABLE = {"block_ip", "disable_user", "isolate_host", "take_webpage_offline", "remove_from_sudo"}


# --------------------------------------------------------------------------- audit (hash chain)

def _iso(dt: datetime) -> str:
    """Stable UTC isoformat that survives the SQLite round-trip (naive == UTC here)."""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.isoformat(timespec="microseconds")


def _payload(at: datetime, event, action_id, incident_id, actor, detail) -> str:
    return json.dumps(
        {"at": _iso(at), "event": event, "action_id": action_id,
         "incident_id": incident_id, "actor": actor, "detail": detail},
        sort_keys=True,
    )


def _audit(db: Session, event: str, *, action_id=None, incident_id=None, actor=None, detail=None) -> AuditEntry:
    prev = db.scalars(select(AuditEntry).order_by(AuditEntry.id.desc()).limit(1)).first()
    prev_hash = prev.entry_hash if prev else "0" * 64
    at = datetime.now(timezone.utc)
    entry_hash = hashlib.sha256(
        (prev_hash + _payload(at, event, action_id, incident_id, actor, detail)).encode()
    ).hexdigest()
    entry = AuditEntry(at=at, event=event, action_id=action_id, incident_id=incident_id,
                       actor=actor, detail=detail, prev_hash=prev_hash, entry_hash=entry_hash)
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session) -> bool:
    prev_hash = "0" * 64
    for e in db.scalars(select(AuditEntry).order_by(AuditEntry.id)):
        expected = hashlib.sha256(
            (prev_hash + _payload(e.at, e.event, e.action_id, e.incident_id, e.actor, e.detail)).encode()
        ).hexdigest()
        if e.prev_hash != prev_hash or e.entry_hash != expected:
            return False
        prev_hash = e.entry_hash
    return True


# --------------------------------------------------------------------------- executors

class SimulationExecutor:
    name = "simulate"

    def execute(self, action: Action) -> tuple[bool, str]:
        return True, f"SIMULATED: would {action.action} on {action.target}"

    def rollback(self, action: Action) -> tuple[bool, str]:
        return True, f"SIMULATED: would reverse {action.action} on {action.target}"


class WazuhExecutor:
    """Real Active Response via the Wazuh API. Only block_ip is wired here (firewall-drop);
    other actions are recorded as requiring a manual operator step."""

    name = "wazuh"

    def __init__(self, base_url: str, user: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.auth = (user, password)

    def _token(self) -> str:
        with httpx.Client(verify=False, timeout=15) as c:  # noqa: S501 (self-signed lab cert)
            r = c.post(f"{self.base_url}/security/user/authenticate", auth=self.auth)
            r.raise_for_status()
            return r.json()["data"]["token"]

    def _active_response(self, command: str, argument: str) -> str:
        token = self._token()
        with httpx.Client(verify=False, timeout=15) as c:  # noqa: S501
            r = c.put(
                f"{self.base_url}/active-response",
                headers={"Authorization": f"Bearer {token}"},
                json={"command": command, "arguments": [argument]},
            )
            r.raise_for_status()
            return r.text

    def execute(self, action: Action) -> tuple[bool, str]:
        if action.action == "block_ip" and action.target:
            return True, "Wazuh active-response: " + self._active_response("firewall-drop", action.target)
        return False, f"{action.action} is not automated in this executor; perform it manually."

    def rollback(self, action: Action) -> tuple[bool, str]:
        if action.action == "block_ip" and action.target:
            return True, "Wazuh active-response: " + self._active_response("firewall-drop-stop", action.target)
        return False, f"{action.action} cannot be rolled back automatically; reverse it manually."


def make_executor(settings):
    if settings.response_executor == "wazuh":
        if not (settings.wazuh_api_url and settings.wazuh_api_user and settings.wazuh_api_password):
            raise ValueError("wazuh executor needs SYNTHETIX_WAZUH_API_URL, _USER and _PASSWORD")
        return WazuhExecutor(settings.wazuh_api_url, settings.wazuh_api_user, settings.wazuh_api_password)
    return SimulationExecutor()


# --------------------------------------------------------------------------- lifecycle

def _expiry(action: Action, settings) -> datetime | None:
    if action.action == "block_ip" and settings.auto_unblock_minutes > 0:
        return datetime.now(timezone.utc) + timedelta(minutes=settings.auto_unblock_minutes)
    return None


def materialize_actions(db: Session, inc: Incident, settings) -> list[Action]:
    """Create Action rows from an incident's recommended_actions, evaluate the policy, and
    auto-execute whatever the governance zone allows. Idempotent per (incident, action, target)."""
    policy = policy_from_settings(settings)
    executor = make_executor(settings)
    existing = {(a.action, a.target or "") for a in db.scalars(select(Action).where(Action.incident_id == inc.id))}
    created: list[Action] = []

    for rec in (inc.recommended_actions or []):
        key = (rec.get("action"), rec.get("target") or "")
        if key in existing:
            continue
        act = Action(
            incident_id=inc.id, action=rec["action"], target=rec.get("target"),
            rationale=rec.get("rationale"), risk=rec.get("risk", "medium"),
            requires_approval=bool(rec.get("requires_approval", True)),
        )
        db.add(act)
        db.flush()
        _audit(db, "recommended", action_id=act.id, incident_id=inc.id, actor="investigation_agent",
               detail=f"{act.action} {act.target}")

        decision, reason = evaluate(act.action, act.target, act.risk, act.requires_approval, policy)
        act.policy_note = reason
        if decision == "blocked":
            act.status = "blocked_by_policy"
            _audit(db, "blocked", action_id=act.id, incident_id=inc.id, actor="guardrail", detail=reason)
        elif decision == "auto":
            _run(db, act, executor, settings, actor="auto", auto=True)
        # else: stays pending for human approval
        created.append(act)
    db.flush()
    return created


def _run(db: Session, act: Action, executor, settings, actor: str, auto: bool) -> None:
    ok, result = executor.execute(act)
    act.result = f"[{executor.name}] {result}"
    act.executed_at = datetime.now(timezone.utc)
    act.decided_by = actor
    if ok:
        act.status = "auto_executed" if auto else "executed"
        act.expires_at = _expiry(act, settings)
        _audit(db, act.status, action_id=act.id, incident_id=act.incident_id, actor=actor, detail=act.result)
    else:
        act.status = "failed"
        _audit(db, "failed", action_id=act.id, incident_id=act.incident_id, actor=actor, detail=act.result)


def approve_action(db: Session, act: Action, settings, actor: str) -> Action:
    if act.status != "pending":
        raise ValueError(f"action is '{act.status}', not pending")
    _audit(db, "approved", action_id=act.id, incident_id=act.incident_id, actor=actor)
    _run(db, act, make_executor(settings), settings, actor=actor, auto=False)
    return act


def reject_action(db: Session, act: Action, actor: str) -> Action:
    if act.status != "pending":
        raise ValueError(f"action is '{act.status}', not pending")
    act.status = "rejected"
    act.decided_by = actor
    _audit(db, "rejected", action_id=act.id, incident_id=act.incident_id, actor=actor)
    return act


def rollback_action(db: Session, act: Action, settings, actor: str) -> Action:
    if act.status not in {"executed", "auto_executed"}:
        raise ValueError(f"action is '{act.status}', cannot roll back")
    if act.action not in ROLLBACKABLE:
        raise ValueError(f"{act.action} is not rollbackable")
    ok, result = make_executor(settings).rollback(act)
    act.result = (act.result or "") + f" | rollback: {result}"
    act.status = "rolled_back"
    act.expires_at = None
    _audit(db, "rolled_back", action_id=act.id, incident_id=act.incident_id, actor=actor, detail=result)
    return act


def expire_due_blocks(db: Session, settings, now: datetime | None = None) -> int:
    """Auto-unblock executed blocks whose expiry has passed. Returns how many were reversed."""
    now = now or datetime.now(timezone.utc)
    due = db.scalars(
        select(Action).where(Action.status.in_(("executed", "auto_executed")),
                             Action.expires_at.isnot(None))
    ).all()
    n = 0
    for act in due:
        exp = act.expires_at
        if exp and (exp.replace(tzinfo=timezone.utc) if exp.tzinfo is None else exp) <= now:
            ok, result = make_executor(settings).rollback(act)
            act.status = "rolled_back"
            act.result = (act.result or "") + f" | auto-unblock: {result}"
            act.expires_at = None
            _audit(db, "auto_unblock", action_id=act.id, incident_id=act.incident_id,
                   actor="auto_timer", detail=result)
            n += 1
    return n
