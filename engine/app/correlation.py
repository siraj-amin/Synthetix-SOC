"""Incident Builder: groups related alerts into incidents and scores them.

This is the deterministic first layer of the Investigation pipeline:
  * correlation  - same attacker IP against the same host within a time window is one incident;
                   host-local events with no IP (new accounts, file changes) join the active
                   incident on that host, because in practice they are the attacker's next steps
  * kill chain   - each alert is mapped to an attack stage (recon -> ... -> impact)
  * risk score   - 0-100, with written reasons so every score can be explained (XAI)
  * narrative    - a plain-English title and summary

The LLM Investigation Agent (later phase) builds on top of these incidents.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Incident

DEFAULT_WINDOW = timedelta(minutes=30)

STAGE_ORDER = [
    "reconnaissance",
    "credential_access",
    "exploitation",
    "initial_access",
    "privilege_escalation",
    "persistence",
    "impact",
]
STAGE_LABELS = {
    "reconnaissance": "Reconnaissance",
    "credential_access": "Credential access",
    "exploitation": "Exploitation",
    "initial_access": "Initial access",
    "privilege_escalation": "Privilege escalation",
    "persistence": "Persistence",
    "impact": "Impact",
}

AUTH_SUCCESS_AFTER_FAILURES = {"40112"}
WEB_ATTACK_SUCCESS = {"31106"}
SUDO_GROUP_ADD = {"2947"}
ACCOUNT_CREATED = {"5901", "5902"}

SEVERITY_ORDER = ["low", "medium", "high", "critical"]


def _utc(dt: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; we always store UTC, so treat naive as UTC."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _alert_time(a: Alert) -> datetime:
    return _utc(a.timestamp) or _utc(a.received_at) or datetime.now(timezone.utc)


# --------------------------------------------------------------------------- classification

def classify_stages(a: Alert) -> set[str]:
    """Map one alert to zero or more kill-chain stages."""
    rule = a.rule_id or ""
    groups = {g.lower() for g in (a.rule_groups or [])}
    desc = (a.rule_description or "").lower()

    if a.category == "web":
        if rule in WEB_ATTACK_SUCCESS:
            return {"exploitation", "initial_access"}
        if groups & {"attack", "sql_injection", "xss"} or "attack" in desc or "injection" in desc:
            return {"exploitation"}
        return {"reconnaissance"}

    if a.category == "authentication":
        if rule in AUTH_SUCCESS_AFTER_FAILURES:
            return {"credential_access", "initial_access"}
        if "success" in desc or "accepted" in desc or "authentication_success" in groups:
            return {"initial_access"}
        return {"credential_access"}

    if a.category == "account_change":
        if rule in SUDO_GROUP_ADD or "sudo" in desc:
            return {"privilege_escalation", "persistence"}
        return {"persistence"}

    if a.category == "file_integrity":
        return {"impact"}

    return set()


# --------------------------------------------------------------------------- correlation

def _find_incident(db: Session, a: Alert, window: timedelta) -> Incident | None:
    ts = _alert_time(a)
    candidates = db.scalars(
        select(Incident)
        .where(Incident.agent_name == a.agent_name, Incident.status != "resolved")
        .order_by(Incident.last_seen.desc())
    ).all()
    in_window = []
    for inc in candidates:
        first, last = _utc(inc.first_seen), _utc(inc.last_seen)
        if first is None or last is None:
            continue
        if (first - window) <= ts <= (last + window):
            in_window.append(inc)

    if not a.src_ip:
        # host-local event (new account, file change, PAM line without IP):
        # join the most recent active incident on this host
        return in_window[0] if in_window else None

    for inc in in_window:
        if inc.src_ip == a.src_ip:
            return inc
    # Logs don't arrive in perfect order: IP-less lines (e.g. unix_chkpwd failures) can be
    # recorded milliseconds before the sshd line that names the attacker. Adopt such an
    # IP-less incident on the same host instead of splitting one attack into two incidents.
    for inc in in_window:
        if inc.src_ip is None:
            inc.src_ip = a.src_ip
            return inc
    return None


NOISE_OPEN_THRESHOLD = 10


def _starts_incident(a: Alert) -> bool:
    """Uncategorised alerts may join an incident, but only open one if they are severe (level >= 10)."""
    return not (a.category == "other" and a.rule_level < NOISE_OPEN_THRESHOLD)


def assign_alert(db: Session, a: Alert, window: timedelta = DEFAULT_WINDOW) -> Incident | None:
    """Attach one alert to an incident and update that incident incrementally (O(1) per alert)."""
    inc = _find_incident(db, a, window)
    if inc is None:
        if not _starts_incident(a):
            return None
        inc = Incident(agent_name=a.agent_name, src_ip=a.src_ip, status="open", alert_count=0, rule_counts={})
        db.add(inc)
        db.flush()  # get inc.id
    elif inc.rule_counts is None and inc.alert_count:
        recompute_incident(db, inc)  # incident created by v0.2.0/0.2.1: rebuild its aggregates once
    a.incident_id = inc.id
    apply_alert(inc, a)
    db.flush()
    return inc


def rebuild_all(db: Session, window: timedelta = DEFAULT_WINDOW) -> int:
    """Re-correlate every stored alert from scratch (e.g. after changing the rules)."""
    for a in db.scalars(select(Alert)):
        a.incident_id = None
    db.flush()
    for inc in db.scalars(select(Incident)):
        db.delete(inc)
    db.flush()
    alerts = sorted(db.scalars(select(Alert)).all(), key=lambda x: (_alert_time(x), x.id))
    for a in alerts:
        assign_alert(db, a, window)
    db.commit()
    return len(db.scalars(select(Incident)).all())


# --------------------------------------------------------------------------- scoring & narrative

def _severity(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def score_incident(max_level: int, stages: list[str], flags: set[str], alert_count: int) -> tuple[float, list[str]]:
    reasons: list[str] = []
    score = max_level * 5.0
    reasons.append(f"Highest Wazuh rule level {max_level} (+{max_level * 5})")
    if "successful_access" in flags:
        score += 15
        reasons.append("Attacker obtained access: login or exploit succeeded (+15)")
    if "persistence" in flags:
        score += 15
        reasons.append("New account or group created after the attack began (+15)")
    if "privilege_escalation" in flags:
        score += 10
        reasons.append("Account added to an administrator (sudo) group (+10)")
    if "web_content_modified" in flags:
        score += 10
        reasons.append("Public web content was modified (+10)")
    elif "impact" in stages:
        score += 5
        reasons.append("Monitored file was modified (+5)")
    if len(stages) > 1:
        bonus = 5 * (len(stages) - 1)
        score += bonus
        reasons.append(f"Multi-stage attack across {len(stages)} kill-chain stages (+{bonus})")
    volume = min(5, alert_count // 10)
    if volume:
        score += volume
        reasons.append(f"High alert volume: {alert_count} alerts (+{volume})")
    return min(100.0, score), reasons


def _title(agent: str | None, src_ip: str | None, stages: list[str], flags: set[str]) -> str:
    if "credential_access" in stages and "successful_access" in flags and "exploitation" not in stages:
        main = "Brute-force login succeeded"
    elif "exploitation" in stages and "successful_access" in flags:
        main = "Web exploitation succeeded"
    elif "exploitation" in stages:
        main = "Web attack attempts"
    elif "credential_access" in stages:
        main = "Password-guessing attack"
    elif "reconnaissance" in stages:
        main = "Reconnaissance / web scanning"
    elif "persistence" in stages:
        main = "Suspicious account changes"
    elif "impact" in stages:
        main = "File integrity violation"
    else:
        main = "Suspicious activity"

    extras = []
    if "persistence" in stages and main != "Suspicious account changes":
        extras.append("backdoor account created" if "privilege_escalation" in flags else "new account created")
    if "web_content_modified" in flags and main != "File integrity violation":
        extras.append("web content modified")
    title = main + (", " + ", ".join(extras) if extras else "")
    where = f" on {agent}" if agent else ""
    origin = f" from {src_ip}" if src_ip else ""
    return f"{title}{where}{origin}"


def _alert_flags(a: Alert) -> set[str]:
    flags: set[str] = set()
    if a.rule_id in AUTH_SUCCESS_AFTER_FAILURES or a.rule_id in WEB_ATTACK_SUCCESS:
        flags.add("successful_access")
    if a.category == "account_change":
        flags.add("persistence")
        if a.rule_id in SUDO_GROUP_ADD or "sudo" in (a.rule_description or "").lower():
            flags.add("privilege_escalation")
    if a.category == "file_integrity" and (a.fim_path or "").startswith("/var/www"):
        flags.add("web_content_modified")
    return flags


def _rule_key(a: Alert) -> str:
    return f"{a.rule_id}|{a.rule_level}|{a.rule_description or ''}"


def apply_alert(inc: Incident, a: Alert) -> None:
    """Fold one alert into the incident's aggregates without re-reading its other alerts.

    JSON columns are always re-assigned (never mutated in place) so SQLAlchemy saves them.
    """
    ts = _alert_time(a)
    first, last = _utc(inc.first_seen), _utc(inc.last_seen)
    inc.first_seen = ts if first is None or ts < first else first
    inc.last_seen = ts if last is None or ts > last else last
    inc.alert_count = (inc.alert_count or 0) + 1
    inc.max_level = max(inc.max_level or 0, a.rule_level)
    inc.stages = sorted(set(inc.stages or []) | classify_stages(a), key=STAGE_ORDER.index)
    inc.categories = sorted(set(inc.categories or []) | {a.category})
    inc.mitre_ids = sorted(set(inc.mitre_ids or []) | set(a.mitre_ids or []))
    if a.dst_user:
        inc.users = sorted(set(inc.users or []) | {a.dst_user})
    inc.flags = sorted(set(inc.flags or []) | _alert_flags(a))
    counts = dict(inc.rule_counts or {})
    key = _rule_key(a)
    counts[key] = counts.get(key, 0) + 1
    inc.rule_counts = counts
    _refresh_derived(inc)


def _refresh_derived(inc: Incident) -> None:
    flags = set(inc.flags or [])
    stages = list(inc.stages or [])
    inc.risk_score, inc.score_reasons = score_incident(inc.max_level or 0, stages, flags, inc.alert_count or 0)
    inc.severity = _severity(inc.risk_score)
    inc.title = _title(inc.agent_name, inc.src_ip, stages, flags)
    inc.summary = _summary(inc)


def recompute_incident(db: Session, inc: Incident) -> None:
    """Full rebuild of one incident's aggregates from its stored alerts (used for upgrades)."""
    alerts = sorted(
        db.scalars(select(Alert).where(Alert.incident_id == inc.id)).all(),
        key=lambda x: (_alert_time(x), x.id),
    )
    inc.first_seen = inc.last_seen = None
    inc.alert_count = inc.max_level = 0
    inc.stages, inc.categories, inc.mitre_ids, inc.users, inc.flags = [], [], [], [], []
    inc.rule_counts = {}
    for a in alerts:
        apply_alert(inc, a)


def top_rules(inc: Incident, limit: int | None = None) -> list[dict]:
    rows = []
    for key, n in (inc.rule_counts or {}).items():
        rid, lvl, desc = key.split("|", 2)
        rows.append({"rule_id": rid, "description": desc, "level": int(lvl), "count": n})
    rows.sort(key=lambda r: (-r["level"], -r["count"]))
    return rows[:limit] if limit else rows


def _summary(inc: Incident) -> str:
    span = f"{inc.first_seen:%Y-%m-%d %H:%M}–{inc.last_seen:%H:%M} UTC"
    chain = " → ".join(STAGE_LABELS[s] for s in inc.stages) or "unclassified"
    events = "; ".join(
        f"{r['description']} ×{r['count']} (rule {r['rule_id']}, L{r['level']})" for r in top_rules(inc, 4)
    )
    who = f" Accounts involved: {', '.join(inc.users)}." if inc.users else ""
    src = f" from {inc.src_ip}" if inc.src_ip else ""
    return (
        f"{inc.alert_count} related alerts{src} against {inc.agent_name} ({span}). "
        f"Attack progression: {chain}. Key events: {events}.{who}"
    )


def severity_at_least(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER.index(severity) >= SEVERITY_ORDER.index(minimum)
