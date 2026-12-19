"""Turn a raw Wazuh alert (JSON) into the flat structure our agents work with.

Accepts either the alert exactly as Wazuh's integrator sends it, or a document
copied from the dashboard (wrapped in "_source").
"""

from datetime import datetime, timezone
from typing import Any

AUTH_DECODERS = {"sshd", "pam", "unix_chkpwd", "sudo"}
AUTH_GROUPS = {"authentication_failed", "authentication_success", "authentication_failures", "sshd", "pam"}
ACCOUNT_GROUPS = {"adduser", "addgroup", "usermod", "groupmod", "userdel", "groupdel"}
WEB_GROUPS = {"web", "accesslog", "attack", "sql_injection", "web_scan", "recon"}


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            parsed = datetime.strptime(value, fmt)
            break
        except ValueError:
            continue
    if parsed is None:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)  # always store UTC


def categorize(groups: list[str], decoder_name: str | None) -> str:
    """Rough first-pass category; the Detection Agent refines this later."""
    gs = {g.lower() for g in groups}
    decoder = (decoder_name or "").lower()
    if "syscheck" in gs:
        return "file_integrity"
    if gs & ACCOUNT_GROUPS:
        return "account_change"
    if gs & WEB_GROUPS or decoder.startswith("web-accesslog") or decoder == "apache-errorlog":
        return "web"
    if gs & AUTH_GROUPS or decoder in AUTH_DECODERS:
        return "authentication"
    return "other"


def normalize_wazuh_alert(payload: dict[str, Any]) -> dict[str, Any]:
    alert = payload.get("_source", payload)
    rule = alert.get("rule", {}) or {}
    agent = alert.get("agent", {}) or {}
    data = alert.get("data", {}) or {}
    mitre = rule.get("mitre", {}) or {}
    syscheck = alert.get("syscheck", {}) or {}
    decoder = alert.get("decoder", {}) or {}

    groups = list(rule.get("groups", []) or [])
    wazuh_id = alert.get("id") or payload.get("_id")
    if not wazuh_id:
        raise ValueError("alert has no 'id' field")

    return {
        "wazuh_id": str(wazuh_id),
        "timestamp": _parse_timestamp(alert.get("timestamp")),
        "agent_id": agent.get("id"),
        "agent_name": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "rule_id": str(rule["id"]) if rule.get("id") is not None else None,
        "rule_level": int(rule.get("level", 0) or 0),
        "rule_description": rule.get("description"),
        "rule_groups": groups,
        "mitre_ids": list(mitre.get("id", []) or []),
        "mitre_techniques": list(mitre.get("technique", []) or []),
        "mitre_tactics": list(mitre.get("tactic", []) or []),
        "category": categorize(groups, decoder.get("name")),
        "src_ip": data.get("srcip"),
        "dst_user": data.get("dstuser"),
        "location": alert.get("location"),
        "full_log": alert.get("full_log"),
        "fim_path": syscheck.get("path"),
        "fim_event": syscheck.get("event"),
        "fim_diff": syscheck.get("diff"),
        "raw": alert,
    }
