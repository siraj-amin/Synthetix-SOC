"""Investigation Agent: assess an incident, score confidence, recommend response actions.

It works in two modes:
  * with an LLM (Groq/OpenRouter/OpenAI/Ollama): the model reads the incident's structured
    facts and returns a JSON assessment, which we validate;
  * without an LLM (template provider, or if the model output is unusable): a deterministic
    rule-based assessment. Either way the output has the same shape, so the rest of the
    system (and the dashboard) does not care which was used.

Recommended actions use a fixed vocabulary so the Response Agent (next phase) can map each
to a concrete, guardrailed operation.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.correlation import STAGE_LABELS, top_rules
from app.llm import TemplateProvider, extract_json, make_provider
from app.models import Incident

ACTION_VOCAB = {
    "block_ip", "disable_user", "remove_from_sudo", "isolate_host", "restore_file",
    "take_webpage_offline", "enable_waf", "force_password_reset", "review_account",
    "monitor", "no_action",
}
ASSESSMENTS = {"true_positive", "likely_true_positive", "needs_review", "likely_benign"}


def incident_facts(inc: Incident) -> dict:
    """The structured facts given to the analyst (LLM or template). No raw logs."""
    return {
        "agent_host": inc.agent_name,
        "source_ip": inc.src_ip,
        "severity": inc.severity,
        "risk_score": inc.risk_score,
        "kill_chain_stages": [STAGE_LABELS.get(s, s) for s in (inc.stages or [])],
        "flags": inc.flags or [],
        "accounts_involved": inc.users or [],
        "mitre_ids": inc.mitre_ids or [],
        "alert_count": inc.alert_count,
        "max_rule_level": inc.max_level,
        "first_seen": inc.first_seen.isoformat() if inc.first_seen else None,
        "last_seen": inc.last_seen.isoformat() if inc.last_seen else None,
        "top_rules": top_rules(inc, 6),
        "score_reasons": inc.score_reasons or [],
    }


# --------------------------------------------------------------------------- deterministic baseline

def _deterministic_confidence(inc: Incident) -> int:
    flags = set(inc.flags or [])
    score = 50
    if "successful_access" in flags:
        score += 20
    if "persistence" in flags:
        score += 15
    if "privilege_escalation" in flags:
        score += 10
    if len(inc.stages or []) >= 3:
        score += 10
    if (inc.max_level or 0) >= 12:
        score += 5
    if inc.alert_count <= 1:
        score -= 15
    return max(10, min(99, score))


def _deterministic_assessment(inc: Incident) -> str:
    flags = set(inc.flags or [])
    stages = set(inc.stages or [])
    if flags & {"successful_access", "persistence"}:
        return "true_positive"
    if stages & {"exploitation", "credential_access"} and inc.alert_count > 1:
        return "likely_true_positive"
    if inc.alert_count <= 1 and (inc.max_level or 0) < 7:
        return "needs_review"
    return "likely_true_positive"


def _deterministic_actions(inc: Incident) -> list[dict]:
    flags = set(inc.flags or [])
    stages = set(inc.stages or [])
    actions: list[dict] = []

    def add(action, target, rationale, risk, approval):
        actions.append({"action": action, "target": target, "rationale": rationale,
                        "risk": risk, "requires_approval": approval})

    if inc.src_ip:
        admin_note = ""
        if inc.src_ip.startswith("192.168.56."):
            admin_note = " Note: this is the lab host-only network also used for admin access — confirm before blocking."
        add("block_ip", inc.src_ip, "Source of the attack traffic." + admin_note,
            "medium", True)
    for user in (inc.users or []):
        add("disable_user", user, "Account targeted or used during the attack; disable pending review.",
            "medium", True)
        if "successful_access" in flags:
            add("force_password_reset", user, "Credentials may be compromised after a successful login.",
                "low", True)
    if "privilege_escalation" in flags:
        add("remove_from_sudo", "newly created account(s)",
            "An account was added to an administrator group during the attack.", "high", True)
    elif "persistence" in flags:
        add("review_account", "newly created account(s)",
            "A new account was created during the attack window.", "medium", True)
    if "web_content_modified" in flags:
        add("restore_file", "modified web content",
            "Public web content was altered; restore from a known-good copy.", "medium", True)
        add("take_webpage_offline", inc.agent_name,
            "Consider taking the page offline until integrity is confirmed.", "high", True)
    if stages & {"exploitation", "reconnaissance"} and "web_content_modified" not in flags:
        add("enable_waf", inc.agent_name,
            "Web attack/scanning observed; enable WAF or rate limiting.", "low", True)
    if inc.severity == "critical":
        add("isolate_host", inc.agent_name,
            "Critical multi-stage compromise; isolating the host contains the attacker.", "high", True)
    if not actions:
        add("monitor", inc.agent_name, "Low-severity activity; continue monitoring.", "low", False)
    return actions


def _deterministic_analysis(inc: Incident) -> str:
    chain = " → ".join(STAGE_LABELS.get(s, s) for s in (inc.stages or [])) or "unclassified activity"
    parts = [
        f"This incident on {inc.agent_name}" + (f" originates from {inc.src_ip}" if inc.src_ip else "")
        + f" and correlates {inc.alert_count} alerts into a single {inc.severity} case (risk {int(inc.risk_score or 0)}/100).",
        f"The activity progresses through: {chain}.",
    ]
    if "successful_access" in (inc.flags or []):
        parts.append("Crucially, the attempt succeeded — the attacker obtained access, so this is not merely a failed probe.")
    if "privilege_escalation" in (inc.flags or []):
        parts.append("The attacker then escalated privileges by adding an account to an administrator group, indicating an attempt to establish persistent control.")
    elif "persistence" in (inc.flags or []):
        parts.append("A new account was created during the window, suggesting an attempt to persist.")
    if "web_content_modified" in (inc.flags or []):
        parts.append("Public web content was modified, which has direct business and reputational impact.")
    if inc.users:
        parts.append(f"Accounts involved: {', '.join(inc.users)}.")
    return " ".join(parts)


def _baseline(inc: Incident) -> dict:
    return {
        "assessment": _deterministic_assessment(inc),
        "confidence": _deterministic_confidence(inc),
        "analysis": _deterministic_analysis(inc),
        "recommended_actions": _deterministic_actions(inc),
    }


# --------------------------------------------------------------------------- LLM path

SYSTEM_PROMPT = (
    "You are a senior SOC (Security Operations Center) analyst. You are given the structured "
    "facts of one security incident that a correlation engine has already assembled from many "
    "alerts. Assess it and reply with ONLY a JSON object, no prose outside it, with keys:\n"
    '  "assessment": one of "true_positive", "likely_true_positive", "needs_review", "likely_benign";\n'
    '  "confidence": integer 0-100;\n'
    '  "analysis": 2-4 sentences explaining what happened, the attacker\'s likely goal, and the impact, '
    "in plain language for a busy analyst;\n"
    '  "recommended_actions": a list of objects, each {"action","target","rationale","risk","requires_approval"}. '
    f"\"action\" MUST be one of: {sorted(ACTION_VOCAB)}. \"risk\" is \"low\"/\"medium\"/\"high\". "
    '"requires_approval" is a boolean (true for anything destructive or that could disrupt service).\n'
    "Base everything only on the facts given. Do not invent hostnames, IPs or accounts."
)


def _sanitize_actions(raw) -> list[dict]:
    actions = []
    if not isinstance(raw, list):
        return actions
    for item in raw:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action", "")).strip().lower()
        if action not in ACTION_VOCAB:
            continue
        actions.append({
            "action": action,
            "target": str(item.get("target", "") or "")[:200],
            "rationale": str(item.get("rationale", "") or "")[:500],
            "risk": item.get("risk") if item.get("risk") in {"low", "medium", "high"} else "medium",
            "requires_approval": bool(item.get("requires_approval", True)),
        })
    return actions


def _from_llm(inc: Incident, provider) -> dict | None:
    import json as _json

    raw = provider.complete(SYSTEM_PROMPT, _json.dumps(incident_facts(inc), default=str))
    if not raw:  # TemplateProvider returns "" -> use baseline
        return None
    data = extract_json(raw)
    assessment = str(data.get("assessment", "")).strip().lower()
    actions = _sanitize_actions(data.get("recommended_actions"))
    try:
        confidence = int(round(float(data.get("confidence"))))
    except (TypeError, ValueError):
        confidence = _deterministic_confidence(inc)
    return {
        "assessment": assessment if assessment in ASSESSMENTS else _deterministic_assessment(inc),
        "confidence": max(0, min(100, confidence)),
        "analysis": str(data.get("analysis") or "").strip() or _deterministic_analysis(inc),
        # Always keep at least the deterministic actions as a safety floor.
        "recommended_actions": actions or _deterministic_actions(inc),
    }


def investigate(inc: Incident, settings) -> dict:
    """Produce {assessment, confidence, analysis, recommended_actions, provider, model}."""
    provider = make_provider(settings)
    if isinstance(provider, TemplateProvider):
        result = _baseline(inc)
    else:
        try:
            result = _from_llm(inc, provider) or _baseline(inc)
        except Exception as exc:  # noqa: BLE001 - never let the LLM break investigation
            result = {**_baseline(inc), "_llm_error": str(exc)[:200]}
    result["provider"] = provider.name
    result["model"] = settings.llm_model or None
    result["investigated_at"] = datetime.now(timezone.utc)
    return result
