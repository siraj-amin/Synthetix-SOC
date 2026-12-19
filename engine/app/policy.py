"""Governance policy and guardrails for the Response Agent.

A recommended action is evaluated into one of three decisions BEFORE anything runs:
  * "blocked"  - a hard guardrail forbids it (e.g. blocking the admin/home IP, isolating the
                 SOC server). It is never executed, whatever the zone or the approval.
  * "manual"   - allowed, but a human must approve it first.
  * "auto"     - safe enough to execute automatically in the current governance zone.

The blocked case is the direct answer to the lab finding that the attacker's IP (192.168.56.1)
is also the admin's IP: an allowlist means autonomy can never lock the operator out.
"""

from __future__ import annotations

from dataclasses import dataclass

# Actions that physically disrupt a host/service — always require approval even in auto zones.
DISRUPTIVE = {"isolate_host", "take_webpage_offline"}
# Low-impact actions eligible for auto-execution when the zone allows it.
LOW_IMPACT = {"monitor", "enable_waf", "review_account", "no_action"}


@dataclass
class Policy:
    zone: int                       # 1 all-manual, 2 low-risk auto, 3 mostly auto
    protected_ips: tuple[str, ...]
    protected_hosts: tuple[str, ...]


def evaluate(action: str, target: str | None, risk: str, requires_approval: bool, policy: Policy
             ) -> tuple[str, str]:
    """Return (decision, reason) where decision is 'blocked' | 'manual' | 'auto'."""
    target = target or ""

    # --- hard guardrails (never auto, never via approval) ---
    if action == "block_ip" and target in policy.protected_ips:
        return "blocked", (
            f"{target} is on the protected-IP allowlist (admin/management IP) — blocking it could "
            f"lock out the operator. Guardrail prevents this; act manually if truly required."
        )
    if action == "isolate_host" and target in policy.protected_hosts:
        return "blocked", f"{target} is a protected host (the SOC server); isolating it is forbidden."

    # --- zone 1: everything is manual ---
    if policy.zone <= 1:
        return "manual", "Zone 1 (full oversight): all actions require human approval."

    # --- disruptive actions always need a human ---
    if action in DISRUPTIVE:
        return "manual", "Disruptive action always requires human approval."

    # --- auto-eligible when the action does not itself demand approval ---
    if not requires_approval and (action in LOW_IMPACT or risk == "low"):
        return "auto", f"Low-impact action auto-approved under Zone {policy.zone}."
    if policy.zone >= 3 and risk in {"low", "medium"}:
        return "auto", f"Zone 3 (mostly autonomous): {risk}-risk action auto-approved."

    return "manual", f"Zone {policy.zone}: {risk}-risk action held for human approval."


def policy_from_settings(settings) -> Policy:
    return Policy(
        zone=settings.governance_zone,
        protected_ips=settings.protected_ips,
        protected_hosts=settings.protected_hosts,
    )
