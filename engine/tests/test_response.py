"""Response Agent tests: guardrails, approval lifecycle, audit chain, auto-unblock."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app import response as resp
from app.main import create_app
from app.models import Action
from tests.conftest import TOKEN, make_settings
from tests.test_incidents import lab_kill_chain, post_all, wazuh_alert

HEADERS = {"X-Synthetix-Token": TOKEN}


def _client(tmp_path, **over):
    return TestClient(create_app(settings=make_settings(tmp_path, auto_investigate=True, **over)))


def _actions(c):
    return c.get("/api/v1/actions").json()


def test_kill_chain_creates_actions_and_blocks_admin_ip(tmp_path):
    c = _client(tmp_path)
    post_all(c, lab_kill_chain())
    actions = _actions(c)
    assert actions, "actions should be materialised on auto-investigate"

    by_action = {a["action"]: a for a in actions}
    # The attacker IP is the admin/home IP -> hard guardrail blocks the auto-block.
    assert by_action["block_ip"]["target"] == "192.168.56.1"
    assert by_action["block_ip"]["status"] == "blocked_by_policy"
    assert "allowlist" in by_action["block_ip"]["policy_note"]
    # Destructive actions wait for a human (pending), never auto-executed.
    assert by_action["isolate_host"]["status"] == "pending"


def test_block_non_admin_ip_is_pending_then_executes_on_approval(tmp_path):
    c = _client(tmp_path)
    # An attacker from a different IP -> block_ip is allowed but needs approval (medium risk).
    post_all(c, [wazuh_alert("40112", 12, "Multiple authentication failures followed by a success.",
                             ["syslog", "attacks"], "09:00:00", srcip="203.0.113.7", dstuser="bob")])
    block = next(a for a in _actions(c) if a["action"] == "block_ip")
    assert block["status"] == "pending"

    approved = c.post(f"/api/v1/actions/{block['id']}/approve", headers=HEADERS).json()
    assert approved["status"] == "executed"
    assert "SIMULATED" in approved["result"]
    assert approved["decided_by"] == "operator"
    assert approved["expires_at"] is not None  # auto-unblock scheduled


def test_approve_requires_token_and_rejects_double_decision(tmp_path):
    c = _client(tmp_path)
    post_all(c, [wazuh_alert("40112", 12, "failures then success", ["attacks"], "09:00:00",
                             srcip="203.0.113.7", dstuser="bob")])
    block = next(a for a in _actions(c) if a["action"] == "block_ip")
    assert c.post(f"/api/v1/actions/{block['id']}/approve").status_code == 401
    assert c.post(f"/api/v1/actions/{block['id']}/reject", headers=HEADERS).json()["status"] == "rejected"
    # already decided -> 409
    assert c.post(f"/api/v1/actions/{block['id']}/approve", headers=HEADERS).status_code == 409


def test_blocked_action_cannot_be_approved(tmp_path):
    c = _client(tmp_path)
    post_all(c, lab_kill_chain())
    block = next(a for a in _actions(c) if a["action"] == "block_ip")  # admin IP -> blocked_by_policy
    assert block["status"] == "blocked_by_policy"
    assert c.post(f"/api/v1/actions/{block['id']}/approve", headers=HEADERS).status_code == 409


def test_rollback_executed_action(tmp_path):
    c = _client(tmp_path)
    post_all(c, [wazuh_alert("40112", 12, "failures then success", ["attacks"], "09:00:00",
                             srcip="203.0.113.7", dstuser="bob")])
    block = next(a for a in _actions(c) if a["action"] == "block_ip")
    c.post(f"/api/v1/actions/{block['id']}/approve", headers=HEADERS)
    rolled = c.post(f"/api/v1/actions/{block['id']}/rollback", headers=HEADERS).json()
    assert rolled["status"] == "rolled_back"
    assert "reverse" in rolled["result"]


def test_zone3_auto_executes_low_risk(tmp_path):
    c = _client(tmp_path, governance_zone=3)
    # recon-only web scan -> medium severity, so investigate on demand, then enable_waf (low) auto-runs
    post_all(c, [wazuh_alert("31151", 10, "Multiple web server 400 error codes from same source ip.",
                             ["web", "accesslog", "web_scan"], "09:00:00", srcip="203.0.113.9",
                             decoder="web-accesslog")])
    c.post("/api/v1/incidents/1/investigate", headers=HEADERS)
    waf = [a for a in _actions(c) if a["action"] == "enable_waf"]
    assert waf and waf[0]["status"] in {"auto_executed", "executed"}


def test_auto_unblock_expires_due_blocks(tmp_path):
    settings = make_settings(tmp_path, auto_investigate=True, auto_unblock_minutes=30)
    app = create_app(settings=settings)
    c = TestClient(app)
    post_all(c, [wazuh_alert("40112", 12, "failures then success", ["attacks"], "09:00:00",
                             srcip="203.0.113.7", dstuser="bob")])
    block = next(a for a in _actions(c) if a["action"] == "block_ip")
    c.post(f"/api/v1/actions/{block['id']}/approve", headers=HEADERS)

    # move the expiry into the past, then sweep
    from app.db import make_session_factory
    factory = make_session_factory(settings.database_url)
    with factory() as db:
        a = db.get(Action, block["id"])
        a.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    assert c.post("/api/v1/actions/expire", headers=HEADERS).json() == {"auto_unblocked": 1}
    assert next(a for a in _actions(c) if a["id"] == block["id"])["status"] == "rolled_back"


def test_audit_chain_is_recorded_and_verifies(tmp_path):
    c = _client(tmp_path)
    post_all(c, lab_kill_chain())
    audit = c.get("/api/v1/audit").json()
    assert audit["verified"] is True
    events = {e["event"] for e in audit["entries"]}
    assert "recommended" in events
    assert "blocked" in events          # the admin-IP block guardrail
    # In zone 2 the kill chain's actions are all held for approval (correct), so no auto-exec here.


def test_audit_tamper_is_detected(tmp_path):
    settings = make_settings(tmp_path, auto_investigate=True)
    app = create_app(settings=settings)
    c = TestClient(app)
    post_all(c, lab_kill_chain())
    assert c.get("/api/v1/audit").json()["verified"] is True

    from app.db import make_session_factory
    from app.models import AuditEntry
    factory = make_session_factory(settings.database_url)
    with factory() as db:
        e = db.scalars(__import__("sqlalchemy").select(AuditEntry)).first()
        e.detail = "tampered"
        db.commit()
    assert c.get("/api/v1/audit").json()["verified"] is False


def test_actions_not_duplicated_on_reinvestigation(tmp_path):
    c = _client(tmp_path)
    post_all(c, lab_kill_chain())
    n1 = len(_actions(c))
    c.post("/api/v1/incidents/1/investigate", headers=HEADERS)
    assert len(_actions(c)) == n1  # idempotent
