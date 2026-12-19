"""Investigation Agent tests: deterministic template path, LLM path, and the API."""

import json

import pytest
from fastapi.testclient import TestClient

from app import investigation as inv
from app.config import Settings
from app.main import create_app
from tests.conftest import TOKEN
from tests.test_incidents import lab_kill_chain, post_all, wazuh_alert

HEADERS = {"X-Synthetix-Token": TOKEN}


def _settings(tmp_path, **over):
    base = dict(database_url=f"sqlite:///{tmp_path/'inv.db'}", ingest_token=TOKEN,
                llm_provider="template", llm_base_url="", llm_api_key="", llm_model="",
                auto_investigate=False)
    base.update(over)
    return Settings(**base)


def test_extract_json_tolerates_prose_and_fences():
    assert inv.extract_json('{"a":1}') == {"a": 1}
    assert inv.extract_json('Sure!\n```json\n{"a":1}\n```') == {"a": 1}
    assert inv.extract_json('Here is the result: {"a": 1, "b": 2} done') == {"a": 1, "b": 2}
    with pytest.raises(ValueError):
        inv.extract_json("no json here")


def test_template_investigation_on_full_kill_chain(client):
    post_all(client, lab_kill_chain())
    r = client.post("/api/v1/incidents/1/investigate", headers=HEADERS)
    assert r.status_code == 200
    d = r.json()
    assert d["provider"] == "template"
    assert d["assessment"] == "true_positive"
    assert d["confidence"] >= 85  # successful access + persistence + priv-esc + multi-stage
    assert "obtained access" in d["analysis"].lower() or "succeeded" in d["analysis"].lower()
    actions = {a["action"] for a in d["recommended_actions"]}
    assert {"block_ip", "isolate_host", "remove_from_sudo", "restore_file"} <= actions
    # destructive actions must require approval
    assert all(a["requires_approval"] for a in d["recommended_actions"] if a["action"] == "isolate_host")


def test_block_ip_on_lab_network_flags_admin_note(client):
    post_all(client, lab_kill_chain())
    d = client.post("/api/v1/incidents/1/investigate", headers=HEADERS).json()
    block = next(a for a in d["recommended_actions"] if a["action"] == "block_ip")
    assert block["target"] == "192.168.56.1"
    assert "admin" in block["rationale"].lower()  # the guardrail reminder


def test_low_single_alert_is_needs_review(client):
    post_all(client, [wazuh_alert("5760", 6, "sshd: authentication failed.", ["sshd", "authentication_failed"],
                                  "09:00:00", srcip="203.0.113.9")])
    d = client.post("/api/v1/incidents/1/investigate", headers=HEADERS).json()
    assert d["assessment"] in {"needs_review", "likely_true_positive"}
    assert d["confidence"] <= 60


def test_investigation_requires_token_and_appears_in_detail(client):
    post_all(client, lab_kill_chain())
    assert client.post("/api/v1/incidents/1/investigate").status_code == 401
    assert client.get("/api/v1/incidents/1").json()["investigation"] is None  # not yet run
    client.post("/api/v1/incidents/1/investigate", headers=HEADERS)
    detail = client.get("/api/v1/incidents/1").json()
    assert detail["investigation"]["assessment"] == "true_positive"
    assert detail["confidence"] >= 85  # surfaced in the summary too


def test_pending_actions_feed(client):
    post_all(client, lab_kill_chain())
    assert client.get("/api/v1/actions").json() == []  # nothing investigated yet
    client.post("/api/v1/incidents/1/investigate", headers=HEADERS)
    actions = client.get("/api/v1/actions").json()
    assert len(actions) >= 4
    assert all(a["incident_id"] == 1 for a in actions)
    assert actions[0]["requires_approval"] is True  # approval-needed sorted first


class FakeProvider:
    name = "openai:fake-model"

    def __init__(self, payload):
        self._payload = payload

    def complete(self, system, user):
        return self._payload


def test_llm_path_parses_and_sanitizes(tmp_path, monkeypatch):
    llm_json = json.dumps({
        "assessment": "true_positive",
        "confidence": 93,
        "analysis": "An attacker brute-forced SSH and created a backdoor admin account.",
        "recommended_actions": [
            {"action": "block_ip", "target": "192.168.56.1", "rationale": "attacker", "risk": "medium", "requires_approval": True},
            {"action": "nuke_everything", "target": "x", "rationale": "invalid", "risk": "high"},  # dropped
            {"action": "disable_user", "target": "testuser", "rationale": "compromised", "risk": "weird", "requires_approval": False},
        ],
    })
    monkeypatch.setattr(inv, "make_provider", lambda s: FakeProvider(llm_json))
    app = create_app(settings=_settings(tmp_path, llm_provider="openai", llm_base_url="http://x",
                                        llm_api_key="k", llm_model="fake-model"))
    c = TestClient(app)
    post_all(c, lab_kill_chain())
    d = c.post("/api/v1/incidents/1/investigate", headers=HEADERS).json()
    assert d["provider"] == "openai:fake-model"
    assert d["model"] == "fake-model"
    assert d["confidence"] == 93
    acts = {a["action"] for a in d["recommended_actions"]}
    assert "nuke_everything" not in acts           # unknown action dropped
    assert {"block_ip", "disable_user"} <= acts
    bad_risk = next(a for a in d["recommended_actions"] if a["action"] == "disable_user")
    assert bad_risk["risk"] == "medium"            # invalid risk normalised


def test_llm_failure_falls_back_to_template(tmp_path, monkeypatch):
    class Boom:
        name = "openai:boom"
        def complete(self, system, user):
            raise RuntimeError("API down")
    monkeypatch.setattr(inv, "make_provider", lambda s: Boom())
    app = create_app(settings=_settings(tmp_path, llm_provider="openai", llm_base_url="http://x",
                                        llm_api_key="k", llm_model="boom"))
    c = TestClient(app)
    post_all(c, lab_kill_chain())
    d = c.post("/api/v1/incidents/1/investigate", headers=HEADERS).json()
    assert d["assessment"] == "true_positive"      # deterministic fallback still works
    assert d["recommended_actions"]


def test_auto_investigate_on_ingest(tmp_path):
    app = create_app(settings=_settings(tmp_path, auto_investigate=True))
    c = TestClient(app)
    post_all(c, lab_kill_chain())
    inc = c.get("/api/v1/incidents/1").json()
    assert inc["investigation"] is not None        # ran automatically for the critical incident
    assert inc["confidence"] >= 85
