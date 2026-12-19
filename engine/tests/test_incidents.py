"""Incident Builder tests, replaying the attack sequence observed in our lab on 19 Dec 2026."""

import sqlite3
from itertools import count

from sqlalchemy import inspect

from app.db import make_session_factory
from tests.conftest import TOKEN

HEADERS = {"X-Synthetix-Token": TOKEN}
_ids = count(1)

ATTACKER = "192.168.56.1"
OTHER_ATTACKER = "203.0.113.50"


def wazuh_alert(rule_id, level, description, groups, ts, *, srcip=None, dstuser=None,
                agent="victim-web", decoder="sshd", mitre=None, fim_path=None):
    alert = {
        "id": f"1797600000.{next(_ids)}",
        "timestamp": f"2026-12-19T{ts}.000+0000",
        "agent": {"id": "001", "name": agent, "ip": "10.0.2.15"},
        "rule": {"id": rule_id, "level": level, "description": description, "groups": groups},
        "decoder": {"name": decoder},
        "data": {},
        "location": "journald",
    }
    if srcip:
        alert["data"]["srcip"] = srcip
    if dstuser:
        alert["data"]["dstuser"] = dstuser
    if mitre:
        alert["rule"]["mitre"] = {"id": mitre, "technique": [], "tactic": []}
    if fim_path:
        alert["syscheck"] = {"path": fim_path, "event": "modified", "diff": "> defaced"}
        alert["location"] = "syscheck"
    return alert


def lab_kill_chain():
    """Recon -> SQLi success -> brute force success -> backdoor sudo account -> defacement."""
    web = dict(srcip=ATTACKER, decoder="web-accesslog")
    seq = [wazuh_alert("31101", 5, "Web server 400 error code.", ["web", "accesslog"], "07:29:40", **web)
           for _ in range(10)]
    seq += [
        wazuh_alert("31151", 10, "Multiple web server 400 error codes from same source ip.",
                    ["web", "accesslog", "web_scan", "recon"], "07:29:41", **web),
        wazuh_alert("31106", 6, "A web attack returned code 200 (success).",
                    ["web", "accesslog", "attack"], "07:31:42", mitre=["T1190"], **web),
    ]
    seq += [wazuh_alert("5760", 5, "sshd: authentication failed.", ["syslog", "sshd", "authentication_failed"],
                        "07:31:50", srcip=ATTACKER, dstuser="testuser") for _ in range(6)]
    seq += [
        wazuh_alert("40112", 12, "Multiple authentication failures followed by a success.",
                    ["syslog", "attacks"], "07:31:55", srcip=ATTACKER, dstuser="testuser",
                    mitre=["T1078", "T1110"]),
        # host-local events: no source IP
        wazuh_alert("5901", 8, "New group added to the system.", ["syslog", "adduser"], "07:32:08", decoder="groupadd"),
        wazuh_alert("5902", 8, "New user added to the system.", ["syslog", "adduser"], "07:32:08", decoder="useradd"),
        wazuh_alert("2947", 5, "User added to group sudo.", ["syslog", "usermod"], "07:32:16", decoder="usermod"),
        wazuh_alert("550", 7, "Integrity checksum changed.", ["ossec", "syscheck"], "07:33:00",
                    decoder="syscheck_integrity_changed", fim_path="/var/www/html/dvwa/index.php",
                    mitre=["T1565.001"]),
    ]
    return seq


def post_all(client, alerts):
    return [client.post("/api/v1/alerts", json=a, headers=HEADERS).json() for a in alerts]


def test_kill_chain_becomes_one_critical_incident(client):
    results = post_all(client, lab_kill_chain())
    assert {r["incident_id"] for r in results} == {1}  # 23 alerts -> 1 incident

    incidents = client.get("/api/v1/incidents").json()
    assert len(incidents) == 1
    inc = client.get(f"/api/v1/incidents/{incidents[0]['id']}").json()

    assert inc["alert_count"] == 23
    assert inc["src_ip"] == ATTACKER
    assert inc["severity"] == "critical"
    assert inc["risk_score"] == 100
    assert inc["stages"] == ["reconnaissance", "credential_access", "exploitation", "initial_access",
                             "privilege_escalation", "persistence", "impact"]
    assert set(inc["flags"]) == {"successful_access", "persistence", "privilege_escalation", "web_content_modified"}
    assert inc["users"] == ["testuser"]
    assert {"T1078", "T1110", "T1190", "T1565.001"} <= set(inc["mitre_ids"])
    assert inc["title"].startswith("Web exploitation succeeded, backdoor account created, web content modified")
    assert "from 192.168.56.1" in inc["title"]
    assert any("sudo" in r for r in inc["score_reasons"])
    assert inc["rule_breakdown"][0]["rule_id"] == "40112"  # highest level first
    assert "Reconnaissance → Credential access" in inc["summary"]


def test_bruteforce_only_incident_is_high(client):
    alerts = [wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd", "authentication_failed"],
                          "08:00:00", srcip=ATTACKER, dstuser="testuser") for _ in range(30)]
    alerts.append(wazuh_alert("40112", 12, "Multiple authentication failures followed by a success.",
                              ["syslog", "attacks"], "08:00:05", srcip=ATTACKER, dstuser="testuser"))
    post_all(client, alerts)
    inc = client.get("/api/v1/incidents").json()[0]
    assert inc["title"] == "Brute-force login succeeded on victim-web from 192.168.56.1"
    assert inc["stages"] == ["credential_access", "initial_access"]
    # 60 (level 12) + 15 (successful access) + 5 (2 stages) + 3 (31 alerts) = 83 -> high.
    # Only further steps (persistence, impact) push an incident to critical.
    assert inc["risk_score"] == 83
    assert inc["severity"] == "high"


def test_different_attackers_get_separate_incidents(client):
    post_all(client, [
        wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:00:00", srcip=ATTACKER),
        wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:00:01", srcip=OTHER_ATTACKER),
    ])
    assert len(client.get("/api/v1/incidents").json()) == 2


def test_events_outside_window_start_a_new_incident(client):
    post_all(client, [
        wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:00:00", srcip=ATTACKER),
        wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "10:30:00", srcip=ATTACKER),
    ])
    assert len(client.get("/api/v1/incidents").json()) == 2


def test_low_uncategorised_noise_does_not_open_incidents(client):
    r = post_all(client, [
        wazuh_alert("52002", 5, "Apparmor DENIED", ["apparmor"], "09:00:00", decoder="kernel"),
        # seen on 19 Dec: Wazuh's own level-9 events on the SOC server during a restart
        wazuh_alert("502", 9, "Wazuh server started.", ["ossec"], "09:00:01",
                    agent="synthetix-soc-server", decoder="ossec"),
    ])
    assert [x["incident_id"] for x in r] == [None, None]
    assert client.get("/api/v1/incidents").json() == []


def test_ipless_lines_logged_just_before_the_attacker_ip_are_merged(client):
    """Seen on 19 Dec: two unix_chkpwd failures (no IP) logged 2 ms before the first sshd line."""
    post_all(client, [
        wazuh_alert("5557", 5, "unix_chkpwd: Password check failed.", ["pam", "authentication_failed"],
                    "09:42:44", decoder="unix_chkpwd"),
        wazuh_alert("5557", 5, "unix_chkpwd: Password check failed.", ["pam", "authentication_failed"],
                    "09:42:44", decoder="unix_chkpwd"),
        wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd", "authentication_failed"],
                    "09:42:45", srcip=ATTACKER, dstuser="testuser"),
        wazuh_alert("40112", 12, "Multiple authentication failures followed by a success.",
                    ["syslog", "attacks"], "09:42:56", srcip=ATTACKER, dstuser="testuser"),
    ])
    incidents = client.get("/api/v1/incidents").json()
    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == 4
    assert incidents[0]["src_ip"] == ATTACKER
    assert incidents[0]["title"] == "Brute-force login succeeded on victim-web from 192.168.56.1"


def test_ipless_incident_is_not_merged_with_a_different_attacker_ip(client):
    post_all(client, [
        wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:00:00", srcip=ATTACKER),
        wazuh_alert("5557", 5, "unix_chkpwd: Password check failed.", ["pam"], "09:00:01", decoder="unix_chkpwd"),
        wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:00:02", srcip=OTHER_ATTACKER),
    ])
    incidents = client.get("/api/v1/incidents").json()
    assert sorted(i["src_ip"] for i in incidents) == sorted([ATTACKER, OTHER_ATTACKER])
    assert sorted(i["alert_count"] for i in incidents) == [1, 2]


def test_resolved_incident_is_not_reused_and_status_update_needs_token(client):
    post_all(client, [wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:00:00", srcip=ATTACKER)])
    assert client.patch("/api/v1/incidents/1", json={"status": "resolved"}).status_code == 401
    assert client.patch("/api/v1/incidents/1", json={"status": "bogus"}, headers=HEADERS).status_code == 422
    assert client.patch("/api/v1/incidents/1", json={"status": "resolved"}, headers=HEADERS).json()["status"] == "resolved"
    post_all(client, [wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:01:00", srcip=ATTACKER)])
    assert len(client.get("/api/v1/incidents").json()) == 2


def test_stats_report_alert_fatigue_reduction(client):
    post_all(client, lab_kill_chain())
    s = client.get("/api/v1/stats").json()
    assert s["incidents"]["total"] == 1
    assert s["incidents"]["alerts_correlated"] == 23
    assert s["incidents"]["alerts_per_incident"] == 23.0


def test_min_severity_filter(client):
    post_all(client, [wazuh_alert("5760", 5, "sshd: authentication failed.", ["sshd"], "09:00:00", srcip=ATTACKER)])
    post_all(client, lab_kill_chain())
    assert len(client.get("/api/v1/incidents", params={"min_severity": "critical"}).json()) == 1
    assert len(client.get("/api/v1/incidents").json()) == 2


def test_rebuild_recorrelates_existing_alerts(client):
    post_all(client, lab_kill_chain())
    r = client.post("/api/v1/incidents/rebuild", headers=HEADERS)
    assert r.json() == {"incidents": 1}
    assert client.get("/api/v1/incidents").json()[0]["alert_count"] == 23


def test_migration_adds_incident_column_to_v01_database(tmp_path):
    db_file = tmp_path / "old.db"
    con = sqlite3.connect(db_file)
    con.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, wazuh_id VARCHAR(64), rule_level INTEGER, "
                "category VARCHAR(32), raw JSON)")
    con.commit()
    con.close()
    factory = make_session_factory(f"sqlite:///{db_file}")
    cols = {c["name"] for c in inspect(factory.kw["bind"]).get_columns("alerts")}
    assert "incident_id" in cols


def test_incremental_aggregates_match_full_recompute(client, tmp_path):
    from app.correlation import recompute_incident
    from app.models import Incident

    post_all(client, lab_kill_chain())
    incremental = client.get("/api/v1/incidents/1").json()

    factory = make_session_factory(f"sqlite:///{tmp_path / 'test.db'}")
    with factory() as db:
        inc = db.get(Incident, 1)
        recompute_incident(db, inc)
        db.commit()
    full = client.get("/api/v1/incidents/1").json()
    for field in ("alert_count", "max_level", "stages", "flags", "mitre_ids", "users",
                  "risk_score", "severity", "title", "summary", "rule_breakdown"):
        assert incremental[field] == full[field], field


def test_incident_from_older_version_is_rebuilt_once_then_updated(client, tmp_path):
    from app.models import Incident

    post_all(client, lab_kill_chain()[:12])  # recon + SQLi
    factory = make_session_factory(f"sqlite:///{tmp_path / 'test.db'}")
    with factory() as db:  # simulate an incident written by v0.2.1 (no rule_counts)
        inc = db.get(Incident, 1)
        inc.rule_counts = None
        db.commit()
    post_all(client, lab_kill_chain()[12:])
    inc = client.get("/api/v1/incidents/1").json()
    assert inc["alert_count"] == 23
    assert sum(r["count"] for r in inc["rule_breakdown"]) == 23
    assert inc["severity"] == "critical"
