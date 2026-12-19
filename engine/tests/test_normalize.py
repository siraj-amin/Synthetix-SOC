from datetime import timezone

import pytest

from app.normalize import categorize, normalize_wazuh_alert


def test_bruteforce_alert_is_normalized(bruteforce_alert):
    n = normalize_wazuh_alert(bruteforce_alert)
    assert n["wazuh_id"] == "1797634079.1220420"
    assert n["rule_id"] == "40112"
    assert n["rule_level"] == 12
    assert n["category"] == "authentication"
    assert n["src_ip"] == "192.168.56.1"
    assert n["dst_user"] == "testuser"
    assert n["agent_name"] == "victim-web"
    assert n["mitre_ids"] == ["T1078", "T1110"]
    assert "Initial Access" in n["mitre_tactics"]
    assert n["timestamp"].tzinfo is not None
    assert n["timestamp"].astimezone(timezone.utc).hour == 22


def test_fim_alert_is_normalized(fim_alert):
    n = normalize_wazuh_alert(fim_alert)
    assert n["rule_id"] == "550"
    assert n["category"] == "file_integrity"
    assert n["fim_path"] == "/var/www/html/dvwa/index.php"
    assert n["fim_event"] == "modified"
    assert "defaced by attacker" in n["fim_diff"]
    assert n["mitre_ids"] == ["T1565.001"]
    assert n["src_ip"] is None


def test_dashboard_copy_with_source_wrapper(bruteforce_alert):
    wrapped = {"_index": "wazuh-alerts-4.x-2026.12.18", "_id": "x", "_source": bruteforce_alert}
    assert normalize_wazuh_alert(wrapped)["rule_id"] == "40112"


def test_alert_without_id_is_rejected():
    with pytest.raises(ValueError):
        normalize_wazuh_alert({"rule": {"id": "1", "level": 3}})


@pytest.mark.parametrize(
    ("groups", "decoder", "expected"),
    [
        (["syslog", "adduser"], None, "account_change"),
        (["web", "accesslog", "attack"], "web-accesslog", "web"),
        (["syslog", "sshd", "authentication_failed"], "sshd", "authentication"),
        (["apparmor"], "kernel", "other"),
    ],
)
def test_categorize(groups, decoder, expected):
    assert categorize(groups, decoder) == expected
