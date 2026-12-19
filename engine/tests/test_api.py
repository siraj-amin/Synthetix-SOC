from tests.conftest import TOKEN

HEADERS = {"X-Synthetix-Token": TOKEN}


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_ingest_requires_valid_token(client, bruteforce_alert):
    assert client.post("/api/v1/alerts", json=bruteforce_alert).status_code == 401
    bad = client.post("/api/v1/alerts", json=bruteforce_alert, headers={"X-Synthetix-Token": "wrong"})
    assert bad.status_code == 401


def test_ingest_store_and_deduplicate(client, bruteforce_alert):
    first = client.post("/api/v1/alerts", json=bruteforce_alert, headers=HEADERS)
    assert first.status_code == 201
    assert first.json()["status"] == "stored"
    again = client.post("/api/v1/alerts", json=bruteforce_alert, headers=HEADERS)
    assert again.status_code == 200
    assert again.json() == {"status": "duplicate", "id": first.json()["id"]}


def test_list_filter_and_detail(client, bruteforce_alert, fim_alert):
    client.post("/api/v1/alerts", json=bruteforce_alert, headers=HEADERS)
    client.post("/api/v1/alerts", json=fim_alert, headers=HEADERS)

    everything = client.get("/api/v1/alerts").json()
    assert [a["rule_id"] for a in everything] == ["550", "40112"]  # newest first

    high = client.get("/api/v1/alerts", params={"min_level": 12}).json()
    assert [a["rule_id"] for a in high] == ["40112"]

    fim = client.get("/api/v1/alerts", params={"category": "file_integrity"}).json()
    assert fim[0]["fim_path"] == "/var/www/html/dvwa/index.php"

    detail = client.get(f"/api/v1/alerts/{fim[0]['id']}").json()
    assert "defaced by attacker" in detail["fim_diff"]
    assert detail["raw"]["rule"]["id"] == "550"


def test_stats(client, bruteforce_alert, fim_alert):
    client.post("/api/v1/alerts", json=bruteforce_alert, headers=HEADERS)
    client.post("/api/v1/alerts", json=fim_alert, headers=HEADERS)
    s = client.get("/api/v1/stats").json()
    assert s["total"] == 2
    assert s["by_category"] == {"authentication": 1, "file_integrity": 1}
    assert s["by_severity"] == {"high": 1, "medium": 1}
    assert s["top_src_ips"] == [["192.168.56.1", 1]]


def test_rejects_non_object_body(client):
    r = client.post("/api/v1/alerts", json=[1, 2], headers=HEADERS)
    assert r.status_code == 400


def test_unknown_alert_404(client):
    assert client.get("/api/v1/alerts/999").status_code == 404
