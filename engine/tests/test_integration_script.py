"""Runs the real Wazuh integration script against a tiny local HTTP server."""

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from tests.conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "integration" / "custom-synthetix.py"


def load_script(tmp_path):
    spec = importlib.util.spec_from_file_location("custom_synthetix", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.LOG_FILE = str(tmp_path / "integrations.log")
    module.time.sleep = lambda _s: None  # don't wait during retries in tests
    return module


def run_server(status: int):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append({"token": self.headers.get("X-Synthetix-Token"), "body": json.loads(body)})
            self.send_response(status)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, received


def test_script_posts_alert_with_token(tmp_path, bruteforce_alert):
    mod = load_script(tmp_path)
    server, received = run_server(201)
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps(bruteforce_alert))
    url = f"http://127.0.0.1:{server.server_port}/api/v1/alerts"

    assert mod.main(["custom-synthetix", str(alert_file), "secret-token", url]) == 0
    server.shutdown()

    assert received[0]["token"] == "secret-token"
    assert received[0]["body"]["rule"]["id"] == "40112"
    assert "HTTP 201" in (tmp_path / "integrations.log").read_text()


def test_script_reports_rejection(tmp_path, bruteforce_alert):
    mod = load_script(tmp_path)
    server, _ = run_server(401)
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps(bruteforce_alert))
    url = f"http://127.0.0.1:{server.server_port}/api/v1/alerts"

    assert mod.main(["custom-synthetix", str(alert_file), "bad", url]) == 1
    server.shutdown()
    assert "HTTP 401" in (tmp_path / "integrations.log").read_text()


def test_script_handles_unreachable_engine(tmp_path, bruteforce_alert):
    mod = load_script(tmp_path)
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps(bruteforce_alert))
    assert mod.main(["custom-synthetix", str(alert_file), "t", "http://127.0.0.1:9/api/v1/alerts"]) == 1
    assert "unreachable" in (tmp_path / "integrations.log").read_text()


def test_script_bad_arguments(tmp_path):
    mod = load_script(tmp_path)
    assert mod.main(["custom-synthetix"]) == 2
