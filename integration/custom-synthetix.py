#!/usr/bin/env python3
"""Wazuh -> Synthetix-SOC integration.

Wazuh's integrator (wazuh-integratord) runs this script once per matching alert with:
    argv[1] = path to a temporary file holding the alert (JSON)
    argv[2] = <api_key> from ossec.conf  -> sent as the X-Synthetix-Token header
    argv[3] = <hook_url> from ossec.conf -> the engine's /api/v1/alerts endpoint

Uses only the Python standard library, so nothing extra has to be installed into
Wazuh's bundled Python.

Install on the Wazuh server (see docs/phase3-ingestion.md):
    /var/ossec/integrations/custom-synthetix      (copy of the bundled 'slack' launcher)
    /var/ossec/integrations/custom-synthetix.py   (this file)
"""

import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

LOG_FILE = "/var/ossec/logs/integrations.log"
TIMEOUT_SECONDS = 10
RETRIES = 3


def log(message: str) -> None:
    line = f"{datetime.now(timezone.utc).isoformat()} custom-synthetix: {message}\n"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        sys.stderr.write(line)


def send(alert: dict, token: str, url: str) -> int:
    body = json.dumps(alert).encode("utf-8")
    last_error = None
    for attempt in range(1, RETRIES + 1):
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "X-Synthetix-Token": token},
        )
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            # 4xx = our request is wrong (bad token, bad JSON): retrying won't help.
            if 400 <= exc.code < 500:
                raise
            last_error = exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last_error = exc
        time.sleep(attempt)  # 1s, 2s, 3s back-off
    raise RuntimeError(f"engine unreachable after {RETRIES} attempts: {last_error}")


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        log(f"bad arguments: expected <alert_file> <api_key> <hook_url>, got {len(argv) - 1}")
        return 2
    alert_file, token, url = argv[1], argv[2], argv[3]
    try:
        with open(alert_file, encoding="utf-8") as fh:
            alert = json.load(fh)
    except (OSError, ValueError) as exc:
        log(f"could not read alert file {alert_file}: {exc}")
        return 1

    rule = alert.get("rule", {})
    try:
        status = send(alert, token, url)
        log(f"sent alert id={alert.get('id')} rule={rule.get('id')} level={rule.get('level')} -> HTTP {status}")
        return 0
    except urllib.error.HTTPError as exc:
        log(f"engine rejected alert id={alert.get('id')}: HTTP {exc.code} {exc.reason}")
    except Exception as exc:  # noqa: BLE001 - never crash the integrator
        log(f"failed to send alert id={alert.get('id')}: {exc}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
