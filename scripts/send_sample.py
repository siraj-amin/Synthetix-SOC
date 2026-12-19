#!/usr/bin/env python3
"""Send the saved sample alerts to a running engine (for local testing without Wazuh).

Usage:
    python scripts/send_sample.py --token <SYNTHETIX_INGEST_TOKEN> [--url http://127.0.0.1:8000/api/v1/alerts]
"""

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--token", required=True)
    parser.add_argument("--url", default="http://127.0.0.1:8000/api/v1/alerts")
    args = parser.parse_args()

    for path in sorted(SAMPLES.glob("*.json")):
        req = urllib.request.Request(
            args.url,
            data=path.read_bytes(),
            method="POST",
            headers={"Content-Type": "application/json", "X-Synthetix-Token": args.token},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                print(f"{path.name}: HTTP {resp.status} {json.loads(resp.read())}")
        except urllib.error.HTTPError as exc:
            print(f"{path.name}: HTTP {exc.code} {exc.read().decode()}")


if __name__ == "__main__":
    main()
