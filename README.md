# Synthetix-SOC

**Agentic AI-Based Autonomous SOC Analyst**: a multi-agent framework for explainable threat reasoning and autonomous response in SME environments.
Final Year Project, Iqra University. Team: Siraj Ahmed, Mehak, Talha · Supervisor: Ms. Syeda Kiran Fatima.

## How it fits together

```
victim endpoints ──(Wazuh agent, 1514/tcp)──▶ Wazuh 4.14 (manager + indexer + dashboard)
                                                   │  custom-synthetix integration (level ≥ 5, JSON)
                                                   ▼
                                     Synthetix engine (FastAPI)  ── stores normalised alerts
                                                   │
                     Detection → Investigation → Response → Reporting agents (next phases)
                                                   │
                                           React dashboard
```

**Two deployments of the same dashboard:**
- **Private, real:** served on the SOC server and opened through an SSH tunnel (like the Wazuh dashboard). A SOC console must not face the internet.
- **Public showcase:** Vercel, with demo data (later: a sanitised snapshot of real lab incidents).

Wazuh **detects and correlates** single events. Synthetix-SOC adds what an analyst does next:
it links related alerts into one incident, explains it, scores confidence, and proposes or takes a guardrailed response.

## Repository layout

| Folder | Contents |
|---|---|
| `engine/` | FastAPI service that receives and stores Wazuh alerts (Phase 3). Agents will live here too |
| `integration/` | `custom-synthetix.py`, the Wazuh integration that forwards alerts to the engine, plus the `ossec.conf` snippet |
| `deploy/` | systemd unit for running the engine on the server |
| `samples/` | Real alerts from our lab (rule 40112 brute force, rule 550 FIM defacement), used by the tests |
| `scripts/` | Helpers (e.g. `send_sample.py` to post the samples to a running engine) |
| `datasets/` | Labelled raw attack logs from Phase 2 (S0–S5) |
| `index.html`, `src/`, `package.json`, `vite.config.js` | React dashboard (Vite). Deployed as the public showcase at https://synthetixsoc.vercel.app (mock data for now) |
| `docs/` | Setup guides — start with `docs/phase3-ingestion.md` |

## Quick start (local development)

Dashboard (from the repo root):

```bash
npm install
npm run dev        # http://localhost:5173
```

Engine:

```bash
cd engine
python3 -m venv ../.venv && source ../.venv/bin/activate     # Windows: ..\.venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                                          # 19 tests should pass

export SYNTHETIX_INGEST_TOKEN=dev-token                      # Windows PowerShell: $env:SYNTHETIX_INGEST_TOKEN="dev-token"
uvicorn app.main:app --reload
# in another terminal:
python ../scripts/send_sample.py --token dev-token
# then open http://127.0.0.1:8000/docs
```

## API (v0.1)

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness check |
| POST | `/api/v1/alerts` | Ingest one Wazuh alert (header `X-Synthetix-Token` required) |
| GET | `/api/v1/alerts` | List alerts. Filters: `min_level`, `agent`, `category`, `src_ip`, `limit` |
| GET | `/api/v1/alerts/{id}` | One alert in full, including the original Wazuh JSON |
| GET | `/api/v1/stats` | Counts by category and severity, top source IPs |

Categories assigned on ingest: `authentication`, `web`, `account_change`, `file_integrity`, `other`.

## Security notes

- The engine listens on **127.0.0.1 only**; Wazuh reaches it locally, so no extra firewall port is opened.
- Every ingest request must carry the shared secret `X-Synthetix-Token` (compared in constant time).
- Never commit `engine/.env`, passwords, or `wazuh-install-files.tar`.
- All attack testing targets only our own isolated lab.
