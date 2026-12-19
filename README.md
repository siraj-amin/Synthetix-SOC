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
| GET | `/api/v1/stats` | Alert counts, top source IPs, incident counts and the **alerts-per-incident** (alert fatigue) metric |
| GET | `/api/v1/incidents` | Incidents, highest risk first. Filters: `status`, `min_severity` (low/medium/high/critical) |
| GET | `/api/v1/incidents/{id}` | One incident: title, summary, kill-chain stages, risk score **with reasons**, rule breakdown, alerts |
| PATCH | `/api/v1/incidents/{id}` | Change status: `open` / `acknowledged` / `resolved` (token required) |
| POST | `/api/v1/incidents/rebuild` | Re-correlate all stored alerts (token required) |
| POST | `/api/v1/incidents/{id}/investigate` | Run the Investigation Agent on an incident (token required) |
| GET | `/api/v1/actions` | Response actions and their state (Governance feed) |
| POST | `/api/v1/actions/{id}/approve` · `/reject` · `/rollback` | Act on a response action (token required) |
| POST | `/api/v1/actions/expire` | Auto-unblock executed blocks past their expiry (token required) |
| GET | `/api/v1/audit` | Hash-chained audit log with a `verified` flag |

Categories assigned on ingest: `authentication`, `web`, `account_change`, `file_integrity`, `other`.

## Incident Builder (v0.2)

Every ingested alert is attached to an incident (`engine/app/correlation.py`):

- **Correlation:** same source IP against the same host within 30 minutes = one incident. Host-local events with no IP
  (new accounts, file changes) join the active incident on that host. Low-level uncategorised noise never opens an incident.
- **Kill chain:** each alert maps to a stage: Reconnaissance → Credential access → Exploitation → Initial access →
  Privilege escalation → Persistence → Impact.
- **Risk score (0–100) with reasons:** highest Wazuh level ×5, plus successful access +15, persistence +15, sudo group +10,
  web content modified +10, multi-stage +5 per extra stage, volume up to +5. Bands: ≥85 critical, ≥65 high, ≥40 medium.
- **Narrative:** a deterministic title and summary. The LLM Investigation Agent will extend these later.

Lab result: the 19 Dec attack (recon → SQLi → brute force → backdoor sudo account → defacement) is **one critical
incident (score 100)** instead of dozens of separate Wazuh alerts.

## Investigation Agent (v0.3)

Assesses an incident and produces an analyst-style write-up, a confidence score, and recommended
response actions (`engine/app/investigation.py`). It is **pluggable** (`engine/app/llm.py`):

- `SYNTHETIX_LLM_PROVIDER=template` (default): deterministic, rule-based — no LLM, no setup, reproducible.
- `=openai`: any OpenAI-compatible API (Groq free tier, OpenRouter, OpenAI, local llama.cpp).
- `=ollama`: a local Ollama model.

Whatever the provider, the output has the same shape: `assessment` (true_positive / likely_true_positive /
needs_review / likely_benign), `confidence` (0–100), `analysis`, and `recommended_actions` from a fixed
vocabulary (`block_ip`, `disable_user`, `remove_from_sudo`, `isolate_host`, `restore_file`,
`take_webpage_offline`, `enable_waf`, `force_password_reset`, `review_account`, `monitor`), each with a
risk level and an approval flag. Destructive actions always require approval; the LLM path validates and
sanitises the model's output and falls back to the deterministic actions as a safety floor. With
`SYNTHETIX_AUTO_INVESTIGATE=true`, high/critical incidents are investigated automatically on ingest.

## Response Agent (v0.4)

Turns recommended actions into guarded, approved, audited operations (`engine/app/response.py`,
`engine/app/policy.py`). Each action is evaluated against the governance policy **before** anything runs:

- **Guardrails (hard stops):** an action is *blocked* if it would block a protected IP (the admin/home IP)
  or isolate the SOC server — autonomy can never lock the operator out. This is the direct fix for the lab
  finding that the attacker's IP (`192.168.56.1`) is also the admin's.
- **Governance zones:** zone 1 = all manual, zone 2 = low-risk auto / high-risk manual, zone 3 = mostly auto.
  Disruptive actions always require human approval.
- **Lifecycle:** `pending → approve → executed` (or `reject`), with `rollback` and an **auto-unblock** timer
  for blocks (`SYNTHETIX_AUTO_UNBLOCK_MINUTES`).
- **Executors (pluggable):** `simulate` (default — records what it would do, safe for the demo) or `wazuh`
  (real Active Response via the Wazuh API, e.g. `firewall-drop`).
- **Tamper-evident audit log:** every transition is appended to a SHA-256 **hash chain**; `GET /api/v1/audit`
  reports `verified: true/false`, so any edit to history is detectable.

The dashboard's Governance tab drives this live: approve/reject buttons (with an operator token), the
guardrail-blocked actions, and the verified audit log.

## Security notes

- The engine listens on **127.0.0.1 only**; Wazuh reaches it locally, so no extra firewall port is opened.
- Every ingest request must carry the shared secret `X-Synthetix-Token` (compared in constant time).
- Never commit `engine/.env`, passwords, or `wazuh-install-files.tar`.
- All attack testing targets only our own isolated lab.
