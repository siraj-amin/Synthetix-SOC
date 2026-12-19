# Phase 3 — Getting Wazuh alerts into the Synthetix engine

Goal: every Wazuh alert of level ≥ 5 is forwarded automatically to our engine, normalised, and stored.

```
Wazuh manager ── integratord ── custom-synthetix.py ──POST──▶ http://127.0.0.1:8000/api/v1/alerts ──▶ SQLite
(same Azure VM, nothing exposed to the internet)
```

Prompts used below: `PS C:\Users\Malik>` = Windows · `socadmin@synthetix-soc-server` = Azure VM.

---

## Part A — Code on GitHub

The code lives in `github.com/siraj-amin/Synthetix-SOC` (backend folders next to the existing Vite dashboard;
the Vercel deployment is unaffected). Add the Phase 2 attack logs from the lab laptop once:

```powershell
git clone https://github.com/siraj-amin/Synthetix-SOC.git D:\Lab\synthetix-soc
cd D:\Lab\synthetix-soc
copy D:\Lab\attack-logs\* datasets\
git add datasets
git commit -m "Add Phase 2 attack log dataset (S0-S5)"
git push
```

## Part B — Get the code onto the Azure server

The repo is private, so the server needs its own read-only key (a "deploy key"):

```bash
ssh-keygen -t ed25519 -C "synthetix-soc-server deploy" -f ~/.ssh/github_deploy -N ""
cat ~/.ssh/github_deploy.pub
```
On GitHub: repo → **Settings → Deploy keys → Add deploy key** → title `synthetix-soc-server`, paste the key,
leave **Allow write access unticked** → Add. Then on the server:

```bash
printf 'Host github.com\n  IdentityFile ~/.ssh/github_deploy\n  IdentitiesOnly yes\n' >> ~/.ssh/config
chmod 600 ~/.ssh/config
git clone git@github.com:siraj-amin/Synthetix-SOC.git ~/synthetix-soc
```
(Type `yes` to GitHub's fingerprint.) Updating later is just `cd ~/synthetix-soc && git pull`.

Note: the Azure firewall only restricts **inbound** traffic, so the server can reach GitHub.

## Part C — Run the engine on the server

```bash
cd ~/synthetix-soc
sudo apt install -y python3-venv
python3 -m venv .venv
.venv/bin/pip install -r engine/requirements.txt

# create the secret token and the .env file
cp engine/.env.example engine/.env
TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
sed -i "s|^SYNTHETIX_INGEST_TOKEN=.*|SYNTHETIX_INGEST_TOKEN=$TOKEN|" engine/.env
chmod 600 engine/.env

# run the tests on the server too
cd engine && ../.venv/bin/python -m pytest -q && cd ..
```

Install it as a service (starts automatically on every boot):

```bash
sudo cp deploy/synthetix-engine.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now synthetix-engine
systemctl status synthetix-engine --no-pager | head -5
curl -s http://127.0.0.1:8000/health
```
Expected: `active (running)` and `{"status":"ok","version":"0.1.0"}`.

## Part D — Connect Wazuh to the engine

```bash
sudo -v
# 1. the launcher (copy of Wazuh's own) + our script
sudo cp -p /var/ossec/integrations/slack /var/ossec/integrations/custom-synthetix
sudo cp ~/synthetix-soc/integration/custom-synthetix.py /var/ossec/integrations/
sudo chown root:wazuh /var/ossec/integrations/custom-synthetix /var/ossec/integrations/custom-synthetix.py
sudo chmod 750 /var/ossec/integrations/custom-synthetix /var/ossec/integrations/custom-synthetix.py

# 2. tell Wazuh to use it (adds a new <ossec_config> block at the end of the file)
TOKEN=$(grep ^SYNTHETIX_INGEST_TOKEN ~/synthetix-soc/engine/.env | cut -d= -f2)
printf '<ossec_config>\n  <integration>\n    <name>custom-synthetix</name>\n    <hook_url>http://127.0.0.1:8000/api/v1/alerts</hook_url>\n    <api_key>%s</api_key>\n    <level>5</level>\n    <alert_format>json</alert_format>\n  </integration>\n</ossec_config>\n' "$TOKEN" | sudo tee -a /var/ossec/etc/ossec.conf > /dev/null

# 3. restart the manager and check
sudo systemctl restart wazuh-manager
sleep 20
sudo grep -i "custom-synthetix" /var/ossec/logs/ossec.log | tail -n 3
```
Expected: `wazuh-integratord: INFO: Enabling integration for: 'custom-synthetix'.`

## Part E — Test end to end

1. From WSL, replay the brute force: `hydra -l testuser -P passwords2.txt -t 4 ssh://192.168.56.10`
2. On the server:

```bash
sudo tail -n 5 /var/ossec/logs/integrations.log          # lines ending "-> HTTP 201"
curl -s "http://127.0.0.1:8000/api/v1/alerts?min_level=10" | python3 -m json.tool | head -40
curl -s http://127.0.0.1:8000/api/v1/stats
```
You should see rule **40112** for `testuser` from `192.168.56.1` — now inside **our** database.

## Troubleshooting

| Symptom | Check / fix |
|---|---|
| `Invalid integration` in ossec.log | Name must start with `custom-`; both files exist in `/var/ossec/integrations/` with owner `root:wazuh`, mode 750 |
| `integrations.log` shows `HTTP 401` | Token in ossec.conf ≠ token in engine/.env → redo Part D step 2 (remove the old block first) |
| `integrations.log` shows `unreachable` | Engine not running → `sudo systemctl status synthetix-engine`, `journalctl -u synthetix-engine -n 30` |
| Nothing in integrations.log | No alert ≥ level 5 yet, or manager not restarted |
| Wazuh manager won't restart | XML typo → `sudo /var/ossec/bin/wazuh-analysisd -t` shows the error line |
