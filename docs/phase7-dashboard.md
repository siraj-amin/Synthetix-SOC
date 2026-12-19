# Dashboard — live data wiring

The React dashboard reads incidents and stats from the engine. It calls the API **same-origin**
(`/api/v1/...`), so it works in three places with no code change:

| Where | How it gets data |
|---|---|
| **Vercel** (public showcase) | No engine at the same origin → calls fail → **falls back to built-in demo data**. The badge shows "DEMO DATA". |
| **Engine-served** (the real SOC) | The engine serves the built dashboard, so the API is same-origin. Badge shows "LIVE DATA". |
| **`npm run dev`** (local coding) | Vite proxies `/api` to the engine (see `vite.config.js`). |

Nothing is exposed to the internet: you reach the live dashboard through the same SSH tunnel as before.

## Run the live dashboard on the server (recommended for the demo)

Install Node once on the Azure server, build the dashboard, and let the engine serve it.

```bash
# on synthetix-soc-server
cd ~/synthetix-soc
git pull

# install Node 20 (once)
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# build the dashboard -> creates ~/synthetix-soc/dist
npm install
npm run build

# the engine serves dist/ automatically; restart it to pick it up
sudo systemctl restart synthetix-engine
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/     # 200 = dashboard served
```

Then from the laptop, open the tunnel (same idea as the Wazuh dashboard) and browse:

```powershell
ssh -o ServerAliveInterval=30 -L 8000:localhost:8000 socadmin@68.210.200.82
# browser: http://localhost:8000   (login page is the SOC dashboard; the API is same-origin)
```

To update the dashboard later: `git pull && npm run build && sudo systemctl restart synthetix-engine`.

## Run it locally while coding

```powershell
# terminal 1: tunnel the engine API to your laptop
ssh -L 8000:localhost:8000 socadmin@68.210.200.82
# terminal 2:
npm install
npm run dev        # http://localhost:5173, /api proxied to the tunnelled engine
```

## Notes

- `dist/` and `node_modules/` are git-ignored; the dashboard is built on the server (or by Vercel), not committed.
- Set `VITE_API_BASE` only if you ever host the dashboard on a different origin from the engine (not needed for the tunnel setup).
