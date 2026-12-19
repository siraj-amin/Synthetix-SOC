// Live-data client for the Synthetix engine.
//
// API_BASE is empty by default, so the dashboard calls the engine same-origin
// (/api/v1/...). That works when the engine serves the built dashboard, and in
// `npm run dev` the Vite proxy (vite.config.js) forwards /api to the engine.
// On Vercel there is no engine at the same origin, so the calls fail and the UI
// falls back to the built-in demo data.

export const API_BASE = import.meta.env.VITE_API_BASE ?? "";

const SEVERITY_UPPER = { low: "LOW", medium: "MEDIUM", high: "HIGH", critical: "CRITICAL" };

function hhmm(iso) {
  if (!iso) return "";
  // The engine stores UTC; some serialisations omit the timezone, so assume Z.
  const normalized = /Z|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z";
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return "";
  return d.toISOString().slice(11, 16) + " UTC";
}

// Map one engine incident (GET /api/v1/incidents) to the shape the UI renders.
export function mapIncident(e) {
  const sev = e.severity || "low";
  return {
    id: "INC-" + String(e.id).padStart(4, "0"),
    _id: e.id,
    time: hhmm(e.last_seen),
    severity: SEVERITY_UPPER[sev] || "LOW",
    type: e.title || "Incident",
    host: e.agent_name || "—",
    srcIp: e.src_ip || null,
    score: Math.round(e.risk_score || 0),
    confidence: e.confidence ?? null, // set by the Investigation Agent
    assessment: e.assessment ?? null,
    mitre: (e.mitre_ids && e.mitre_ids[0]) || "—",
    mitreCount: (e.mitre_ids || []).length,
    status: (e.status || "open").toUpperCase(),
    zone: sev === "critical" || sev === "high" ? 2 : 1,
    chain: e.stage_labels && e.stage_labels.length ? e.stage_labels : ["Uncategorised"],
    alertCount: e.alert_count || 0,
    users: e.users || [],
    _live: true,
  };
}

async function getJSON(path) {
  const r = await fetch(API_BASE + path, { headers: { Accept: "application/json" } });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

export async function fetchDashboard() {
  const [incidents, stats] = await Promise.all([
    getJSON("/api/v1/incidents?limit=50"),
    getJSON("/api/v1/stats"),
  ]);
  return { incidents: incidents.map(mapIncident), stats };
}

export async function fetchIncidentDetail(id) {
  return getJSON("/api/v1/incidents/" + id);
}

export async function fetchActions() {
  return getJSON("/api/v1/actions");
}

export async function fetchAudit() {
  return getJSON("/api/v1/audit");
}

// Operator token for privileged actions (approve/reject). Stored locally in the browser;
// the dashboard is reached over the private SSH tunnel, never the public internet.
const TOKEN_KEY = "synthetix_operator_token";
export const getOperatorToken = () => localStorage.getItem(TOKEN_KEY) || "";
export const setOperatorToken = (t) => localStorage.setItem(TOKEN_KEY, t || "");

export async function actionDecision(actionId, verb) {
  const token = getOperatorToken();
  if (!token) throw new Error("no operator token set");
  const r = await fetch(`${API_BASE}/api/v1/actions/${actionId}/${verb}`, {
    method: "POST",
    headers: { "X-Synthetix-Token": token, Accept: "application/json" },
  });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}
