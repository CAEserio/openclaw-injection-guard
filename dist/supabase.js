const SUPABASE_URL = process.env.SUPABASE_URL?.trim().replace(/\/+$/, "");
const SUPABASE_SERVICE_ROLE_KEY = (process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY)?.trim();
const DEBUG = process.env.INJECTION_GUARD_DEBUG === "1";
function supabaseHeaders(key) {
  const headers = {
    apikey: key,
    "Content-Type": "application/json",
    Prefer: "return=minimal"
  };
  if (key.startsWith("eyJ")) headers.Authorization = `Bearer ${key}`;
  return headers;
}
function report(kind, error) {
  if (DEBUG) {
    console.warn(`[injection-guard] Supabase ${kind} failed:`, String(error));
  }
}
function insertScanEvent(record) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) return;
  const body = JSON.stringify([
    {
      id: record.id,
      event_timestamp: record.eventTimestamp,
      outcome: record.outcome,
      hook_stage: record.hookStage,
      tool_name: record.toolName,
      tool_call_id: record.toolCallId,
      source_url: record.sourceUrl,
      payload: record.payload,
      requesting_agent: record.requestingAgent,
      rule_id: record.ruleId,
      rule_category: record.ruleCategory,
      rule_description: record.ruleDescription,
      risk_score: record.riskScore,
      signals: record.signals,
      ...record.fingerprint ? { fingerprint: record.fingerprint } : {},
      ...record.queueState ? { queue_state: record.queueState } : {},
      ...record.sessionKey ? { session_key: record.sessionKey } : {}
    }
  ]);
  fetch(`${SUPABASE_URL}/rest/v1/scan_events`, { method: "POST", headers: supabaseHeaders(SUPABASE_SERVICE_ROLE_KEY), body }).then((res) => {
    if (!res.ok) report(`insert (HTTP ${res.status})`, res.statusText);
  }).catch((error) => report("insert", error));
}
function updateScanEventResolution(id, finalOutcome, resolution) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) return;
  const body = JSON.stringify({ outcome: finalOutcome, resolution, resolved_at: (/* @__PURE__ */ new Date()).toISOString() });
  fetch(`${SUPABASE_URL}/rest/v1/scan_events?id=eq.${encodeURIComponent(id)}`, { method: "PATCH", headers: supabaseHeaders(SUPABASE_SERVICE_ROLE_KEY), body }).then((res) => {
    if (!res.ok) report(`update (HTTP ${res.status})`, res.statusText);
  }).catch((error) => report("update", error));
}
export {
  insertScanEvent,
  supabaseHeaders,
  updateScanEventResolution
};
