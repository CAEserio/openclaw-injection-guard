/**
 * Supabase sink (dashboard-facing).
 *
 * The local .txt log (logger.ts) is the always-on record. This module is
 * additive and fire-and-forget: a Supabase hiccup must never affect a
 * decision or slow down a hook. If SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY
 * aren't set, every function here silently does nothing.
 *
 * Key: SUPABASE_SECRET_KEY (new sb_secret_... format) or
 * SUPABASE_SERVICE_ROLE_KEY (legacy). Either bypasses row level security,
 * so it must stay server-side, never in a browser or in git.
 *
 * Two write paths:
 *  - insertScanEvent: one row per decision. Approval-flow rows start as
 *    outcome "pending".
 *  - updateScanEventResolution: called from onResolution once OpenClaw
 *    resolves the approval, using the same row id generated at insert time.
 */
import type { Signal } from "./score.js";

const SUPABASE_URL = process.env.SUPABASE_URL?.trim().replace(/\/+$/, "");
// Either a new secret key (sb_secret_...) or a legacy service_role key (a
// JWT starting eyJ). SUPABASE_SECRET_KEY is accepted as the newer name.
const SUPABASE_SERVICE_ROLE_KEY = (process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY)?.trim();
const DEBUG = process.env.INJECTION_GUARD_DEBUG === "1";

export type ScanOutcome = "blocked" | "allowed" | "pending";
export type HookStage = "before_tool_call" | "tool_result_persist";
export type ApprovalResolution = "allow-once" | "allow-always" | "deny" | "timeout" | "cancelled";

export interface ScanEventRecord {
  id: string; // caller-generated UUID, so a later update can target this exact row
  eventTimestamp: string; // ISO 8601
  outcome: ScanOutcome;
  hookStage: HookStage;
  toolName: string | null;
  toolCallId: string | null;
  sourceUrl: string | null;
  payload: string; // caller truncates and redacts before passing in
  requestingAgent: string | null;
  ruleId: string | null;
  ruleCategory: string | null;
  ruleDescription: string | null;
  riskScore: number | null;
  signals: Signal[] | null;
  /** Approval queue fields (queue.ts); left out for plain log rows. */
  fingerprint?: string | null;
  queueState?: string | null;
  sessionKey?: string | null;
}

/**
 * New secret keys (sb_secret_...) are not JWTs: Supabase rejects them in
 * the Authorization header, so they go only in `apikey`. Legacy
 * service_role keys are JWTs and are also sent as a Bearer token, as the
 * old API expected.
 */
export function supabaseHeaders(key: string): Record<string, string> {
  const headers: Record<string, string> = {
    apikey: key,
    "Content-Type": "application/json",
    Prefer: "return=minimal",
  };
  if (key.startsWith("eyJ")) headers.Authorization = `Bearer ${key}`;
  return headers;
}

function report(kind: string, error: unknown) {
  if (DEBUG) {
    // eslint-disable-next-line no-console
    console.warn(`[injection-guard] Supabase ${kind} failed:`, String(error));
  }
}

export function insertScanEvent(record: ScanEventRecord): void {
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
      ...(record.fingerprint ? { fingerprint: record.fingerprint } : {}),
      ...(record.queueState ? { queue_state: record.queueState } : {}),
      ...(record.sessionKey ? { session_key: record.sessionKey } : {}),
    },
  ]);

  // Never awaited by callers. Errors are swallowed, never thrown.
  fetch(`${SUPABASE_URL}/rest/v1/scan_events`, { method: "POST", headers: supabaseHeaders(SUPABASE_SERVICE_ROLE_KEY), body })
    .then((res) => {
      if (!res.ok) report(`insert (HTTP ${res.status})`, res.statusText);
    })
    .catch((error) => report("insert", error));
}

export function updateScanEventResolution(id: string, finalOutcome: "blocked" | "allowed", resolution: ApprovalResolution): void {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) return;

  const body = JSON.stringify({ outcome: finalOutcome, resolution, resolved_at: new Date().toISOString() });

  fetch(`${SUPABASE_URL}/rest/v1/scan_events?id=eq.${encodeURIComponent(id)}`, { method: "PATCH", headers: supabaseHeaders(SUPABASE_SERVICE_ROLE_KEY), body })
    .then((res) => {
      if (!res.ok) report(`update (HTTP ${res.status})`, res.statusText);
    })
    .catch((error) => report("update", error));
}
