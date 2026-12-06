import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { Signal } from "./score.js";

/**
 * Local audit log (O3): one JSON line per decision, appended to a text
 * file. Always on, no external dependencies, and the record of truth even
 * when Supabase is not configured.
 *
 * Synchronous on purpose: the `tool_result_persist` hook is synchronous,
 * so nothing in this call chain can use await. A logging failure must never
 * break a security decision, so errors are swallowed (and printed).
 */

export interface DecisionEvent {
  timestamp: string; // ISO 8601
  outcome: "allowed" | "blocked";
  payload: string; // truncated preview of the content
  sourceUrl: string | null;
  requestingAgent: string | null;
  ruleId: string;
  ruleCategory: string;
  ruleDescription: string;
  riskScore?: number | null;
  signals?: Signal[] | null;
}

const MAX_PAYLOAD_CHARS = 500;

export function logDecisionEvent(logFilePath: string, event: Omit<DecisionEvent, "timestamp">): void {
  const record: DecisionEvent = {
    timestamp: new Date().toISOString(),
    ...event,
    payload: event.payload.slice(0, MAX_PAYLOAD_CHARS),
  };
  try {
    mkdirSync(dirname(logFilePath), { recursive: true });
    appendFileSync(logFilePath, JSON.stringify(record) + "\n", "utf8");
  } catch (error) {
    // eslint-disable-next-line no-console
    console.warn("[injection-guard] could not write the local log:", String(error));
  }
}
