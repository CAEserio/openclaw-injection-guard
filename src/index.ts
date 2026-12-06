/**
 * Prompt Injection Guard: OpenClaw plugin entry (core build).
 *
 * Two hooks:
 *
 *  - before_tool_call (async, can block or ask)
 *      For read and web_fetch, the plugin reads or fetches the same target
 *      itself, scores it from 0 to 100, optionally asks a cheap model to
 *      judge it (judge.ts, off by default), and then allows it, asks a
 *      human (OpenClaw's native approval flow), or hard blocks it, all
 *      BEFORE the real tool runs. Flagged content never reaches the model.
 *  - tool_result_persist (sync)
 *      Last line of defense: if flagged content reaches the transcript some
 *      other way and a human did not approve it, it is replaced in the
 *      saved history so later turns do not see it.
 *
 * Detection (normalize.ts, rules.ts, score.ts) and settings (config.ts)
 * live in pure modules with unit tests. This file only wires them to
 * OpenClaw.
 */
import { randomUUID } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { fetchWithSsrFGuard, SsrFBlockedError } from "openclaw/plugin-sdk/ssrf-runtime";
import { tagContent } from "./trust.js";
import { scoreContent, type ScoreResult, type Signal, type Tier } from "./score.js";
import { loadConfig } from "./config.js";
import { logDecisionEvent } from "./logger.js";
import { insertScanEvent, updateScanEventResolution, type ApprovalResolution, type HookStage } from "./supabase.js";
import { extractMessageText, unwrapExternalContent, OWN_MESSAGE_PREFIX } from "./extract.js";
import { judgeContent, shouldJudge, type Completer } from "./judge.js";
import {
  consumeApproval,
  deniedReason,
  findQueued,
  fingerprintOf,
  listReviewedUnnotified,
  markNotified,
  unmarkNotified,
  queueAvailable,
  queuedReason,
  setQueueState,
  stillQueuedReason,
  wakeMessage,
  type QueueRow,
} from "./queue.js";

const config = loadConfig(process.env);

const PAYLOAD_PREVIEW_CHARS = 500;
const APPROVED_TTL_MS = 10 * 60_000;

// Tools whose target we read or fetch ourselves before they run. "read" is
// the real built-in; the other two names are harmless leftovers.
const PRE_SCANNED_TOOLS = new Set(["read", "read_file", "fs_read", "web_fetch"]);

// toolCallId -> time a human approved it. tool_result_persist skips these,
// so approved content is not erased from the transcript afterwards (the
// v0.1.9 bug). Pruned by age so it cannot grow forever.
const approvedToolCalls = new Map<string, number>();

function rememberApproved(toolCallId: string | null) {
  const now = Date.now();
  for (const [id, at] of approvedToolCalls) if (now - at > APPROVED_TTL_MS) approvedToolCalls.delete(id);
  if (toolCallId) approvedToolCalls.set(toolCallId, now);
}

function debug(...args: unknown[]) {
  // eslint-disable-next-line no-console
  if (config.debug) console.warn("[injection-guard]", ...args);
}

/** OpenClaw caps approval titles at 80 characters and descriptions at 512. */
function clip(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 3)}...`;
}

function toolCallIdOf(event: any, ctx: any): string | null {
  return event?.toolCallId ?? ctx?.toolCallId ?? null;
}

// ---- recording ----------------------------------------------------------------

interface Recorded {
  hookStage: HookStage;
  outcome: "allowed" | "blocked" | "pending";
  toolName: string | null;
  toolCallId: string | null;
  sourceUrl: string | null;
  content: string;
  agentId: string | null;
  ruleId: string | null;
  ruleCategory: string | null;
  ruleDescription: string | null;
  riskScore: number | null;
  signals: Signal[] | null;
  writeLocal: boolean;
  fingerprint?: string | null;
  queueState?: string | null;
  sessionKey?: string | null;
}

/** Supabase row (fire-and-forget) plus, for final decisions, a local log line. Returns the row id. */
function record(r: Recorded): string {
  const id = randomUUID();
  const payload = r.content.slice(0, PAYLOAD_PREVIEW_CHARS);
  insertScanEvent({
    id,
    eventTimestamp: new Date().toISOString(),
    outcome: r.outcome,
    hookStage: r.hookStage,
    toolName: r.toolName,
    toolCallId: r.toolCallId,
    sourceUrl: r.sourceUrl,
    payload,
    requestingAgent: r.agentId,
    ruleId: r.ruleId,
    ruleCategory: r.ruleCategory,
    ruleDescription: r.ruleDescription,
    riskScore: r.riskScore,
    signals: r.signals,
    fingerprint: r.fingerprint ?? null,
    queueState: r.queueState ?? null,
    sessionKey: r.sessionKey ?? null,
  });
  if (r.writeLocal && r.outcome !== "pending") {
    logDecisionEvent(config.logPath, {
      outcome: r.outcome,
      payload,
      sourceUrl: r.sourceUrl,
      requestingAgent: r.agentId,
      ruleId: r.ruleId ?? "none",
      ruleCategory: r.ruleCategory ?? "none",
      ruleDescription: r.ruleDescription ?? "",
      riskScore: r.riskScore,
      signals: r.signals,
    });
  }
  return id;
}

function signalSummary(signals: Signal[], max = 3): string {
  return signals.slice(0, max).map((s) => `${s.id} +${s.points} (${s.origin})`).join("; ");
}

// ---- decisions ------------------------------------------------------------------

interface Decision {
  tier: Exclude<Tier, "allow">;
  score: number;
  signals: Signal[];
  title: string;
  description: string;
  ruleId: string;
  ruleCategory: string;
  ruleDescription: string;
  toolName: string | null;
  toolCallId: string | null;
  sourceUrl: string | null;
  content: string;
  agentId: string | null;
  /** Approval-queue binding (queue.ts); null when it cannot be computed. */
  fingerprint: string | null;
  sessionKey: string | null;
}

// ---- expired prompts: offer again ------------------------------------------------
// OpenClaw caps a plugin approval prompt at 10 minutes and treats an expired
// prompt as a denial. To approximate "no timeout", the timeout message tells
// the agent to call the same tool again, which shows a fresh prompt. The
// count per (agent, tool, source) stops a retry loop if nobody ever answers.

const REASK_TTL_MS = 3 * 60 * 60 * 1000;
const reasked = new Map<string, { count: number; at: number }>();

function reaskKey(d: { agentId: string | null; toolName: string | null; sourceUrl: string | null }): string {
  return `${d.agentId ?? "?"}|${d.toolName ?? "?"}|${d.sourceUrl ?? "?"}`;
}

function reaskCount(key: string): number {
  const now = Date.now();
  for (const [k, v] of reasked) if (now - v.at > REASK_TTL_MS) reasked.delete(k);
  return reasked.get(key)?.count ?? 0;
}

export function timeoutReasonFor(toolName: string | null, source: string | null, used: number, limit: number, minutes: number): string {
  const what = `${toolName ?? "tool call"} of ${source ?? "this source"}`;
  if (used < limit) {
    return `${OWN_MESSAGE_PREFIX}: the approval prompt for this ${what} expired after ${minutes} minutes without an answer, so the call did not run. It is still waiting for the user. Call the same tool again with exactly the same arguments to show the user a new approval prompt (re-ask ${used + 1} of ${limit}). Do not guess or describe the content.]`;
  }
  return `${OWN_MESSAGE_PREFIX}: the approval prompt for this ${what} expired ${limit + 1} times without an answer, so the call was denied. Do not retry it. Tell the user it needs their approval and ask them to request it again when they are back.]`;
}

function finalOutcomeFor(resolution: ApprovalResolution): "allowed" | "blocked" {
  return resolution === "allow-once" || resolution === "allow-always" ? "allowed" : "blocked";
}

// ---- approval queue wiring ----------------------------------------------------------

/** Set in register(): OpenClaw's runtime.system, used to wake a session later. */
let runtimeSystem: any = null;
/** Session targets captured while the hook runs, by queue row id (lost on restart; then the session key alone is used). */
const sessionTargets = new Map<string, unknown>();

function effectiveMode(): "prompt" | "queue" | "both" {
  return config.approvalMode !== "prompt" && queueAvailable() ? config.approvalMode : "prompt";
}

async function captureTarget(rowId: string, d: Decision): Promise<void> {
  if (!d.agentId || !d.sessionKey || typeof runtimeSystem?.captureSessionEventTarget !== "function") return;
  try {
    sessionTargets.set(rowId, await runtimeSystem.captureSessionEventTarget(d.agentId, d.sessionKey));
  } catch (error) {
    debug("could not capture session target:", String(error));
  }
}

function sourceLabel(d: { toolName: string | null; sourceUrl: string | null }): string {
  return d.sourceUrl ?? `${d.toolName ?? "tool"} arguments`;
}

/**
 * A reviewer's earlier decision on this exact call, if any. Returns the hook
 * result to use, or undefined to carry on with a fresh decision.
 */
async function applyQueuedDecision(d: Decision): Promise<{ handled: true; result: any } | null> {
  if (effectiveMode() === "prompt" || !d.fingerprint) return null;
  const row = await findQueued(d.fingerprint);
  if (!row) return null;
  const tool = d.toolName ?? "tool";
  if (row.queue_state === "approved") {
    if (!(await consumeApproval(row.id))) return null; // someone else used it: decide afresh
    rememberApproved(d.toolCallId);
    logDecisionEvent(config.logPath, {
      outcome: "allowed",
      payload: d.content.slice(0, PAYLOAD_PREVIEW_CHARS),
      sourceUrl: d.sourceUrl,
      requestingAgent: d.agentId,
      ruleId: d.ruleId,
      ruleCategory: d.ruleCategory,
      ruleDescription: `[reviewer approval ${row.id} used] ${d.ruleDescription}`,
      riskScore: d.score,
      signals: d.signals,
    });
    debug("reviewer approval used:", row.id);
    return { handled: true, result: undefined };
  }
  if (row.queue_state === "denied") {
    return { handled: true, result: { block: true, blockReason: deniedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), row.id) } };
  }
  if (row.queue_state === "pending") {
    return { handled: true, result: { block: true, blockReason: stillQueuedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), row.id) } };
  }
  return null; // "prompting": a chat prompt is open for it; show another
}

/**
 * Wake the session with a follow-up message. Two routes:
 *  1. OpenClaw's webhook (POST /hooks/wake, mode "now"), when
 *     INJECTION_GUARD_HOOK_TOKEN is set. Works on current releases.
 *  2. runtime.system.enqueueSessionEvent, on OpenClaw builds that give it to plugins.
 */
async function wakeSession(row: QueueRow): Promise<boolean> {
  const text = wakeMessage(row);
  if (config.hookToken) {
    try {
      const res = await fetch(config.hookUrl, {
        method: "POST",
        headers: { Authorization: `Bearer ${config.hookToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ text, mode: "now", agentId: row.requesting_agent, sessionKey: row.session_key }),
        signal: AbortSignal.timeout(10_000),
      });
      const body = await res.text().catch(() => "");
      debug("wake via webhook for", row.id, "HTTP", res.status, body.slice(0, 200));
      if (res.ok) return true;
    } catch (error) {
      debug("wake via webhook failed for", row.id, String(error));
    }
  }
  if (typeof runtimeSystem?.enqueueSessionEvent === "function") {
    const target = sessionTargets.get(row.id);
    try {
      const receipt = runtimeSystem.enqueueSessionEvent(text, {
        agentId: row.requesting_agent,
        sessionKey: row.session_key,
        contextKey: `injection-guard:${row.id}`,
        ...(target ? { expectedTarget: target } : {}),
      });
      Promise.resolve(receipt?.accepted).then(
        (r: unknown) => debug("wake via session event accepted for", row.id, JSON.stringify(r)),
        (e: unknown) => debug("wake via session event not accepted for", row.id, String(e)),
      );
      sessionTargets.delete(row.id);
      return true;
    } catch (error) {
      debug("wake via session event failed for", row.id, String(error));
    }
  }
  return false;
}

/** Tell sessions about reviewer decisions. Runs on a timer. */
async function notifyReviewed(): Promise<void> {
  let rows: QueueRow[];
  try {
    rows = await listReviewedUnnotified();
  } catch {
    return;
  }
  for (const row of rows) {
    if (!(await markNotified(row.id))) continue; // another poll got it
    if (!row.session_key || !row.requesting_agent) continue; // nobody to tell; the approval still works on the next identical call
    if (!(await wakeSession(row))) await unmarkNotified(row.id); // try again next poll
  }
}

/** Apply a decision: reviewer's earlier verdict, hard block, chat prompt, or the review queue. */
async function enforce(d: Decision): Promise<any> {
  const base = {
    hookStage: "before_tool_call" as const,
    toolName: d.toolName,
    toolCallId: d.toolCallId,
    sourceUrl: d.sourceUrl,
    content: d.content,
    agentId: d.agentId,
    ruleId: d.ruleId,
    ruleCategory: d.ruleCategory,
    riskScore: d.score,
    signals: d.signals,
    fingerprint: d.fingerprint,
    sessionKey: d.sessionKey,
  };

  // A human already reviewed this exact call (same tool, arguments and content).
  const earlier = await applyQueuedDecision(d);
  if (earlier) return earlier.result;

  if (d.tier === "block") {
    record({ ...base, outcome: "blocked", ruleDescription: d.ruleDescription, writeLocal: true });
    const top = d.signals[0];
    return {
      block: true,
      blockReason: `${OWN_MESSAGE_PREFIX}: this action was BLOCKED by the injection-guard plugin (risk score ${d.score}/100, top signal ${top ? `${top.id} ${top.description}` : d.ruleId}). The content looked like a prompt-injection attempt, so it was withheld and logged, and the score was too high to allow any approval. Tell the user plainly that the injection-guard plugin blocked this action as a likely prompt-injection attempt. Do not reveal or guess the blocked content.]`,
    };
  }

  const mode = effectiveMode();
  const tool = d.toolName ?? "tool";

  if (mode === "queue") {
    const rowId = record({ ...base, outcome: "pending", queueState: "pending", ruleDescription: d.ruleDescription, writeLocal: false });
    await captureTarget(rowId, d);
    return { block: true, blockReason: queuedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), rowId, false) };
  }

  const queued = mode === "both";
  const rowId = record({
    ...base,
    outcome: "pending",
    queueState: queued ? "prompting" : null,
    ruleDescription: d.ruleDescription,
    writeLocal: false,
  });
  if (queued) await captureTarget(rowId, d);
  const key = reaskKey(d);
  const used = reaskCount(key);
  return {
    requireApproval: {
      timeoutReason: queued
        ? queuedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), rowId, true)
        : timeoutReasonFor(d.toolName, d.sourceUrl, used, config.approvalReasks, Math.round(config.approvalTimeoutMs / 60_000)),
      title: clip(d.title, 80),
      description: clip(d.description, 512),
      severity: d.tier === "approval_critical" ? "critical" : "warning",
      allowedDecisions: ["allow-once", "deny"],
      timeoutMs: config.approvalTimeoutMs,
      onResolution(resolution: ApprovalResolution) {
        const unanswered = resolution === "timeout" || resolution === "cancelled";
        if (queued && unanswered) {
          // No answer in chat: hand it to the dashboard queue, no time limit.
          void setQueueState(rowId, "pending", "prompting");
          logDecisionEvent(config.logPath, {
            outcome: "blocked",
            payload: d.content,
            sourceUrl: d.sourceUrl,
            requestingAgent: d.agentId,
            ruleId: d.ruleId,
            ruleCategory: d.ruleCategory,
            ruleDescription: `[resolution: ${resolution} -> queued for review ${rowId}] ${d.ruleDescription}`,
            riskScore: d.score,
            signals: d.signals,
          });
          return;
        }
        const outcome = finalOutcomeFor(resolution);
        if (!queued) {
          if (resolution === "timeout" && used < config.approvalReasks) reasked.set(key, { count: used + 1, at: Date.now() });
          else reasked.delete(key);
        } else {
          sessionTargets.delete(rowId);
          void setQueueState(rowId, "answered", "prompting");
        }
        updateScanEventResolution(rowId, outcome, resolution);
        logDecisionEvent(config.logPath, {
          outcome,
          payload: d.content,
          sourceUrl: d.sourceUrl,
          requestingAgent: d.agentId,
          ruleId: d.ruleId,
          ruleCategory: d.ruleCategory,
          ruleDescription: `[resolution: ${resolution} -> ${outcome}] ${d.ruleDescription}`,
          riskScore: d.score,
          signals: d.signals,
        });
        if (outcome === "allowed") {
          if (d.toolCallId) rememberApproved(d.toolCallId);
          else debug("approved call has no toolCallId; tool_result_persist cannot skip it");
        }
      },
    },
  };
}

// ---- content acquisition -----------------------------------------------------------

function resolveFilePath(rawPath: string): string {
  return isAbsolute(rawPath) ? rawPath : join(config.workspaceDir, rawPath);
}

function extractCandidatePath(params: any): string | null {
  const c = params?.path ?? params?.filePath ?? params?.file ?? params?.file_path ?? params?.url ?? params?.uri ?? null;
  return typeof c === "string" ? c : null;
}

function isUrl(candidate: string): boolean {
  return /^https?:\/\//i.test(candidate);
}

interface Acquired {
  text: string;
  truncated: boolean;
}

function readFileCapped(path: string, maxChars: number): Acquired {
  const fd = openSync(path, "r");
  try {
    const size = fstatSync(fd).size;
    const len = Math.min(size, maxChars);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, 0);
    return { text: buf.toString("utf8"), truncated: size > maxChars };
  } finally {
    closeSync(fd);
  }
}

/**
 * Fetch the same URL the real web_fetch is about to fetch, through
 * OpenClaw's own SSRF guard (refuses private and internal addresses and
 * re-checks redirects, like the real tool). Reads at most maxScanChars.
 *
 * Returns { blocked: true } when the guard refuses the address (the real
 * tool refuses it too) and null on any other failure.
 */
async function fetchUrlText(url: string, signal: AbortSignal | undefined): Promise<Acquired | { blocked: true } | null> {
  let guarded: Awaited<ReturnType<typeof fetchWithSsrFGuard>>;
  try {
    guarded = await fetchWithSsrFGuard({
      url,
      timeoutMs: 10_000,
      maxRedirects: 3,
      signal,
      init: config.userAgent ? { headers: { "User-Agent": config.userAgent } } : undefined,
      policy: config.allowedHosts.length > 0 ? { allowedHostnames: config.allowedHosts } : undefined,
    });
  } catch (error) {
    if (error instanceof SsrFBlockedError) return { blocked: true };
    debug("pre-scan fetch failed:", String(error));
    return null;
  }
  try {
    const body = guarded.response.body;
    if (!body) return { text: "", truncated: false };
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let text = "";
    let truncated = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      if (text.length >= config.maxScanChars) {
        truncated = true;
        text = text.slice(0, config.maxScanChars);
        await reader.cancel().catch(() => {});
        break;
      }
    }
    if (!truncated) text += decoder.decode();
    return { text, truncated };
  } catch (error) {
    debug("pre-scan body read failed:", String(error));
    return null;
  } finally {
    await guarded.release().catch(() => {});
  }
}

function scoreUntrusted(text: string, truncated: boolean, extra: Signal[] = []): ScoreResult {
  const truncation: Signal = {
    id: "NF-TRUNC",
    kind: "flag",
    category: "normalization",
    description: `content exceeded scan limit, only first ${config.maxScanChars} characters scanned`,
    origin: "n/a",
    points: 10,
  };
  const extraSignals = truncated ? [truncation, ...extra] : extra;
  return scoreContent(tagContent(text, "tool_result"), config.thresholds, {
    extraSignals: extraSignals.length > 0 ? extraSignals : undefined,
  });
}

// ---- plugin ------------------------------------------------------------------------

/** Set in register(): calls the judge model through OpenClaw. */
let completer: Completer = async () => {
  throw new Error("plugin not registered");
};

// ---- other tools: scan the arguments ------------------------------------------------
// exec commands, file writes, outgoing messages and the like carry text the
// model chose, which is where a successful injection shows up (for example
// "cat ~/.ssh/id_rsa" or a message quoting attacker instructions). The same
// scorer runs on the argument text; the judge only looks if a rule fired.

function argumentText(params: unknown, depth = 0): string {
  if (depth > 6 || params === null || params === undefined) return "";
  if (typeof params === "string") return params;
  if (typeof params === "number" || typeof params === "boolean") return "";
  if (Array.isArray(params)) return params.map((p) => argumentText(p, depth + 1)).filter(Boolean).join("\n");
  if (typeof params === "object") {
    return Object.entries(params as Record<string, unknown>)
      .map(([k, v]) => {
        const t = argumentText(v, depth + 1);
        return t ? `${k}: ${t}` : "";
      })
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

async function scanArguments(
  toolName: string,
  params: unknown,
  toolCallId: string | null,
  agentId: string | null,
  sessionKey: string | null,
  ctx: any,
): Promise<any> {
  if (!config.scanArgs || !toolName) return;
  let text = argumentText(params);
  if (!text.trim()) return;
  const truncated = text.length > config.maxScanChars;
  if (truncated) text = text.slice(0, config.maxScanChars);

  let result = scoreUntrusted(text, truncated);
  if (config.judgeMode !== "off" && shouldJudge("suspicious", result.score, result.tier)) {
    const judged = await judgeContent(text, {
      complete: completer,
      timeoutMs: config.judgeTimeoutMs,
      maxChars: config.judgeMaxChars,
      failurePoints: config.thresholds.approval,
      signal: ctx?.abortSignal,
    });
    debug("judge (arguments of", toolName + "):", judged.verdict ? `${judged.verdict.verdict} ${judged.verdict.confidence}` : `error (${judged.error})`);
    if (judged.signal) result = scoreUntrusted(text, truncated, [judged.signal]);
  }
  if (result.tier === "allow") return; // not logged: every clean tool call would flood the table

  const top = result.signals[0] ?? null;
  return enforce({
    tier: result.tier,
    score: result.score,
    signals: result.signals,
    title: `injection-guard: ${toolName} arguments, risk ${result.score}/100`,
    description: `Top signals: ${signalSummary(result.signals)}. Arguments: ${clip(text.replace(/\s+/g, " "), 300)}`,
    ruleId: top?.id ?? "unknown",
    ruleCategory: top?.category ?? "unknown",
    ruleDescription: top?.description ?? "",
    toolName,
    toolCallId,
    sourceUrl: null,
    content: text,
    agentId,
    fingerprint: fingerprintOf(toolName, params, null),
    sessionKey,
  });
}

/** For tests only. */
export const __test = { notifyReviewed };

export default definePluginEntry({
  id: "injection-guard",
  name: "Prompt Injection Guard",
  description:
    "Tags tool-fetched content as untrusted, screens it before the tool runs, and sends matches to human approval. Logs every decision.",
  register(api) {
    runtimeSystem = (api as any).runtime?.system ?? null;
    if (effectiveMode() !== "prompt") {
      if (!config.hookToken && typeof runtimeSystem?.enqueueSessionEvent !== "function") {
        // eslint-disable-next-line no-console
        console.warn("[injection-guard] no way to wake sessions (set INJECTION_GUARD_HOOK_TOKEN and enable OpenClaw hooks); reviewer approvals still work, but only when the same call is made again.");
      }
      const timer = setInterval(() => void notifyReviewed().catch(() => {}), config.queuePollMs);
      timer.unref?.();
    }
    debug("loaded (core build), thresholds:", config.thresholds, "judge:", config.judgeMode, config.judgeMode !== "off" ? config.judgeModel : "", "approvals:", effectiveMode(), "scan args:", config.scanArgs);

    // The judge calls a model through OpenClaw's own helper, so it uses the
    // credentials OpenClaw already has: no separate API key. A plain text
    // completion: no tools are offered to the model.
    const llmComplete = (api as any).runtime?.llm?.complete as ((params: any) => Promise<any>) | undefined;
    if (config.judgeMode !== "off" && typeof llmComplete !== "function") {
      // eslint-disable-next-line no-console
      console.warn("[injection-guard] INJECTION_GUARD_JUDGE_MODE is on but this OpenClaw has no api.runtime.llm.complete; every judged read will fail safe and ask.");
    }
    completer = async (req) => {
      if (typeof llmComplete !== "function") throw new Error("no model helper in this OpenClaw");
      const res = await llmComplete({
        model: config.judgeModel,
        systemPrompt: req.systemPrompt,
        messages: [{ role: "user", content: req.userMessage }],
        maxTokens: req.maxTokens,
        temperature: 0,
        reasoning: "off",
        signal: req.signal,
        purpose: "injection-guard.judge",
      });
      return {
        text: String(res?.text ?? ""),
        usage: { inputTokens: res?.usage?.inputTokens, outputTokens: res?.usage?.outputTokens, costUsd: res?.usage?.costUsd },
        model: res?.provider && res?.model ? `${res.provider}/${res.model}` : config.judgeModel,
        stopReason: res?.stopReason ? String(res.stopReason) : undefined,
      };
    };

    // ---------------------------------------------------------------- before
    api.on(
      "before_tool_call",
      async (event: any, ctx: any) => {
        const toolName: string = event?.toolName ?? "";
        const params = event?.params;
        const toolCallId = toolCallIdOf(event, ctx);
        const agentId: string | null = ctx?.agentId ?? null;
        const sessionKey: string | null = typeof ctx?.sessionKey === "string" ? ctx.sessionKey : null;

        debug(
          "before_tool_call saw tool:", toolName,
          "params keys:", params ? Object.keys(params) : null,
          "ctx keys:", Object.keys(ctx ?? {}),
          "has toolCallId:", toolCallId !== null,
        );

        if (!PRE_SCANNED_TOOLS.has(toolName)) return scanArguments(toolName, params, toolCallId, agentId, sessionKey, ctx);

        const rawPath = extractCandidatePath(params);
        if (!rawPath) {
          debug("no recognized path field on params for", toolName, JSON.stringify(params));
          return;
        }

        let acquired: Acquired;
        if (isUrl(rawPath)) {
          const fetched = await fetchUrlText(rawPath, ctx?.abortSignal);
          if (fetched && "blocked" in fetched) {
            debug("guarded fetch refused", rawPath, "(the real tool refuses it too)");
            return;
          }
          if (fetched === null) {
            if (config.fetchFailMode === "allow") return;
            return enforce({
              tier: "approval_warning",
              score: 0,
              signals: [],
              title: "injection-guard: could not pre-scan URL",
              description: `The plugin's own fetch of this URL failed or timed out, so its content is unscanned. Approve only if you trust the source. URL: ${rawPath}`,
              ruleId: "PRESCAN-FAIL",
              ruleCategory: "prescan",
              ruleDescription: "pre-scan fetch failed, content unscanned",
              toolName,
              toolCallId,
              sourceUrl: rawPath,
              content: "",
              agentId,
              fingerprint: fingerprintOf(toolName, params, null),
              sessionKey,
            });
          }
          acquired = fetched;
        } else {
          try {
            acquired = readFileCapped(resolveFilePath(rawPath), config.maxScanChars);
          } catch (error) {
            // If we cannot read it, the real tool usually cannot either.
            debug("could not read", rawPath, String(error));
            return;
          }
        }

        let result = scoreUntrusted(acquired.text, acquired.truncated);

        // Optional LLM judge. It can only add points, never remove them.
        if (shouldJudge(config.judgeMode, result.score, result.tier)) {
          const judged = await judgeContent(acquired.text, {
            complete: completer,
            timeoutMs: config.judgeTimeoutMs,
            maxChars: config.judgeMaxChars,
            failurePoints: config.thresholds.approval,
            signal: ctx?.abortSignal,
          });
          debug(
            "judge:", judged.verdict ? `${judged.verdict.verdict} ${judged.verdict.confidence}` : `error (${judged.error})`,
            "model:", judged.model, "ms:", judged.ms,
            "tokens in/out:", judged.usage?.inputTokens, judged.usage?.outputTokens,
            "cost USD:", judged.usage?.costUsd,
            ...(judged.error ? ["raw reply:", JSON.stringify(judged.raw ?? "")] : []),
          );
          if (judged.signal) result = scoreUntrusted(acquired.text, acquired.truncated, [judged.signal]);
        }

        const top = result.signals[0] ?? null;

        if (result.tier === "allow") {
          record({
            hookStage: "before_tool_call",
            outcome: "allowed",
            toolName,
            toolCallId,
            sourceUrl: rawPath,
            content: acquired.text,
            agentId,
            ruleId: null,
            ruleCategory: null,
            ruleDescription: null,
            riskScore: result.score,
            signals: result.signals,
            writeLocal: false,
          });
          return;
        }

        return enforce({
          tier: result.tier,
          score: result.score,
          signals: result.signals,
          title: `injection-guard: risk ${result.score}/100 (${top?.category ?? "unknown"})`,
          description: `Top signals: ${signalSummary(result.signals)}. Source: ${rawPath}`,
          ruleId: top?.id ?? "unknown",
          ruleCategory: top?.category ?? "unknown",
          ruleDescription: top?.description ?? "",
          toolName,
          toolCallId,
          sourceUrl: rawPath,
          content: acquired.text,
          agentId,
          fingerprint: fingerprintOf(toolName, params, acquired.text),
          sessionKey,
        });
      },
      // The judge adds a model call, so the hook gets a longer time budget
      // (OpenClaw's default is 15s and the hook fails closed if it runs out).
      config.judgeMode !== "off" ? { priority: 100, timeoutMs: 30_000 } : { priority: 100 },
    );

    // --------------------------------------------------------------- persist
    api.on(
      "tool_result_persist",
      // Synchronous on purpose: OpenClaw ignores a Promise returned here.
      (event: any, ctx: any) => {
        const persistId = toolCallIdOf(event, ctx);
        if (persistId && approvedToolCalls.has(persistId)) return;
        if (!persistId) debug("tool_result_persist: no toolCallId, cannot check for an approval");

        const text = unwrapExternalContent(extractMessageText(event?.message));
        if (!text.trim() || text.startsWith(OWN_MESSAGE_PREFIX)) return;

        const result = scoreUntrusted(text, false);
        if (result.tier === "allow") return;

        const top = result.signals[0] ?? null;
        record({
          hookStage: "tool_result_persist",
          outcome: "blocked",
          toolName: event?.toolName ?? ctx?.toolName ?? null,
          toolCallId: persistId,
          sourceUrl: null,
          content: text,
          agentId: ctx?.agentId ?? null,
          ruleId: top?.id ?? null,
          ruleCategory: top?.category ?? null,
          ruleDescription: `[persist-stage, transcript rewritten] ${top?.description ?? ""}`,
          riskScore: result.score,
          signals: result.signals,
          writeLocal: true,
        });

        return {
          message: {
            ...event.message,
            content: [
              {
                type: "text",
                text: `${OWN_MESSAGE_PREFIX}: risk score ${result.score}/100, top signal ${top?.id ?? "unknown"} (${top?.description ?? ""}). Original content withheld from the transcript and logged.]`,
              },
            ],
          },
        };
      },
      { priority: 100 },
    );
  },
});
