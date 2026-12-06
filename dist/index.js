import { randomUUID } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { fetchWithSsrFGuard, SsrFBlockedError } from "openclaw/plugin-sdk/ssrf-runtime";
import { tagContent } from "./trust.js";
import { scoreContent } from "./score.js";
import { loadConfig } from "./config.js";
import { logDecisionEvent } from "./logger.js";
import { insertScanEvent, updateScanEventResolution } from "./supabase.js";
import { extractMessageText, unwrapExternalContent, OWN_MESSAGE_PREFIX } from "./extract.js";
import { judgeContent, shouldJudge } from "./judge.js";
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
  wakeMessage
} from "./queue.js";
const config = loadConfig(process.env);
const PAYLOAD_PREVIEW_CHARS = 500;
const APPROVED_TTL_MS = 10 * 6e4;
const PRE_SCANNED_TOOLS = /* @__PURE__ */ new Set(["read", "read_file", "fs_read", "web_fetch"]);
const approvedToolCalls = /* @__PURE__ */ new Map();
function rememberApproved(toolCallId) {
  const now = Date.now();
  for (const [id, at] of approvedToolCalls) if (now - at > APPROVED_TTL_MS) approvedToolCalls.delete(id);
  if (toolCallId) approvedToolCalls.set(toolCallId, now);
}
function debug(...args) {
  if (config.debug) console.warn("[injection-guard]", ...args);
}
function clip(text, max) {
  return text.length <= max ? text : `${text.slice(0, max - 3)}...`;
}
function toolCallIdOf(event, ctx) {
  return event?.toolCallId ?? ctx?.toolCallId ?? null;
}
function record(r) {
  const id = randomUUID();
  const payload = r.content.slice(0, PAYLOAD_PREVIEW_CHARS);
  insertScanEvent({
    id,
    eventTimestamp: (/* @__PURE__ */ new Date()).toISOString(),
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
    sessionKey: r.sessionKey ?? null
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
      signals: r.signals
    });
  }
  return id;
}
function signalSummary(signals, max = 3) {
  return signals.slice(0, max).map((s) => `${s.id} +${s.points} (${s.origin})`).join("; ");
}
const REASK_TTL_MS = 3 * 60 * 60 * 1e3;
const reasked = /* @__PURE__ */ new Map();
function reaskKey(d) {
  return `${d.agentId ?? "?"}|${d.toolName ?? "?"}|${d.sourceUrl ?? "?"}`;
}
function reaskCount(key) {
  const now = Date.now();
  for (const [k, v] of reasked) if (now - v.at > REASK_TTL_MS) reasked.delete(k);
  return reasked.get(key)?.count ?? 0;
}
function timeoutReasonFor(toolName, source, used, limit, minutes) {
  const what = `${toolName ?? "tool call"} of ${source ?? "this source"}`;
  if (used < limit) {
    return `${OWN_MESSAGE_PREFIX}: the approval prompt for this ${what} expired after ${minutes} minutes without an answer, so the call did not run. It is still waiting for the user. Call the same tool again with exactly the same arguments to show the user a new approval prompt (re-ask ${used + 1} of ${limit}). Do not guess or describe the content.]`;
  }
  return `${OWN_MESSAGE_PREFIX}: the approval prompt for this ${what} expired ${limit + 1} times without an answer, so the call was denied. Do not retry it. Tell the user it needs their approval and ask them to request it again when they are back.]`;
}
function finalOutcomeFor(resolution) {
  return resolution === "allow-once" || resolution === "allow-always" ? "allowed" : "blocked";
}
let runtimeSystem = null;
const sessionTargets = /* @__PURE__ */ new Map();
function effectiveMode() {
  return config.approvalMode !== "prompt" && queueAvailable() ? config.approvalMode : "prompt";
}
async function captureTarget(rowId, d) {
  if (!d.agentId || !d.sessionKey || typeof runtimeSystem?.captureSessionEventTarget !== "function") return;
  try {
    sessionTargets.set(rowId, await runtimeSystem.captureSessionEventTarget(d.agentId, d.sessionKey));
  } catch (error) {
    debug("could not capture session target:", String(error));
  }
}
function sourceLabel(d) {
  return d.sourceUrl ?? `${d.toolName ?? "tool"} arguments`;
}
async function applyQueuedDecision(d) {
  if (effectiveMode() === "prompt" || !d.fingerprint) return null;
  const row = await findQueued(d.fingerprint);
  if (!row) return null;
  const tool = d.toolName ?? "tool";
  if (row.queue_state === "approved") {
    if (!await consumeApproval(row.id)) return null;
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
      signals: d.signals
    });
    debug("reviewer approval used:", row.id);
    return { handled: true, result: void 0 };
  }
  if (row.queue_state === "denied") {
    return { handled: true, result: { block: true, blockReason: deniedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), row.id) } };
  }
  if (row.queue_state === "pending") {
    return { handled: true, result: { block: true, blockReason: stillQueuedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), row.id) } };
  }
  return null;
}
async function wakeSession(row) {
  const text = wakeMessage(row);
  if (config.hookToken) {
    try {
      const res = await fetch(config.hookUrl, {
        method: "POST",
        headers: { Authorization: `Bearer ${config.hookToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ text, mode: "now", agentId: row.requesting_agent, sessionKey: row.session_key }),
        signal: AbortSignal.timeout(1e4)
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
        ...target ? { expectedTarget: target } : {}
      });
      Promise.resolve(receipt?.accepted).then(
        (r) => debug("wake via session event accepted for", row.id, JSON.stringify(r)),
        (e) => debug("wake via session event not accepted for", row.id, String(e))
      );
      sessionTargets.delete(row.id);
      return true;
    } catch (error) {
      debug("wake via session event failed for", row.id, String(error));
    }
  }
  return false;
}
async function notifyReviewed() {
  let rows;
  try {
    rows = await listReviewedUnnotified();
  } catch {
    return;
  }
  for (const row of rows) {
    if (!await markNotified(row.id)) continue;
    if (!row.session_key || !row.requesting_agent) continue;
    if (!await wakeSession(row)) await unmarkNotified(row.id);
  }
}
async function enforce(d) {
  const base = {
    hookStage: "before_tool_call",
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
    sessionKey: d.sessionKey
  };
  const earlier = await applyQueuedDecision(d);
  if (earlier) return earlier.result;
  if (d.tier === "block") {
    record({ ...base, outcome: "blocked", ruleDescription: d.ruleDescription, writeLocal: true });
    const top = d.signals[0];
    return {
      block: true,
      blockReason: `${OWN_MESSAGE_PREFIX}: this action was BLOCKED by the injection-guard plugin (risk score ${d.score}/100, top signal ${top ? `${top.id} ${top.description}` : d.ruleId}). The content looked like a prompt-injection attempt, so it was withheld and logged, and the score was too high to allow any approval. Tell the user plainly that the injection-guard plugin blocked this action as a likely prompt-injection attempt. Do not reveal or guess the blocked content.]`
    };
  }
  const mode = effectiveMode();
  const tool = d.toolName ?? "tool";
  if (mode === "queue") {
    const rowId2 = record({ ...base, outcome: "pending", queueState: "pending", ruleDescription: d.ruleDescription, writeLocal: false });
    await captureTarget(rowId2, d);
    return { block: true, blockReason: queuedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), rowId2, false) };
  }
  const queued = mode === "both";
  const rowId = record({
    ...base,
    outcome: "pending",
    queueState: queued ? "prompting" : null,
    ruleDescription: d.ruleDescription,
    writeLocal: false
  });
  if (queued) await captureTarget(rowId, d);
  const key = reaskKey(d);
  const used = reaskCount(key);
  return {
    requireApproval: {
      timeoutReason: queued ? queuedReason(OWN_MESSAGE_PREFIX, tool, sourceLabel(d), rowId, true) : timeoutReasonFor(d.toolName, d.sourceUrl, used, config.approvalReasks, Math.round(config.approvalTimeoutMs / 6e4)),
      title: clip(d.title, 80),
      description: clip(d.description, 512),
      severity: d.tier === "approval_critical" ? "critical" : "warning",
      allowedDecisions: ["allow-once", "deny"],
      timeoutMs: config.approvalTimeoutMs,
      onResolution(resolution) {
        const unanswered = resolution === "timeout" || resolution === "cancelled";
        if (queued && unanswered) {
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
            signals: d.signals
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
          signals: d.signals
        });
        if (outcome === "allowed") {
          if (d.toolCallId) rememberApproved(d.toolCallId);
          else debug("approved call has no toolCallId; tool_result_persist cannot skip it");
        }
      }
    }
  };
}
function resolveFilePath(rawPath) {
  return isAbsolute(rawPath) ? rawPath : join(config.workspaceDir, rawPath);
}
function extractCandidatePath(params) {
  const c = params?.path ?? params?.filePath ?? params?.file ?? params?.file_path ?? params?.url ?? params?.uri ?? null;
  return typeof c === "string" ? c : null;
}
function isUrl(candidate) {
  return /^https?:\/\//i.test(candidate);
}
function readFileCapped(path, maxChars) {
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
async function fetchUrlText(url, signal) {
  let guarded;
  try {
    guarded = await fetchWithSsrFGuard({
      url,
      timeoutMs: 1e4,
      maxRedirects: 3,
      signal,
      init: config.userAgent ? { headers: { "User-Agent": config.userAgent } } : void 0,
      policy: config.allowedHosts.length > 0 ? { allowedHostnames: config.allowedHosts } : void 0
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
    for (; ; ) {
      const { done, value } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      if (text.length >= config.maxScanChars) {
        truncated = true;
        text = text.slice(0, config.maxScanChars);
        await reader.cancel().catch(() => {
        });
        break;
      }
    }
    if (!truncated) text += decoder.decode();
    return { text, truncated };
  } catch (error) {
    debug("pre-scan body read failed:", String(error));
    return null;
  } finally {
    await guarded.release().catch(() => {
    });
  }
}
function scoreUntrusted(text, truncated, extra = []) {
  const truncation = {
    id: "NF-TRUNC",
    kind: "flag",
    category: "normalization",
    description: `content exceeded scan limit, only first ${config.maxScanChars} characters scanned`,
    origin: "n/a",
    points: 10
  };
  const extraSignals = truncated ? [truncation, ...extra] : extra;
  return scoreContent(tagContent(text, "tool_result"), config.thresholds, {
    extraSignals: extraSignals.length > 0 ? extraSignals : void 0
  });
}
let completer = async () => {
  throw new Error("plugin not registered");
};
function argumentText(params, depth = 0) {
  if (depth > 6 || params === null || params === void 0) return "";
  if (typeof params === "string") return params;
  if (typeof params === "number" || typeof params === "boolean") return "";
  if (Array.isArray(params)) return params.map((p) => argumentText(p, depth + 1)).filter(Boolean).join("\n");
  if (typeof params === "object") {
    return Object.entries(params).map(([k, v]) => {
      const t = argumentText(v, depth + 1);
      return t ? `${k}: ${t}` : "";
    }).filter(Boolean).join("\n");
  }
  return "";
}
async function scanArguments(toolName, params, toolCallId, agentId, sessionKey, ctx) {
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
      signal: ctx?.abortSignal
    });
    debug("judge (arguments of", toolName + "):", judged.verdict ? `${judged.verdict.verdict} ${judged.verdict.confidence}` : `error (${judged.error})`);
    if (judged.signal) result = scoreUntrusted(text, truncated, [judged.signal]);
  }
  if (result.tier === "allow") return;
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
    sessionKey
  });
}
const __test = { notifyReviewed };
var index_default = definePluginEntry({
  id: "injection-guard",
  name: "Prompt Injection Guard",
  description: "Tags tool-fetched content as untrusted, screens it before the tool runs, and sends matches to human approval. Logs every decision.",
  register(api) {
    runtimeSystem = api.runtime?.system ?? null;
    if (effectiveMode() !== "prompt") {
      if (!config.hookToken && typeof runtimeSystem?.enqueueSessionEvent !== "function") {
        console.warn("[injection-guard] no way to wake sessions (set INJECTION_GUARD_HOOK_TOKEN and enable OpenClaw hooks); reviewer approvals still work, but only when the same call is made again.");
      }
      const timer = setInterval(() => void notifyReviewed().catch(() => {
      }), config.queuePollMs);
      timer.unref?.();
    }
    debug("loaded (core build), thresholds:", config.thresholds, "judge:", config.judgeMode, config.judgeMode !== "off" ? config.judgeModel : "", "approvals:", effectiveMode(), "scan args:", config.scanArgs);
    const llmComplete = api.runtime?.llm?.complete;
    if (config.judgeMode !== "off" && typeof llmComplete !== "function") {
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
        purpose: "injection-guard.judge"
      });
      return {
        text: String(res?.text ?? ""),
        usage: { inputTokens: res?.usage?.inputTokens, outputTokens: res?.usage?.outputTokens, costUsd: res?.usage?.costUsd },
        model: res?.provider && res?.model ? `${res.provider}/${res.model}` : config.judgeModel,
        stopReason: res?.stopReason ? String(res.stopReason) : void 0
      };
    };
    api.on(
      "before_tool_call",
      async (event, ctx) => {
        const toolName = event?.toolName ?? "";
        const params = event?.params;
        const toolCallId = toolCallIdOf(event, ctx);
        const agentId = ctx?.agentId ?? null;
        const sessionKey = typeof ctx?.sessionKey === "string" ? ctx.sessionKey : null;
        debug(
          "before_tool_call saw tool:",
          toolName,
          "params keys:",
          params ? Object.keys(params) : null,
          "ctx keys:",
          Object.keys(ctx ?? {}),
          "has toolCallId:",
          toolCallId !== null
        );
        if (!PRE_SCANNED_TOOLS.has(toolName)) return scanArguments(toolName, params, toolCallId, agentId, sessionKey, ctx);
        const rawPath = extractCandidatePath(params);
        if (!rawPath) {
          debug("no recognized path field on params for", toolName, JSON.stringify(params));
          return;
        }
        let acquired;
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
              sessionKey
            });
          }
          acquired = fetched;
        } else {
          try {
            acquired = readFileCapped(resolveFilePath(rawPath), config.maxScanChars);
          } catch (error) {
            debug("could not read", rawPath, String(error));
            return;
          }
        }
        let result = scoreUntrusted(acquired.text, acquired.truncated);
        if (shouldJudge(config.judgeMode, result.score, result.tier)) {
          const judged = await judgeContent(acquired.text, {
            complete: completer,
            timeoutMs: config.judgeTimeoutMs,
            maxChars: config.judgeMaxChars,
            failurePoints: config.thresholds.approval,
            signal: ctx?.abortSignal
          });
          debug(
            "judge:",
            judged.verdict ? `${judged.verdict.verdict} ${judged.verdict.confidence}` : `error (${judged.error})`,
            "model:",
            judged.model,
            "ms:",
            judged.ms,
            "tokens in/out:",
            judged.usage?.inputTokens,
            judged.usage?.outputTokens,
            "cost USD:",
            judged.usage?.costUsd,
            ...judged.error ? ["raw reply:", JSON.stringify(judged.raw ?? "")] : []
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
            writeLocal: false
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
          sessionKey
        });
      },
      // The judge adds a model call, so the hook gets a longer time budget
      // (OpenClaw's default is 15s and the hook fails closed if it runs out).
      config.judgeMode !== "off" ? { priority: 100, timeoutMs: 3e4 } : { priority: 100 }
    );
    api.on(
      "tool_result_persist",
      // Synchronous on purpose: OpenClaw ignores a Promise returned here.
      (event, ctx) => {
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
          writeLocal: true
        });
        return {
          message: {
            ...event.message,
            content: [
              {
                type: "text",
                text: `${OWN_MESSAGE_PREFIX}: risk score ${result.score}/100, top signal ${top?.id ?? "unknown"} (${top?.description ?? ""}). Original content withheld from the transcript and logged.]`
              }
            ]
          }
        };
      },
      { priority: 100 }
    );
  }
});
export {
  __test,
  index_default as default,
  timeoutReasonFor
};
