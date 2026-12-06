/**
 * All plugin settings, read from environment variables in one place.
 *
 * Pure: takes an env object and returns a config, so it can be unit tested
 * with a fake env. index.ts calls loadConfig(process.env) once at startup.
 * Every bad value falls back to its default with a console warning.
 */
import { DEFAULT_THRESHOLDS, type Thresholds } from "./score.js";
import type { JudgeMode } from "./judge.js";

export type FetchFailMode = "allow" | "approval";

export interface GuardConfig {
  debug: boolean;
  logPath: string;
  workspaceDir: string;
  thresholds: Thresholds;
  fetchFailMode: FetchFailMode;
  maxScanChars: number;
  userAgent: string | null;
  allowedHosts: string[];
  approvalTimeoutMs: number;
  /** How many times an expired prompt is offered again (the agent retries the call). 0 = never. */
  approvalReasks: number;
  /**
   * prompt: OpenClaw's chat prompt only (expired prompts re-ask, see approvalReasks).
   * queue:  block at once and wait for a dashboard reviewer, with no time limit.
   * both:   chat prompt first; if it expires, the call goes to the dashboard queue.
   * queue and both need Supabase; without it they fall back to prompt.
   */
  approvalMode: "prompt" | "queue" | "both";
  /** Also scan the arguments of every other tool call (exec, write, message, ...). */
  scanArgs: boolean;
  /** How often to check Supabase for reviewer decisions. */
  queuePollMs: number;
  /** OpenClaw webhook used to wake a session (hooks.token in openclaw.json must be the same value). */
  hookToken: string | null;
  hookUrl: string;
  judgeMode: JudgeMode;
  judgeModel: string;
  judgeTimeoutMs: number;
  judgeMaxChars: number;
}

export const DEFAULT_JUDGE_MODEL = "anthropic/claude-haiku-5-5";

type Env = Record<string, string | undefined>;
type Warn = (message: string) => void;

function oneOf<T extends string>(env: Env, key: string, allowed: readonly T[], fallback: T, warn: Warn): T {
  const raw = env[key]?.trim();
  if (!raw) return fallback;
  if ((allowed as readonly string[]).includes(raw)) return raw as T;
  warn(`[injection-guard] ${key}="${raw}" is not one of ${allowed.join(", ")}; using "${fallback}".`);
  return fallback;
}

function positiveInt(env: Env, key: string, fallback: number, warn: Warn): number {
  const raw = env[key]?.trim();
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  if (Number.isFinite(n) && n > 0 && String(n) === raw) return n;
  warn(`[injection-guard] ${key}="${raw}" is not a positive whole number; using ${fallback}.`);
  return fallback;
}

export function parseThresholds(env: Env, warn: Warn): Thresholds {
  const keys = ["INJECTION_GUARD_THRESHOLD_APPROVAL", "INJECTION_GUARD_THRESHOLD_CRITICAL", "INJECTION_GUARD_THRESHOLD_BLOCK"];
  if (keys.every((k) => !env[k]?.trim())) return { ...DEFAULT_THRESHOLDS };
  const [approval, critical, block] = keys.map((k, i) => {
    const raw = env[k]?.trim();
    return raw ? Number.parseInt(raw, 10) : Object.values(DEFAULT_THRESHOLDS)[i];
  });
  const valid =
    [approval, critical, block].every((n) => Number.isFinite(n)) && approval > 0 && approval < critical && critical < block && block <= 100;
  if (!valid) {
    warn("[injection-guard] Threshold variables must be whole numbers with approval < critical < block <= 100; using defaults 30 / 70 / 90.");
    return { ...DEFAULT_THRESHOLDS };
  }
  return { approval, critical, block };
}

export function loadConfig(env: Env, warn: Warn = console.warn): GuardConfig {
  const userAgent = env.INJECTION_GUARD_USER_AGENT?.trim();
  const hosts = (env.INJECTION_GUARD_ALLOWED_HOSTS ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

  return {
    debug: env.INJECTION_GUARD_DEBUG === "1",
    logPath: env.INJECTION_GUARD_LOG_PATH?.trim() || "./injection-guard-blocked.log.txt",
    workspaceDir: env.OPENCLAW_WORKSPACE_DIR?.trim() || "/home/node/.openclaw/workspace",
    thresholds: parseThresholds(env, warn),
    fetchFailMode: oneOf(env, "INJECTION_GUARD_FETCH_FAIL_MODE", ["allow", "approval"] as const, "approval", warn),
    maxScanChars: positiveInt(env, "INJECTION_GUARD_MAX_SCAN_CHARS", 1_000_000, warn),
    userAgent: userAgent ? userAgent : null,
    allowedHosts: hosts,
    approvalTimeoutMs: Math.min(600_000, positiveInt(env, "INJECTION_GUARD_APPROVAL_TIMEOUT_MS", 120_000, warn)),
    approvalReasks: reasks(env, warn),
    approvalMode: oneOf(env, "INJECTION_GUARD_APPROVAL_MODE", ["prompt", "queue", "both"] as const, "both", warn),
    scanArgs: oneOf(env, "INJECTION_GUARD_SCAN_ARGS", ["on", "off"] as const, "on", warn) === "on",
    queuePollMs: Math.max(5_000, positiveInt(env, "INJECTION_GUARD_QUEUE_POLL_MS", 20_000, warn)),
    hookToken: env.INJECTION_GUARD_HOOK_TOKEN?.trim() || null,
    hookUrl: env.INJECTION_GUARD_HOOK_URL?.trim() || "http://127.0.0.1:18789/hooks/wake",
    judgeMode: oneOf(env, "INJECTION_GUARD_JUDGE_MODE", ["off", "all", "suspicious"] as const, "off", warn),
    judgeModel: env.INJECTION_GUARD_JUDGE_MODEL?.trim() || DEFAULT_JUDGE_MODEL,
    // Capped at 20s: the hook's own time budget is raised to 30s when the judge is on.
    judgeTimeoutMs: Math.min(20_000, positiveInt(env, "INJECTION_GUARD_JUDGE_TIMEOUT_MS", 8_000, warn)),
    judgeMaxChars: positiveInt(env, "INJECTION_GUARD_JUDGE_MAX_CHARS", 32_000, warn),
  };
}

/** Whole number 0 to 100; default 6 (one hour of prompts at the 10 minute maximum). */
function reasks(env: Env, warn: Warn): number {
  const raw = env.INJECTION_GUARD_APPROVAL_REASKS?.trim();
  if (!raw) return 6;
  if (!/^\d+$/.test(raw) || Number(raw) > 100) {
    warn("[injection-guard] INJECTION_GUARD_APPROVAL_REASKS must be a whole number from 0 to 100; using 6.");
    return 6;
  }
  return Number(raw);
}
