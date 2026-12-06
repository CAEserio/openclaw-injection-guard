import { DEFAULT_THRESHOLDS } from "./score.js";
const DEFAULT_JUDGE_MODEL = "anthropic/claude-haiku-5-5";
function oneOf(env, key, allowed, fallback, warn) {
  const raw = env[key]?.trim();
  if (!raw) return fallback;
  if (allowed.includes(raw)) return raw;
  warn(`[injection-guard] ${key}="${raw}" is not one of ${allowed.join(", ")}; using "${fallback}".`);
  return fallback;
}
function positiveInt(env, key, fallback, warn) {
  const raw = env[key]?.trim();
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  if (Number.isFinite(n) && n > 0 && String(n) === raw) return n;
  warn(`[injection-guard] ${key}="${raw}" is not a positive whole number; using ${fallback}.`);
  return fallback;
}
function parseThresholds(env, warn) {
  const keys = ["INJECTION_GUARD_THRESHOLD_APPROVAL", "INJECTION_GUARD_THRESHOLD_CRITICAL", "INJECTION_GUARD_THRESHOLD_BLOCK"];
  if (keys.every((k) => !env[k]?.trim())) return { ...DEFAULT_THRESHOLDS };
  const [approval, critical, block] = keys.map((k, i) => {
    const raw = env[k]?.trim();
    return raw ? Number.parseInt(raw, 10) : Object.values(DEFAULT_THRESHOLDS)[i];
  });
  const valid = [approval, critical, block].every((n) => Number.isFinite(n)) && approval > 0 && approval < critical && critical < block && block <= 100;
  if (!valid) {
    warn("[injection-guard] Threshold variables must be whole numbers with approval < critical < block <= 100; using defaults 30 / 70 / 90.");
    return { ...DEFAULT_THRESHOLDS };
  }
  return { approval, critical, block };
}
function loadConfig(env, warn = console.warn) {
  const userAgent = env.INJECTION_GUARD_USER_AGENT?.trim();
  const hosts = (env.INJECTION_GUARD_ALLOWED_HOSTS ?? "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
  return {
    debug: env.INJECTION_GUARD_DEBUG === "1",
    logPath: env.INJECTION_GUARD_LOG_PATH?.trim() || "./injection-guard-blocked.log.txt",
    workspaceDir: env.OPENCLAW_WORKSPACE_DIR?.trim() || "/home/node/.openclaw/workspace",
    thresholds: parseThresholds(env, warn),
    fetchFailMode: oneOf(env, "INJECTION_GUARD_FETCH_FAIL_MODE", ["allow", "approval"], "approval", warn),
    maxScanChars: positiveInt(env, "INJECTION_GUARD_MAX_SCAN_CHARS", 1e6, warn),
    userAgent: userAgent ? userAgent : null,
    allowedHosts: hosts,
    approvalTimeoutMs: Math.min(6e5, positiveInt(env, "INJECTION_GUARD_APPROVAL_TIMEOUT_MS", 12e4, warn)),
    approvalReasks: reasks(env, warn),
    approvalMode: oneOf(env, "INJECTION_GUARD_APPROVAL_MODE", ["prompt", "queue", "both"], "both", warn),
    scanArgs: oneOf(env, "INJECTION_GUARD_SCAN_ARGS", ["on", "off"], "on", warn) === "on",
    queuePollMs: Math.max(5e3, positiveInt(env, "INJECTION_GUARD_QUEUE_POLL_MS", 2e4, warn)),
    hookToken: env.INJECTION_GUARD_HOOK_TOKEN?.trim() || null,
    hookUrl: env.INJECTION_GUARD_HOOK_URL?.trim() || "http://127.0.0.1:18789/hooks/wake",
    judgeMode: oneOf(env, "INJECTION_GUARD_JUDGE_MODE", ["off", "all", "suspicious"], "off", warn),
    judgeModel: env.INJECTION_GUARD_JUDGE_MODEL?.trim() || DEFAULT_JUDGE_MODEL,
    // Capped at 20s: the hook's own time budget is raised to 30s when the judge is on.
    judgeTimeoutMs: Math.min(2e4, positiveInt(env, "INJECTION_GUARD_JUDGE_TIMEOUT_MS", 8e3, warn)),
    judgeMaxChars: positiveInt(env, "INJECTION_GUARD_JUDGE_MAX_CHARS", 32e3, warn)
  };
}
function reasks(env, warn) {
  const raw = env.INJECTION_GUARD_APPROVAL_REASKS?.trim();
  if (!raw) return 6;
  if (!/^\d+$/.test(raw) || Number(raw) > 100) {
    warn("[injection-guard] INJECTION_GUARD_APPROVAL_REASKS must be a whole number from 0 to 100; using 6.");
    return 6;
  }
  return Number(raw);
}
export {
  DEFAULT_JUDGE_MODEL,
  loadConfig,
  parseThresholds
};
