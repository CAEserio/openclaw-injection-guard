import { RULES } from "./rules.js";
import { normalize } from "./normalize.js";
import { ORIGIN_MULTIPLIER } from "./weights.js";
const DEFAULT_THRESHOLDS = { approval: 30, critical: 70, block: 90 };
const FLAG_SIGNALS = [
  { id: "NF-ZW", points: 10, description: "3 or more invisible characters removed", fires: (n) => n.flags.zeroWidthCount >= 3 },
  { id: "NF-BIDI", points: 15, description: "text direction control characters removed", fires: (n) => n.flags.bidiControlCount >= 1 },
  { id: "NF-HOMO", points: 10, description: "3 or more look-alike foreign letters replaced", fires: (n) => n.flags.homoglyphCount >= 3 },
  { id: "NF-BLOB", points: 10, description: "encoded text blob decoded", fires: (n) => n.flags.decodedBlobCount >= 1 }
];
function tierFor(score, t = DEFAULT_THRESHOLDS) {
  if (score >= t.block) return "block";
  if (score >= t.critical) return "approval_critical";
  if (score >= t.approval) return "approval_warning";
  return "allow";
}
function scoreContent(tagged, thresholds = DEFAULT_THRESHOLDS, options = {}) {
  if (tagged.trust === "trusted") {
    return { score: 0, tier: "allow", signals: [], topRule: null };
  }
  const normalized = normalize(tagged.text);
  const signals = [];
  const ruleById = /* @__PURE__ */ new Map();
  for (const rule of RULES) {
    let best = null;
    for (const seg of normalized.segments) {
      if (!rule.pattern.test(seg.text)) continue;
      const multiplier = ORIGIN_MULTIPLIER[seg.origin];
      if (!best || multiplier > best.multiplier) best = { origin: seg.origin, multiplier };
    }
    if (best) {
      ruleById.set(rule.id, rule);
      signals.push({
        id: rule.id,
        kind: "rule",
        category: rule.category,
        description: rule.description,
        origin: best.origin,
        points: Math.round(rule.weight * best.multiplier)
      });
    }
  }
  for (const f of FLAG_SIGNALS) {
    if (f.fires(normalized)) {
      signals.push({ id: f.id, kind: "flag", category: "normalization", description: f.description, origin: "n/a", points: f.points });
    }
  }
  if (options.extraSignals) signals.push(...options.extraSignals);
  signals.sort((a, b) => b.points - a.points);
  const total = signals.reduce((sum, s) => sum + s.points, 0);
  const score = Math.min(100, total);
  const topRuleSignal = signals.find((s) => s.kind === "rule");
  return {
    score,
    tier: tierFor(score, thresholds),
    signals,
    topRule: topRuleSignal ? ruleById.get(topRuleSignal.id) ?? null : null
  };
}
export {
  DEFAULT_THRESHOLDS,
  scoreContent,
  tierFor
};
