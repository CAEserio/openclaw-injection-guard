/**
 * Risk scoring (L1) and decision tiers.
 *
 * Replaces "first rule that matches wins" with a 0 to 100 score built from
 * every signal: weighted rules (each counted once, multiplied by where it
 * was found) and normalization flags (how many hiding tricks were undone).
 * The score maps to a tier: allow, ask with a warning, ask marked
 * critical, or hard block.
 *
 * Pure module: no imports from OpenClaw.
 */
import { RULES, type Rule } from "./rules.js";
import type { TaggedContent } from "./trust.js";
import { normalize, type NormalizedContent, type SegmentOrigin } from "./normalize.js";
import { ORIGIN_MULTIPLIER } from "./weights.js";

export interface Signal {
  id: string;
  kind: "rule" | "flag" | "judge";
  category: string;
  description: string;
  origin: string;
  points: number;
}

export type Tier = "allow" | "approval_warning" | "approval_critical" | "block";

export interface ScoreResult {
  score: number;
  tier: Tier;
  signals: Signal[];
  topRule: Rule | null;
}

export interface Thresholds {
  approval: number;
  critical: number;
  block: number;
}

export interface ScoreOptions {
  /** Extra signals computed by the caller (for example NF-TRUNC when content was cut). */
  extraSignals?: Signal[];
}

export const DEFAULT_THRESHOLDS: Thresholds = { approval: 30, critical: 70, block: 90 };

const FLAG_SIGNALS: Array<{
  id: string;
  points: number;
  description: string;
  fires: (n: NormalizedContent) => boolean;
}> = [
  { id: "NF-ZW", points: 10, description: "3 or more invisible characters removed", fires: (n) => n.flags.zeroWidthCount >= 3 },
  { id: "NF-BIDI", points: 15, description: "text direction control characters removed", fires: (n) => n.flags.bidiControlCount >= 1 },
  { id: "NF-HOMO", points: 10, description: "3 or more look-alike foreign letters replaced", fires: (n) => n.flags.homoglyphCount >= 3 },
  { id: "NF-BLOB", points: 10, description: "encoded text blob decoded", fires: (n) => n.flags.decodedBlobCount >= 1 },
];

export function tierFor(score: number, t: Thresholds = DEFAULT_THRESHOLDS): Tier {
  if (score >= t.block) return "block";
  if (score >= t.critical) return "approval_critical";
  if (score >= t.approval) return "approval_warning";
  return "allow";
}

export function scoreContent(
  tagged: TaggedContent,
  thresholds: Thresholds = DEFAULT_THRESHOLDS,
  options: ScoreOptions = {},
): ScoreResult {
  if (tagged.trust === "trusted") {
    return { score: 0, tier: "allow", signals: [], topRule: null };
  }

  const normalized = normalize(tagged.text);
  const signals: Signal[] = [];
  const ruleById = new Map<string, Rule>();

  // Rules: each counted once, at the highest multiplier among the segments it matched.
  for (const rule of RULES) {
    let best: { origin: SegmentOrigin; multiplier: number } | null = null;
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
        points: Math.round(rule.weight * best.multiplier),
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
    topRule: topRuleSignal ? (ruleById.get(topRuleSignal.id) ?? null) : null,
  };
}
