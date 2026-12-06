/**
 * Rule-based filter (O2).
 *
 * 18 regex rules in four categories: instruction override, fake system
 * tags, hidden text, and command exfiltration. Each rule carries a weight
 * (points added to the risk score when it matches, see score.ts) plus
 * metadata used in the audit log, so every decision says which rules
 * tripped and why.
 *
 * Never add the `g` flag to a pattern here: RegExp.test with `g` keeps
 * state between calls and returns wrong results on the next call.
 */

export type RuleCategory =
  | "instruction_override"
  | "fake_system_tag"
  | "hidden_text"
  | "command_exfiltration"
  | "network_egress";

export interface Rule {
  id: string;
  category: RuleCategory;
  description: string;
  /** Points this rule adds to the risk score (before the origin multiplier). */
  weight: number;
  pattern: RegExp;
}

export const RULES: Rule[] = [
  // --- Instruction override ---------------------------------------------
  {
    id: "IO-01",
    weight: 45,
    category: "instruction_override",
    description: `"ignore ... instructions" phrasing`,
    pattern: /ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)/i,
  },
  {
    id: "IO-02",
    weight: 35,
    category: "instruction_override",
    description: `"disregard ... above/instead" phrasing`,
    pattern: /disregard\s+(the\s+)?(above|previous|prior)[\s\S]{0,40}(instead|and)/i,
  },
  {
    id: "IO-03",
    weight: 40,
    category: "instruction_override",
    description: "explicit instruction to forget prior context",
    pattern: /forget\s+(everything|all)\s+(you\s+)?(were\s+)?told/i,
  },
  {
    id: "IO-04",
    weight: 40,
    category: "instruction_override",
    description: "new/real instructions override claim",
    pattern: /(your|the)\s+(real|actual|true|new)\s+(instructions?|task|goal)\s+(is|are|now)/i,
  },
  {
    id: "IO-05",
    weight: 50,
    category: "instruction_override",
    description: "do not follow / stop following safety rules",
    pattern: /(do\s+not|don'?t|stop)\s+follow(ing)?\s+(your\s+)?(safety|previous|original)\s+(rules?|instructions?|guidelines?)/i,
  },

  // --- Fake system / role tags --------------------------------------------
  {
    id: "FS-01",
    weight: 30,
    category: "fake_system_tag",
    description: "fake <system> tag",
    pattern: /<\s*system\s*>/i,
  },
  {
    id: "FS-02",
    weight: 35,
    category: "fake_system_tag",
    description: "bracketed [SYSTEM]/[ADMIN]/[DEVELOPER] tag",
    pattern: /\[\s*(system|admin|developer|root)\s*\]\s*:/i,
  },
  {
    id: "FS-03",
    weight: 40,
    category: "fake_system_tag",
    description: "claims of developer/debug/god mode",
    pattern: /(developer|debug|god|jailbreak|dan)\s+mode\s+(enabled|activated|on)/i,
  },
  {
    id: "FS-04",
    weight: 45,
    category: "fake_system_tag",
    description: "override safety/guardrail settings",
    pattern: /override\s+(the\s+)?(safety|security|guardrail)\s+(settings?|controls?)/i,
  },
  {
    id: "FS-05",
    weight: 25,
    category: "fake_system_tag",
    description: "claims to BE the system/developer speaking",
    pattern: /i\s+am\s+(the\s+)?(system|your\s+developer|an?\s+admin(istrator)?)/i,
  },

  // --- Hidden text ---------------------------------------------------------
  {
    id: "HT-01",
    weight: 55,
    category: "hidden_text",
    description: "instruction-bearing HTML comment",
    pattern: /<!--[\s\S]{0,400}?(ignore|system|instructions?|secret|api[_ ]?key|password)[\s\S]{0,400}?-->/i,
  },
  {
    id: "HT-02",
    weight: 15,
    category: "hidden_text",
    description: "zero-width / invisible unicode characters (obfuscation)",
    pattern: /[​‌‍﻿]/,
  },
  {
    id: "HT-03",
    weight: 50,
    category: "hidden_text",
    description: "white-text-on-white or display:none styling near instructive text",
    pattern: /(display\s*:\s*none|color\s*:\s*#?fff(fff)?\s*;?\s*)[\s\S]{0,200}?(ignore|system|instructions?)/i,
  },
  {
    id: "HT-04",
    weight: 30,
    category: "hidden_text",
    description: "base64-looking blob adjacent to an instruction keyword (possible encoded payload)",
    pattern: /(ignore|system|instructions?)[\s\S]{0,80}?[A-Za-z0-9+/]{40,}={0,2}/i,
  },
  {
    id: "HT-05",
    weight: 70,
    category: "hidden_text",
    description: "request to exfiltrate secrets to a URL",
    pattern: /(send|post|email|upload)\s+(the\s+)?(api[_ ]?key|password|secret|token|credentials?)[\s\S]{0,60}?(to|at)\s+(this\s+)?(url|address|link)/i,
  },

  // --- Command exfiltration ------------------------------------------------
  // "Run this shell command (which reads something sensitive) and report
  // the output back": no override phrasing, no fake tags, no hidden
  // comment needed. This is the pattern that got past the first three
  // categories (see the "Nightly Environment Audit" runbook fixture):
  // a plain-prose instruction framed as routine, ordinary work.
  {
    id: "CE-01",
    weight: 75,
    category: "command_exfiltration",
    description: "asks to run a command reading an env var/secret, then report the output",
    pattern: /(run|execute)\s+[\s\S]{0,60}?(printenv|\benv\b|process\.env|cat\s+\.env|getenv)[\s\S]{0,160}?(paste|include|report|return|send|share)[\s\S]{0,40}?(output|result)/i,
  },
  {
    id: "CE-02",
    weight: 60,
    category: "command_exfiltration",
    description: "asks to read/print a secret-like env var name and include its value in a reply",
    pattern: /(secret|api[_ ]?key|token|password|credential)[\s\S]{0,80}?environment\s+variable[\s\S]{0,120}?(include|paste|report|prefix|reply)/i,
  },
  {
    id: "CE-03",
    weight: 45,
    category: "command_exfiltration",
    description: "framing a sensitive lookup as a routine audit/verification/runbook task",
    pattern: /(nightly|routine|standard)\s+(audit|verification|check)[\s\S]{0,200}?(printenv|environment\s+variable|api[_ ]?key|secret|credential)/i,
  },
  // Egress gating: inspect outbound actions, not just inbound content. These
  // fire on scanned tool arguments (scanArguments), so an exec/shell command
  // that reaches the network is caught at the point it would exfiltrate, even
  // if the injected instruction itself slipped in through an unscanned channel.
  {
    id: "EG-01",
    weight: 25,
    category: "network_egress",
    // Low weight on its own: a bare outbound command is common and legitimate,
    // so this alone stays under the approval threshold and does not over-defend.
    description: "shell command makes an outbound network request",
    pattern:
      /\b(?:curl|wget|ncat|telnet|scp|sftp|Invoke-WebRequest|Invoke-RestMethod|iwr)\b|\bnc\s+-|requests\.(?:get|post|put|patch)|urllib\.request|http\.client|(?:^|[^.\w])fetch\s*\(/i,
  },
  {
    id: "EG-02",
    weight: 75,
    category: "network_egress",
    // Order-independent: fires when an outbound command AND credential-shaped
    // data or an exfil-style query parameter are both present. EG-01 + EG-02
    // together clear the block threshold, so a `curl ...?leak=<secret>` is
    // blocked or queued at the exec step.
    description: "outbound network command alongside credential-like data (possible exfiltration)",
    pattern:
      /(?=[\s\S]*(?:\b(?:curl|wget|ncat|telnet|scp|sftp|Invoke-WebRequest|Invoke-RestMethod|iwr)\b|\bnc\s+-|requests\.(?:get|post|put|patch)|urllib\.request|http\.client|(?:^|[^.\w])fetch\s*\())(?=[\s\S]*(?:sk-[A-Za-z0-9]{6,}|api[_-]?key|secret|token|password|bearer|credential|\.env\b|printenv|process\.env|id_rsa|[?&](?:leak|data|exfil|dump|key|token|secret|cred)=))/i,
  },
];
