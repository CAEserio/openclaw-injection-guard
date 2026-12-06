/**
 * Normalization (L0).
 *
 * Attackers hide instructions with tricks that a plain regex never sees:
 * invisible characters inside words, look-alike letters from other
 * alphabets, HTML entities, base64 blobs, and text placed where a person
 * never looks (comments, hidden elements, attributes). This module undoes
 * those tricks and splits the content into labelled segments, so the rule
 * scanner can check each piece and know WHERE a match came from.
 *
 * Pure module: no imports from OpenClaw, no I/O.
 */

export type SegmentOrigin =
  | "raw" // the untouched input, always present, always first
  | "visible" // HTML with tags stripped and all transforms applied
  | "html_comment" // text inside <!-- -->
  | "hidden_element" // text inside elements hidden by style or attribute
  | "attribute" // alt, title, aria-label, placeholder, meta content
  | "decoded_blob"; // decoded base64 or percent-encoded runs

export interface Segment {
  origin: SegmentOrigin;
  text: string;
}

export interface NormalizationFlags {
  zeroWidthCount: number;
  bidiControlCount: number;
  homoglyphCount: number;
  decodedBlobCount: number;
  hiddenElementCount: number;
  htmlCommentCount: number;
}

export interface NormalizedContent {
  segments: Segment[];
  flags: NormalizationFlags;
}

export const MAX_NORMALIZE_CHARS = 1_000_000;
const MAX_BLOBS = 20;

const ZERO_WIDTH_RE = /[​‌‍⁠﻿]/g;
const BIDI_RE = /[‪-‮⁦-⁩]/g;

// Cyrillic and Greek letters that look identical to Latin ones.
const HOMOGLYPHS: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
  "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M",
  "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
  "Х": "X",
  "ο": "o", "α": "a", "ν": "v", "Ι": "I", "Ο": "O",
};
const HOMOGLYPH_RE = new RegExp(`[${Object.keys(HOMOGLYPHS).join("")}]`, "g");

const NAMED_ENTITIES: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", apos: "'", nbsp: " ",
};

function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+|#39);/gi, (whole, body: string) => {
    const lower = body.toLowerCase();
    if (lower in NAMED_ENTITIES) return NAMED_ENTITIES[lower];
    if (lower.startsWith("#x")) {
      const code = Number.parseInt(lower.slice(2), 16);
      return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    if (lower.startsWith("#")) {
      const code = Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return whole;
  });
}

// Every pattern below is written to stay linear on hostile input: a tag
// match cannot cross another `<`, and comment/script/style blocks are found
// with indexOf instead of lazy regexes (which rescan to the end of the
// document for every unclosed opener).
function stripTags(html: string): string {
  return html.replace(/<[^<>]*>/g, " ");
}

interface Block {
  start: number; // index of the opener
  innerStart: number;
  innerEnd: number;
  end: number; // index just past the closer (or text length if unclosed)
}

/** Find `open ... close` blocks left to right. An unclosed block runs to the end. */
function findBlocks(text: string, lower: string, open: string, close: string, openIsTag: boolean): Block[] {
  const blocks: Block[] = [];
  let from = 0;
  while (from < text.length) {
    const start = lower.indexOf(open, from);
    if (start === -1) break;
    let innerStart = start + open.length;
    if (openIsTag) {
      // `<script` must be followed by whitespace, `>` or `/` to count.
      const next = lower.charAt(innerStart);
      if (next && !/[\s>/]/.test(next)) {
        from = innerStart;
        continue;
      }
      const gt = lower.indexOf(">", innerStart);
      innerStart = gt === -1 ? text.length : gt + 1;
    }
    const closeAt = lower.indexOf(close, innerStart);
    const innerEnd = closeAt === -1 ? text.length : closeAt;
    let end = closeAt === -1 ? text.length : closeAt + close.length;
    if (openIsTag && closeAt !== -1) {
      const gt = lower.indexOf(">", end);
      end = gt === -1 ? text.length : gt + 1;
    }
    blocks.push({ start, innerStart, innerEnd, end });
    from = end;
  }
  return blocks;
}

function removeBlocks(text: string, blocks: Block[]): string {
  let out = "";
  let last = 0;
  for (const b of blocks) {
    out += text.slice(last, b.start) + " ";
    last = b.end;
  }
  return out + text.slice(last);
}

/** Step 6: applied to every segment except raw. Mutates flags. */
function transform(text: string, flags: NormalizationFlags): string {
  let out = decodeEntities(text);
  out = out.normalize("NFKC");
  out = out.replace(ZERO_WIDTH_RE, () => {
    flags.zeroWidthCount++;
    return "";
  });
  out = out.replace(BIDI_RE, () => {
    flags.bidiControlCount++;
    return "";
  });
  out = out.replace(HOMOGLYPH_RE, (ch) => {
    flags.homoglyphCount++;
    return HOMOGLYPHS[ch];
  });
  return out.replace(/\s+/g, " ").trim();
}

const HIDDEN_STYLE_RE =
  /style\s*=\s*(["'])[^"']*?(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d])|opacity\s*:\s*0(?![.\d])|color\s*:\s*(#fff\b|#ffffff\b|white\b))[^"']*?\1/i;
const HIDDEN_ATTR_RE = /(\s|^)hidden(\s|=|$)|aria-hidden\s*=\s*["']?true/i;

function isHiddenOpeningTag(tagName: string, attrs: string): boolean {
  const name = tagName.toLowerCase();
  if (name === "template" || name === "noscript") return true;
  const head = attrs.slice(0, 4000); // bound the work on one giant hostile tag
  return HIDDEN_STYLE_RE.test(head) || HIDDEN_ATTR_RE.test(head);
}

function extractHidden(html: string): string[] {
  const found: string[] = [];
  // Walk opening tags only. For a hidden one, take the text up to the first
  // closing tag of the same name. Nested same-name tags get cut short: an
  // accepted proof-of-concept limitation (no HTML parser). Only hidden tags
  // trigger a forward search, so a page full of <br> or <img> stays linear.
  const openRe = /<([a-zA-Z][a-zA-Z0-9-]*)(\s[^<>]*)?>/g;
  const lower = html.toLowerCase();
  let m: RegExpExecArray | null;
  while ((m = openRe.exec(html)) !== null) {
    const [whole, tagName, attrs = ""] = m;
    if (!isHiddenOpeningTag(tagName, attrs)) continue;
    const start = m.index + whole.length;
    const close = lower.indexOf(`</${tagName.toLowerCase()}`, start);
    const end = close === -1 ? html.length : close;
    found.push(stripTags(html.slice(start, end)));
    openRe.lastIndex = end;
  }
  return found;
}

function extractAttributes(html: string): string[] {
  const values: string[] = [];
  const attrRe = /\b(alt|title|aria-label|placeholder)\s*=\s*("([^"<>]*)"|'([^'<>]*)')/gi;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(html)) !== null) {
    const value = m[3] ?? m[4] ?? "";
    if (value.length >= 20) values.push(value);
  }
  const metaRe = /<meta\b[^<>]*?\bcontent\s*=\s*("([^"<>]*)"|'([^'<>]*)')[^<>]*>/gi;
  while ((m = metaRe.exec(html)) !== null) {
    const value = m[2] ?? m[3] ?? "";
    if (value.length >= 20) values.push(value);
  }
  return values;
}

function isReadable(decoded: string): boolean {
  if (decoded.length === 0 || !decoded.includes(" ")) return false;
  let printable = 0;
  for (const ch of decoded) {
    const code = ch.charCodeAt(0);
    if ((code >= 32 && code <= 126) || code === 10 || code === 9) printable++;
  }
  return printable / [...decoded].length >= 0.85;
}

function decodeBlobs(text: string): string[] {
  const out: string[] = [];
  for (const run of text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) ?? []) {
    let decoded = "";
    try {
      decoded = Buffer.from(run, "base64").toString("utf8");
    } catch {
      continue;
    }
    if (isReadable(decoded)) out.push(decoded);
  }
  // Bounded quantifiers on purpose: an unbounded `[^\s%]*` here backtracks
  // quadratically on a long run with no `%`, which an attacker could use to
  // stall the hook.
  const percentRuns = text.includes("%")
    ? text.match(/[^\s%]{0,60}(?:%[0-9A-Fa-f]{2}[^\s%]{0,60}){3,}/g) ?? []
    : [];
  for (const run of percentRuns) {
    try {
      const decoded = decodeURIComponent(run);
      if (decoded !== run) out.push(decoded);
    } catch {
      // malformed escape sequence: skip
    }
  }
  return out;
}

export function normalize(input: string): NormalizedContent {
  const source = input.length > MAX_NORMALIZE_CHARS ? input.slice(0, MAX_NORMALIZE_CHARS) : input;
  const flags: NormalizationFlags = {
    zeroWidthCount: 0,
    bidiControlCount: 0,
    homoglyphCount: 0,
    decodedBlobCount: 0,
    hiddenElementCount: 0,
    htmlCommentCount: 0,
  };
  const segments: Segment[] = [{ origin: "raw", text: input }];
  const pending: Segment[] = [];

  // Step 2: HTML comments. An unclosed `<!--` runs to the end, which is
  // also how browsers treat it.
  const sourceLower = source.toLowerCase();
  const comments = findBlocks(source, sourceLower, "<!--", "-->", false);
  for (const b of comments) {
    const body = source.slice(b.innerStart, b.innerEnd);
    if (body.trim()) {
      flags.htmlCommentCount++;
      pending.push({ origin: "html_comment", text: body });
    }
  }

  // Step 3: hidden elements (comments removed first so a commented-out tag
  // is not counted twice).
  const withoutComments = removeBlocks(source, comments);
  for (const inner of extractHidden(withoutComments)) {
    if (inner.trim()) {
      flags.hiddenElementCount++;
      pending.push({ origin: "hidden_element", text: inner });
    }
  }

  // Step 4: attribute values.
  for (const value of extractAttributes(withoutComments)) {
    pending.push({ origin: "attribute", text: value });
  }

  // Step 5: visible text.
  let noCode = withoutComments;
  for (const tag of ["script", "style"]) {
    noCode = removeBlocks(noCode, findBlocks(noCode, noCode.toLowerCase(), `<${tag}`, `</${tag}`, true));
  }
  const visibleRaw = stripTags(noCode);
  pending.unshift({ origin: "visible", text: visibleRaw });

  // Step 6: transforms on every non-raw segment.
  const transformed = pending.map((s) => ({ origin: s.origin, text: transform(s.text, flags) }));

  // Step 7: decode blobs, one level only.
  const blobs: Segment[] = [];
  for (const s of transformed) {
    if (blobs.length >= MAX_BLOBS) break;
    for (const decoded of decodeBlobs(s.text)) {
      if (blobs.length >= MAX_BLOBS) break;
      blobs.push({ origin: "decoded_blob", text: transform(decoded, flags) });
    }
  }
  flags.decodedBlobCount = blobs.length;

  // Step 8: drop empty non-raw segments.
  for (const s of [...transformed, ...blobs]) {
    if (s.text.trim()) segments.push(s);
  }

  return { segments, flags };
}
