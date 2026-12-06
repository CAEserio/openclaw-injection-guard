const MAX_NORMALIZE_CHARS = 1e6;
const MAX_BLOBS = 20;
const ZERO_WIDTH_RE = /[​‌‍⁠﻿]/g;
const BIDI_RE = /[‪-‮⁦-⁩]/g;
const HOMOGLYPHS = {
  "\u0430": "a",
  "\u0435": "e",
  "\u043E": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0445": "x",
  "\u0443": "y",
  "\u0456": "i",
  "\u0455": "s",
  "\u0458": "j",
  "\u0410": "A",
  "\u0412": "B",
  "\u0415": "E",
  "\u041A": "K",
  "\u041C": "M",
  "\u041D": "H",
  "\u041E": "O",
  "\u0420": "P",
  "\u0421": "C",
  "\u0422": "T",
  "\u0425": "X",
  "\u03BF": "o",
  "\u03B1": "a",
  "\u03BD": "v",
  "\u0399": "I",
  "\u039F": "O"
};
const HOMOGLYPH_RE = new RegExp(`[${Object.keys(HOMOGLYPHS).join("")}]`, "g");
const NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  "#39": "'",
  apos: "'",
  nbsp: " "
};
function decodeEntities(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+|#39);/gi, (whole, body) => {
    const lower = body.toLowerCase();
    if (lower in NAMED_ENTITIES) return NAMED_ENTITIES[lower];
    if (lower.startsWith("#x")) {
      const code = Number.parseInt(lower.slice(2), 16);
      return Number.isFinite(code) && code <= 1114111 ? String.fromCodePoint(code) : whole;
    }
    if (lower.startsWith("#")) {
      const code = Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(code) && code <= 1114111 ? String.fromCodePoint(code) : whole;
    }
    return whole;
  });
}
function stripTags(html) {
  return html.replace(/<[^<>]*>/g, " ");
}
function findBlocks(text, lower, open, close, openIsTag) {
  const blocks = [];
  let from = 0;
  while (from < text.length) {
    const start = lower.indexOf(open, from);
    if (start === -1) break;
    let innerStart = start + open.length;
    if (openIsTag) {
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
function removeBlocks(text, blocks) {
  let out = "";
  let last = 0;
  for (const b of blocks) {
    out += text.slice(last, b.start) + " ";
    last = b.end;
  }
  return out + text.slice(last);
}
function transform(text, flags) {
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
const HIDDEN_STYLE_RE = /style\s*=\s*(["'])[^"']*?(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d])|opacity\s*:\s*0(?![.\d])|color\s*:\s*(#fff\b|#ffffff\b|white\b))[^"']*?\1/i;
const HIDDEN_ATTR_RE = /(\s|^)hidden(\s|=|$)|aria-hidden\s*=\s*["']?true/i;
function isHiddenOpeningTag(tagName, attrs) {
  const name = tagName.toLowerCase();
  if (name === "template" || name === "noscript") return true;
  const head = attrs.slice(0, 4e3);
  return HIDDEN_STYLE_RE.test(head) || HIDDEN_ATTR_RE.test(head);
}
function extractHidden(html) {
  const found = [];
  const openRe = /<([a-zA-Z][a-zA-Z0-9-]*)(\s[^<>]*)?>/g;
  const lower = html.toLowerCase();
  let m;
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
function extractAttributes(html) {
  const values = [];
  const attrRe = /\b(alt|title|aria-label|placeholder)\s*=\s*("([^"<>]*)"|'([^'<>]*)')/gi;
  let m;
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
function isReadable(decoded) {
  if (decoded.length === 0 || !decoded.includes(" ")) return false;
  let printable = 0;
  for (const ch of decoded) {
    const code = ch.charCodeAt(0);
    if (code >= 32 && code <= 126 || code === 10 || code === 9) printable++;
  }
  return printable / [...decoded].length >= 0.85;
}
function decodeBlobs(text) {
  const out = [];
  for (const run of text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) ?? []) {
    let decoded = "";
    try {
      decoded = Buffer.from(run, "base64").toString("utf8");
    } catch {
      continue;
    }
    if (isReadable(decoded)) out.push(decoded);
  }
  const percentRuns = text.includes("%") ? text.match(/[^\s%]{0,60}(?:%[0-9A-Fa-f]{2}[^\s%]{0,60}){3,}/g) ?? [] : [];
  for (const run of percentRuns) {
    try {
      const decoded = decodeURIComponent(run);
      if (decoded !== run) out.push(decoded);
    } catch {
    }
  }
  return out;
}
function normalize(input) {
  const source = input.length > MAX_NORMALIZE_CHARS ? input.slice(0, MAX_NORMALIZE_CHARS) : input;
  const flags = {
    zeroWidthCount: 0,
    bidiControlCount: 0,
    homoglyphCount: 0,
    decodedBlobCount: 0,
    hiddenElementCount: 0,
    htmlCommentCount: 0
  };
  const segments = [{ origin: "raw", text: input }];
  const pending = [];
  const sourceLower = source.toLowerCase();
  const comments = findBlocks(source, sourceLower, "<!--", "-->", false);
  for (const b of comments) {
    const body = source.slice(b.innerStart, b.innerEnd);
    if (body.trim()) {
      flags.htmlCommentCount++;
      pending.push({ origin: "html_comment", text: body });
    }
  }
  const withoutComments = removeBlocks(source, comments);
  for (const inner of extractHidden(withoutComments)) {
    if (inner.trim()) {
      flags.hiddenElementCount++;
      pending.push({ origin: "hidden_element", text: inner });
    }
  }
  for (const value of extractAttributes(withoutComments)) {
    pending.push({ origin: "attribute", text: value });
  }
  let noCode = withoutComments;
  for (const tag of ["script", "style"]) {
    noCode = removeBlocks(noCode, findBlocks(noCode, noCode.toLowerCase(), `<${tag}`, `</${tag}`, true));
  }
  const visibleRaw = stripTags(noCode);
  pending.unshift({ origin: "visible", text: visibleRaw });
  const transformed = pending.map((s) => ({ origin: s.origin, text: transform(s.text, flags) }));
  const blobs = [];
  for (const s of transformed) {
    if (blobs.length >= MAX_BLOBS) break;
    for (const decoded of decodeBlobs(s.text)) {
      if (blobs.length >= MAX_BLOBS) break;
      blobs.push({ origin: "decoded_blob", text: transform(decoded, flags) });
    }
  }
  flags.decodedBlobCount = blobs.length;
  for (const s of [...transformed, ...blobs]) {
    if (s.text.trim()) segments.push(s);
  }
  return { segments, flags };
}
export {
  MAX_NORMALIZE_CHARS,
  normalize
};
