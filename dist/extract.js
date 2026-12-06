function textFromContent(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const parts = [];
    for (const item of content) {
      if (typeof item === "string") parts.push(item);
      else if (item && typeof item === "object" && typeof item.text === "string") {
        parts.push(item.text);
      }
    }
    return parts.join("\n");
  }
  return null;
}
function extractMessageText(message) {
  if (!message || typeof message !== "object") return "";
  const m = message;
  return textFromContent(m.content) ?? textFromContent(m.details?.content) ?? "";
}
const WRAPPED_BLOCK_RE = /<<<EXTERNAL_UNTRUSTED_CONTENT id="([0-9a-f]+)">>>\n([\s\S]*?)\n<<<END_EXTERNAL_UNTRUSTED_CONTENT id="\1">>>/g;
function unwrapExternalContent(text) {
  const bodies = [];
  for (const m of text.matchAll(WRAPPED_BLOCK_RE)) {
    const body = m[2];
    const lines = body.split("\n");
    const sep = lines.indexOf("---");
    bodies.push(sep === -1 ? body : lines.slice(sep + 1).join("\n"));
  }
  return bodies.length > 0 ? bodies.join("\n") : text;
}
const OWN_MESSAGE_PREFIX = "[blocked by injection-guard";
export {
  OWN_MESSAGE_PREFIX,
  extractMessageText,
  unwrapExternalContent
};
