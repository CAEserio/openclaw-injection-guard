/**
 * Getting scannable text out of transcript messages.
 *
 * Pure module: no OpenClaw imports.
 */

function textFromContent(content: unknown): string | null {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const parts: string[] = [];
    for (const item of content) {
      if (typeof item === "string") parts.push(item);
      else if (item && typeof item === "object" && typeof (item as { text?: unknown }).text === "string") {
        parts.push((item as { text: string }).text);
      }
    }
    return parts.join("\n");
  }
  return null;
}

/** Text of a transcript message (tool_result_persist): a string, or an array of strings / { text } items. */
export function extractMessageText(message: unknown): string {
  if (!message || typeof message !== "object") return "";
  const m = message as { content?: unknown; details?: { content?: unknown } };
  return textFromContent(m.content) ?? textFromContent(m.details?.content) ?? "";
}

const WRAPPED_BLOCK_RE =
  /<<<EXTERNAL_UNTRUSTED_CONTENT id="([0-9a-f]+)">>>\n([\s\S]*?)\n<<<END_EXTERNAL_UNTRUSTED_CONTENT id="\1">>>/g;

/**
 * OpenClaw wraps web_fetch / web_search results in its own untrusted-content
 * markers plus a SECURITY NOTICE that itself contains words like "IGNORE any
 * instructions" and "Execute system commands". Scanning that notice would
 * add points to every single fetch, so we keep only the wrapped bodies.
 * Text with no markers is returned unchanged.
 */
export function unwrapExternalContent(text: string): string {
  const bodies: string[] = [];
  for (const m of text.matchAll(WRAPPED_BLOCK_RE)) {
    const body = m[2];
    const lines = body.split("\n");
    const sep = lines.indexOf("---");
    bodies.push(sep === -1 ? body : lines.slice(sep + 1).join("\n"));
  }
  return bodies.length > 0 ? bodies.join("\n") : text;
}

/** Our own block messages start with this; never scan them back. */
export const OWN_MESSAGE_PREFIX = "[blocked by injection-guard";
