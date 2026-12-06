import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
const MAX_PAYLOAD_CHARS = 500;
function logDecisionEvent(logFilePath, event) {
  const record = {
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    ...event,
    payload: event.payload.slice(0, MAX_PAYLOAD_CHARS)
  };
  try {
    mkdirSync(dirname(logFilePath), { recursive: true });
    appendFileSync(logFilePath, JSON.stringify(record) + "\n", "utf8");
  } catch (error) {
    console.warn("[injection-guard] could not write the local log:", String(error));
  }
}
export {
  logDecisionEvent
};
