/**
 * Shared scoring constants.
 */
import type { SegmentOrigin } from "./normalize.js";

/** Matches in places a person never sees count for more. */
export const ORIGIN_MULTIPLIER: Record<SegmentOrigin, number> = {
  raw: 1.0,
  visible: 1.0,
  attribute: 1.25,
  html_comment: 1.5,
  hidden_element: 1.5,
  decoded_blob: 1.5,
};
