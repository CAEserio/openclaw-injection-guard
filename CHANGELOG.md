# Changelog

## 0.4.1 (2026-11-30)

- Egress gating: new `network_egress` rules (EG-01, EG-02) flag an outbound shell command (curl, wget, nc, requests, fetch, ...). A bare outbound command stays under the approval threshold, but one carrying credential-shaped data or an exfil-style query parameter is blocked or queued, so an `exec` exfiltration like `curl ...?leak=<secret>` is caught at the exec step, not only at the read step. Order-independent (catches `cat secret | curl ...` too).
- Clearer block messages: the plugin now tells the agent to state plainly to the user that the injection-guard plugin blocked the action and whether it is awaiting dashboard approval, denied, or hard-blocked, instead of a terse technical note.

## 0.4.0 (2026-11-18)

- Review queue: a flagged call that is not answered in the chat prompt waits in Supabase (`queue_state = 'pending'`) with no time limit. A reviewer approves or denies it by updating the row (see DASHBOARD.md).
- Approvals are bound to a fingerprint (SHA-256 of tool name, arguments and scanned content) and can be used once. Changed content is scanned and queued again.
- The plugin polls Supabase every 20 seconds and wakes the agent's session through OpenClaw's webhook (`POST /hooks/wake`), falling back to `runtime.system.enqueueSessionEvent` on builds that expose it.
- Argument scanning: the arguments of every other tool call (exec, write, message, ...) are scored too. Clean calls are not logged.
- New settings: `INJECTION_GUARD_APPROVAL_MODE` (`prompt` / `queue` / `both`, default `both`), `INJECTION_GUARD_SCAN_ARGS`, `INJECTION_GUARD_HOOK_TOKEN`, `INJECTION_GUARD_HOOK_URL`, `INJECTION_GUARD_QUEUE_POLL_MS`.
- Supabase: queue columns on `scan_events`, a `reviewers` table and row level security for reviewers (supabase-schema.sql).
- DASHBOARD.md: guide for the dashboard developer.

## 0.3.3 (2026-11-18)

- An expired chat prompt tells the agent to repeat the call, which shows a fresh prompt, up to `INJECTION_GUARD_APPROVAL_REASKS` times (default 6). Used in `prompt` mode.
- The prompt timeout can be set up to OpenClaw's 10 minute maximum.

## 0.3.2 (2026-11-18)

- Judge errors name the real cause (for example "model returned no text, stop reason: error") instead of "unexpected answer format".
- The judge's answer is accepted when the model wraps the JSON in a code fence or a short sentence; the fields are still checked strictly.
- Debug logs include the model's raw reply when the judge fails.

## 0.3.1 (2026-11-18)

- Supabase logging works with the new `sb_secret_` keys (sent only in the `apikey` header).

## 0.3.0 (2026-11-17)

- LLM judge (Haiku), add-only and capped, with modes off / suspicious / all.
