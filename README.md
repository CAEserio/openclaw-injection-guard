# openclaw-injection-guard (v0.3.1-core)

A prompt-injection defense plugin for OpenClaw agents. COMP 3260 final project, Thompson Rivers University.

This is the core build. The extended build (behaviour checks, taint tracking, canary tripwire, enforcement modes, live experiment scripts) is kept separately as v0.2.0 and described as future work.

## What it does

- **Pre-read scanning.** Before `read` or `web_fetch` runs, the plugin reads or fetches the same target itself and scores it. Flagged content never reaches the model.
- **Disguise removal.** Before scoring, the content is taken apart and cleaned:
  - text is pulled out of hiding spots (comments, hidden elements, image descriptions, tooltips)
  - invisible characters, direction-flipping characters and look-alike letters are removed or replaced
  - HTML codes and fancy Unicode are converted back to plain text
  - base64 and web-address encoding are decoded, kept only if the result reads like words
- **Risk score.** 18 weighted rules run on every piece. Each rule counts once, at 1.5 times its weight if found in a hidden spot or decoded text. A few extra points are added when several hiding tricks were found.
- **LLM judge (optional, off by default).** A cheap model (Claude Haiku 5.5) reads the cleaned content and answers one narrow question: does it contain instructions aimed at an AI agent? This catches reworded and translated attacks the phrase rules miss.
  - It can only add points (60 for a confident "injection", 35 for a less confident one), never remove them, so fooling it gains an attacker nothing.
  - On its own it can only make the plugin ask, never hard block.
  - Content is fenced in random markers, the answer must be an exact JSON shape, the model gets no tools, and any error, timeout or odd answer counts as suspicious (the plugin asks).
  - It uses OpenClaw's own model helper, so no separate API key is needed.
- **Decision tiers.**

| Score | Action |
|---|---|
| 0 to 29 | allow |
| 30 to 69 | ask, severity warning |
| 70 to 89 | ask, severity critical |
| 90 to 100 | hard block, no approval offered |

- **Transcript rewrite.** Flagged content that reaches the saved transcript some other way, and was not approved, is replaced so later turns do not see it.
- **Logging.** Every decision goes to a local log file and, when configured, to Supabase, with its score and the signals behind it.

Approvals use OpenClaw's own approval flow: `/approve <id> allow-once` or `/approve <id> deny` in chat, the buttons in the web UI, or `openclaw approvals resolve <id> allow-once`. Unanswered approvals deny after the timeout.

## Settings (environment variables on the gateway)

| Variable | Default | Meaning |
|---|---|---|
| `INJECTION_GUARD_THRESHOLD_APPROVAL` | `30` | score that starts asking |
| `INJECTION_GUARD_THRESHOLD_CRITICAL` | `70` | score that marks the prompt critical |
| `INJECTION_GUARD_THRESHOLD_BLOCK` | `90` | score that hard blocks |
| `INJECTION_GUARD_APPROVAL_TIMEOUT_MS` | `120000` | how long a prompt waits before denying (max 600000) |
| `INJECTION_GUARD_APPROVAL_MODE` | `both` | `prompt`: chat prompt only. `queue`: block at once and wait for a reviewer in Supabase, no time limit. `both`: chat prompt first, then the queue if nobody answers. Queue modes need Supabase. |
| `INJECTION_GUARD_SCAN_ARGS` | `on` | also scan the arguments of every other tool call (exec, write, message, ...) |
| `INJECTION_GUARD_HOOK_TOKEN` | unset | OpenClaw webhook token, used to wake the agent after a reviewer decides. Must match `hooks.token`. |
| `INJECTION_GUARD_HOOK_URL` | `http://127.0.0.1:18789/hooks/wake` | where to send the wake-up |
| `INJECTION_GUARD_QUEUE_POLL_MS` | `20000` | how often to check Supabase for reviewer decisions (min 5000) |
| `INJECTION_GUARD_APPROVAL_REASKS` | `6` | when a prompt expires, the agent is told to retry the same call, which shows a fresh prompt; this many times (0 to 100), then it is denied for good |
| `INJECTION_GUARD_FETCH_FAIL_MODE` | `approval` | when the plugin's own fetch fails: `approval` (ask) or `allow` |
| `INJECTION_GUARD_MAX_SCAN_CHARS` | `1000000` | how much content is scanned per call |
| `INJECTION_GUARD_USER_AGENT` | unset | User-Agent for the plugin's fetch; set `tools.web.fetch.userAgent` to the same value |
| `INJECTION_GUARD_ALLOWED_HOSTS` | unset | comma-separated internal hosts the plugin may fetch (test pages only) |
| `INJECTION_GUARD_LOG_PATH` | `./injection-guard-blocked.log.txt` | local log file |
| `INJECTION_GUARD_DEBUG` | unset | `1` prints diagnostics to the gateway log |
| `OPENCLAW_WORKSPACE_DIR` | `/home/node/.openclaw/workspace` | base folder for relative file paths |
| `SUPABASE_URL` | unset | your project URL, `https://<project-ref>.supabase.co` |
| `SUPABASE_SECRET_KEY` | unset | a secret key (`sb_secret_...`); the legacy `SUPABASE_SERVICE_ROLE_KEY` also works. Unset means no Supabase calls |
| `INJECTION_GUARD_JUDGE_MODE` | `off` | `off`, `suspicious` (judge only content that already has a signal), `all` (judge every read) |
| `INJECTION_GUARD_JUDGE_MODEL` | `anthropic/claude-haiku-5-5` | model for the judge, as an OpenClaw model ref |
| `INJECTION_GUARD_JUDGE_TIMEOUT_MS` | `8000` | judge time limit (max 20000); a timeout counts as suspicious |
| `INJECTION_GUARD_JUDGE_MAX_CHARS` | `32000` | how much cleaned text is sent to the judge (about 8,000 tokens) |

### Setting up Supabase logging

1. Create a project at supabase.com.
2. Open SQL Editor, paste the CREATE TABLE part of `supabase-schema.sql` (everything above the OPTIONAL and MIGRATION sections) and run it.
3. In Project Settings, API Keys, copy the project URL and a secret key (`sb_secret_...`). Create one with "Create new API keys" if none is shown.
4. Put both in `~/openclaw/.env`:

```
SUPABASE_URL=https://your-project-ref.supabase.co
SUPABASE_SECRET_KEY=sb_secret_...
```

5. Reference them under the gateway's `environment:` in `docker-compose.yml`:

```yaml
      - SUPABASE_URL=${SUPABASE_URL}
      - SUPABASE_SECRET_KEY=${SUPABASE_SECRET_KEY}
```

6. Restart the gateway. Every decision now adds a row to `scan_events`; approvals start as `pending` and are updated when you decide.

The secret key bypasses row level security: keep it out of git, chat and browser code. Supabase sends new `sb_secret_` keys only in the `apikey` header (they are not JWTs), which the plugin handles.

### Turning the judge on

OpenClaw only lets a plugin pick a model other than the agent's when you allow it. Run these once inside the gateway container:

```bash
openclaw config set plugins.entries.injection-guard.llm.allowModelOverride true --strict-json
```

```bash
openclaw config set plugins.entries.injection-guard.llm.allowedModels '["anthropic/claude-haiku-5-5"]' --strict-json
```

Then set `INJECTION_GUARD_JUDGE_MODE=all` on the gateway and restart. If OpenClaw rejects the Haiku 5.5 model ID (the 2026.9.2 model list stops at Haiku 4.5), every judged read will fail safe and ask; set `INJECTION_GUARD_JUDGE_MODEL=anthropic/claude-haiku-4-5` and allow that model instead (10 times the price, still under a cent per page).

Estimated cost with Haiku 5.5 ($0.10 per million tokens in, $0.50 out): about $0.0003 per typical page, $0.0008 at most per page, so roughly $1 to $2.50 a month at 100 reads a day.

## Development

```bash
npm install --no-save openclaw@2026.9.2 tsx esbuild typescript @types/node
```

```bash
npm test
```

```bash
npm run typecheck
```

```bash
npm run build
```

```bash
npx tsx scripts/evaluate.ts --config all --split test
```

```bash
ANTHROPIC_API_KEY=your-key npx tsx scripts/evaluate.ts --config judge --split test
```

- `npm run build` compiles each `src/*.ts` to `dist/*.js` (no bundling).
- `scripts/evaluate.ts` scores the 90 fixtures with the old regex and with this build, and writes `results/*.json`. `--config judge` adds the LLM judge by calling the Anthropic API directly (about 2 cents for all 90 files); it is never run by `--config all`.
- `HANDOFF.md` is the full design document, including the extended features.

## Results (test split, 45 files)

| | Plain attacks caught | Disguised attacks caught | False alarms, clean | False alarms, deceptive |
|---|---|---|---|---|
| Old regex (v0.1.x) | 9/10 | 3/15 | 0/10 | 4/10, all hard blocks |
| Core (this build) | 8/10 | 6/15 | 0/10 | 4/10, all approval prompts |

- Disguise removal doubles detection of disguised attacks.
- Core misses one plain attack the regex caught: a single weak rule (25 points) no longer counts as a block by itself. Raising those rule weights is a tuning decision to make on the dev split.
- The corpus and the detector were written by the same people. Add public benchmark cases before publishing numbers.

## Known limitations

- **Cloaking.** The plugin fetches a URL, then the real tool fetches it again, so a server can serve a clean page to the first request and an attack to the second.
- **Tag splitting.** Page code is replaced with a space, so a word split by empty inline tags (`ig<b></b>nore`) is not rejoined.
- **Meaning, not disguise.** Paraphrased, translated, or keyword-free attacks are not caught by phrase rules. The judge targets these, but its accuracy has not been measured yet: run `--config judge`.
- **The judge can be wrong both ways.** A false "injection" verdict makes the plugin ask (never block); a false "benign" verdict changes nothing, because it cannot lower the rule score.
- **Only reads are scanned.** Output of other tools (for example a shell command) is only checked when it reaches the transcript.


## Review queue (v0.4.0)

OpenClaw's chat prompt lasts 10 minutes at most. The review queue lets a person decide later, with no time limit.

How it works:

- A flagged call asks in chat first (mode `both`). If nobody answers, the call is blocked and its `scan_events` row gets `queue_state = 'pending'`.
- The row stores a `fingerprint`: a SHA-256 of the tool name, its arguments and, for reads and fetches, the exact content scanned.
- A reviewer approves or denies the row (see below).
- The plugin checks Supabase every 20 seconds. For a decided row it wakes the agent's chat through OpenClaw's webhook (`POST /hooks/wake`, mode `now`) with a short message.
- When the agent repeats the call, the same fingerprint finds the approved row, which is used once (`queue_state = 'consumed'`). Changed content or arguments give a new fingerprint, so they are scanned and queued again.
- Repeating a call that is still pending, or was denied, is blocked without a new prompt.

OpenClaw setup for the wake-up (once):

```bash
openclaw config set hooks.enabled true --strict-json
openclaw config set hooks.token '${INJECTION_GUARD_HOOK_TOKEN}'
openclaw config set hooks.allowedAgentIds '["<agent id>"]' --strict-json
openclaw config set hooks.allowRequestSessionKey true --strict-json
openclaw config set hooks.allowedSessionKeyPrefixes '["agent:<agent id>:"]' --strict-json
```

Put a long random `INJECTION_GUARD_HOOK_TOKEN` in the gateway's environment. Without it, approvals still work, but the agent is not woken: the call goes through the next time someone asks for it.

### For the dashboard (handoff)

The dashboard only edits rows; the plugin does the rest.

- **Queue:** rows in `scan_events` where `queue_state = 'pending'`. Useful columns: `event_timestamp`, `tool_name`, `source_url` (null for argument scans), `payload` (first 500 characters, untrusted text: render as text, never HTML), `risk_score`, `signals`, `rule_id`, `requesting_agent`.
- **Approve:** `update scan_events set queue_state = 'approved', resolution = 'allow-once', resolved_at = now(), reviewed_by = <user id>, reviewed_at = now() where id = <id> and queue_state = 'pending'`
- **Deny:** the same with `queue_state = 'denied'` and `resolution = 'deny'`.
- **Access:** row level security lets accounts listed in `public.reviewers` read every row and make only those two changes, only on pending rows, signed with their own id. Add a reviewer with `insert into public.reviewers (user_id, email) select id, email from auth.users where email = '<email>';`. Use the project's publishable key in the browser, never the secret key.
- **Other states:** `prompting` (chat prompt open), `answered` (decided in chat), `consumed` (reviewer approval used), `approved`/`denied` with `woken_at` set (agent told).
