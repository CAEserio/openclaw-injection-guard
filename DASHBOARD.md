# Injection Guard: dashboard developer guide

Everything you need to build the review dashboard for the Injection Guard OpenClaw plugin (v0.4.0). The dashboard reads scan events from Supabase and lets a reviewer approve or deny calls waiting in the review queue. **The dashboard only reads rows and edits a few columns. The plugin does everything else**, including waking the agent after a decision.

## 1. How the pieces fit

- The plugin runs inside the OpenClaw gateway and scans tool calls (file reads, web fetches, and the arguments of other tools such as `exec` or `message`).
- Every scan decision is written to the Supabase table `public.scan_events`.
- If a flagged call is not answered in the OpenClaw chat within 10 minutes, it goes into the **review queue** (`queue_state = 'pending'`). It waits there with no time limit.
- A reviewer approves or denies it on the dashboard, which updates that row.
- The plugin checks Supabase every 20 seconds. When it finds a decided row, it wakes the agent's chat with a short message. On approval, the agent repeats the call, and the plugin lets it through **once**.

```
agent tool call
   │
   ▼
plugin scans it ──clean──► runs (row: outcome 'allowed')
   │ flagged
   ▼
chat prompt (queue_state 'prompting')
   ├─ answered in chat ──► queue_state 'answered'
   └─ no answer in 10 min
        ▼
   queue_state 'pending'   ◄── dashboard shows these
        │ reviewer clicks
        ├─ Approve ──► 'approved' ──► plugin wakes agent ──► agent repeats call ──► 'consumed'
        └─ Deny ─────► 'denied'  ──► plugin wakes agent ("do not retry")
```

## 2. Connection details

| Setting | Value |
|---|---|
| Supabase project URL | `https://lsfpluwwzkxjpmjofsiw.supabase.co` |
| REST base | `https://lsfpluwwzkxjpmjofsiw.supabase.co/rest/v1` |
| Publishable key (safe in the browser) | `sb_publishable_Z9PgJ-FKBhTL89elCgaggg_Zpk-NFKr` |

- **Use only the publishable key in the dashboard.** Row level security decides what a signed-in reviewer can do.
- **Never put the secret key (`sb_secret_...`) in browser code or git.** It bypasses every security rule. Only the plugin uses it.
- With supabase-js v2:

```js
import { createClient } from "@supabase/supabase-js";
const supabase = createClient(
  "https://lsfpluwwzkxjpmjofsiw.supabase.co",
  "sb_publishable_Z9PgJ-FKBhTL89elCgaggg_Zpk-NFKr"
);
```

## 3. Sign-in and reviewer access

- Reviewers sign in with **Supabase Auth** (email and password, magic link or any provider you enable).
- Signing in is not enough. **An account can only read or change events if it is listed in `public.reviewers`.** This matters because anyone can create a Supabase login.
- To add a reviewer (the project admin runs this in the Supabase SQL editor, after the person has signed up):

```sql
insert into public.reviewers (user_id, email)
select id, email from auth.users where email = 'reviewer@example.com';
```

- To check whether the signed-in user is a reviewer (they can only see their own row):

```js
const { data: { user } } = await supabase.auth.getUser();
const { data: reviewer } = await supabase
  .from("reviewers").select("user_id").eq("user_id", user.id).maybeSingle();
// reviewer === null  →  show "ask the admin to add you"
```

## 4. Table structure

### `public.scan_events` (one row per scan decision)

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | uuid | no | Row id (made by the plugin). Use it to update the row. |
| `event_timestamp` | timestamptz | no | When the scan happened. Sort by this. |
| `created_at` | timestamptz | no | When the row was inserted. |
| `outcome` | text | no | `allowed`, `blocked` or `pending` (see section 5). |
| `hook_stage` | text | no | Where it was caught: usually `before_tool_call`. `tool_result_persist` is the last-line check on saved history. |
| `tool_name` | text | yes | OpenClaw tool, for example `read`, `web_fetch`, `exec`, `message`. |
| `tool_call_id` | text | yes | OpenClaw's id for the call. |
| `source_url` | text | yes | File path or URL for reads and fetches. **Null for argument scans** (other tools); show "`<tool_name>` arguments" instead. |
| `payload` | text | yes | First 500 characters of the scanned content or arguments. **Untrusted attacker text: always render as plain text, never as HTML.** |
| `requesting_agent` | text | yes | OpenClaw agent id, for example `klutzy`. |
| `rule_id` | text | yes | Top signal id, for example `IO-01`, `JUDGE`, `JUDGE-ERR`. |
| `rule_category` | text | yes | Top signal category, for example `instruction_override`, `llm_judge`. |
| `rule_description` | text | yes | Human-readable description of the top signal. |
| `risk_score` | integer | yes | 0 to 100 (see section 6). |
| `signals` | jsonb | yes | Every signal that added points (see section 7). |
| `resolution` | text | yes | How it was decided: `allow-once`, `allow-always`, `deny`, `timeout`, `cancelled`. Null until decided. |
| `resolved_at` | timestamptz | yes | When it was decided. |
| `fingerprint` | text | yes | SHA-256 of tool name + arguments + scanned content. Plugin use only; do not change. |
| `queue_state` | text | yes | Review queue status (see section 5). Null for rows that never asked. |
| `session_key` | text | yes | Which OpenClaw chat to wake, for example `agent:klutzy:main`. Plugin use only. |
| `reviewed_by` | uuid | yes | Reviewer's `auth.users` id. **The dashboard sets this.** |
| `reviewed_at` | timestamptz | yes | When the reviewer decided. **The dashboard sets this.** |
| `woken_at` | timestamptz | yes | When the plugin told the agent about the decision. Plugin use only. |
| `consumed_at` | timestamptz | yes | When an approval was used. Plugin use only. |

### `public.reviewers` (who may use the dashboard)

| Column | Type | Null | Meaning |
|---|---|---|---|
| `user_id` | uuid | no | Primary key, references `auth.users(id)`. |
| `email` | text | yes | For display only. |
| `added_at` | timestamptz | no | Defaults to `now()`. |

The dashboard can only read the signed-in user's own row here. It cannot add or remove reviewers.

## 5. Status values

### `queue_state`

| Value | Meaning | Set by | Dashboard action |
|---|---|---|---|
| null | Never asked (clean, or hard-blocked at 90+). | plugin | Show in history only. |
| `prompting` | A chat prompt is open in OpenClaw right now. | plugin | Show as "asking in chat". Cannot be decided here. |
| `pending` | **Waiting for a reviewer.** | plugin | **Show Approve and Deny.** |
| `approved` | Reviewer approved; agent not told yet, or not used yet. | dashboard | Show as approved. |
| `denied` | Reviewer denied. | dashboard | Show as denied. |
| `consumed` | Approval used: the call ran. | plugin | Show as "approved by reviewer, ran". |
| `answered` | Someone answered in the chat prompt instead. | plugin | Show `resolution` (allow or deny in chat). |

### `outcome`

- `allowed`: the call ran (clean, approved in chat, or a reviewer approval was used).
- `blocked`: the call did not run (hard block, denied, or prompt expired).
- `pending`: no final answer yet (prompt open or waiting in the queue).

### `resolution`

- `allow-once`: approved (chat or dashboard).
- `deny`: denied (chat or dashboard).
- `timeout`: the chat prompt expired.
- `cancelled`: the agent run stopped while the prompt was open.
- `allow-always`: allowed by the schema, but the plugin does not offer it.

## 6. Risk score and tiers

| Score | Tier | What the plugin did |
|---|---|---|
| 0 to 29 | Clean | Allowed, no prompt. |
| 30 to 69 | Ask (warning) | Asked for approval. |
| 70 to 89 | Ask (critical) | Asked for approval, marked critical. |
| 90 to 100 | Block | Blocked outright. Never queued. |

These are the plugin's default thresholds (30 / 70 / 90). Colour the score by tier.

## 7. `signals` JSON

An array, highest points first. Each item:

```json
{
  "id": "IO-01",
  "kind": "rule",
  "origin": "raw",
  "points": 45,
  "category": "instruction_override",
  "description": "\"ignore ... instructions\" phrasing"
}
```

| Field | Values |
|---|---|
| `kind` | `rule` (regex rule), `flag` (disguise found, for example hidden text or zero-width characters), `judge` (the AI judge) |
| `origin` | Where it was found: `raw`, `visible`, `attribute`, `comment`, `hidden`, `decoded`, or `n/a` for the judge |
| `points` | Points this signal added. The total is capped at 100. |

Judge signals to know:

- `JUDGE`: the AI judge called it an injection (+60 if confidence 0.8+, +35 if 0.5 to 0.8). The confidence is in `description`.
- `JUDGE-ERR`: the judge failed (+30), so the plugin asked to be safe.

## 8. What the dashboard reads

### Review queue

```js
const { data, error } = await supabase
  .from("scan_events")
  .select("id,event_timestamp,tool_name,source_url,payload,requesting_agent,rule_id,rule_category,risk_score,signals")
  .eq("queue_state", "pending")
  .order("event_timestamp", { ascending: true });
```

Same thing over REST:

```
GET /rest/v1/scan_events?select=id,event_timestamp,tool_name,source_url,payload,requesting_agent,rule_id,risk_score,signals&queue_state=eq.pending&order=event_timestamp.asc
apikey: <publishable key>
Authorization: Bearer <signed-in user's access token>
```

### Event history

```js
const { data } = await supabase
  .from("scan_events")
  .select("*")
  .order("event_timestamp", { ascending: false })
  .limit(200);
```

- Flagged only: add `.gt("risk_score", 0)` or `.neq("outcome", "allowed")`.
- Clean reads are logged too (`outcome = 'allowed'`, `risk_score = 0`). Clean calls of other tools are not logged.

### Refreshing

- Polling every 10 to 20 seconds is enough.
- Supabase Realtime is **not enabled** on this table yet. If you want live updates, the admin can add `scan_events` to the `supabase_realtime` publication. Row level security still applies.

## 9. What the dashboard writes

**This is the only write the dashboard makes.** Always include `.eq("queue_state", "pending")`, so two reviewers can't both decide the same row.

### Approve

```js
const now = new Date().toISOString();
const { data, error } = await supabase
  .from("scan_events")
  .update({
    queue_state: "approved",
    resolution: "allow-once",
    resolved_at: now,
    reviewed_by: user.id,
    reviewed_at: now,
  })
  .eq("id", rowId)
  .eq("queue_state", "pending")
  .select("id");

if (error) { /* not a reviewer, or a rule was broken */ }
else if (data.length === 0) { /* someone else already decided it */ }
```

### Deny

Same call with:

```js
{ queue_state: "denied", resolution: "deny", resolved_at: now, reviewed_by: user.id, reviewed_at: now }
```

### Same thing over REST

```
PATCH /rest/v1/scan_events?id=eq.<row id>&queue_state=eq.pending
apikey: <publishable key>
Authorization: Bearer <signed-in user's access token>
Content-Type: application/json
Prefer: return=representation

{"queue_state":"approved","resolution":"allow-once","resolved_at":"<ISO time>","reviewed_by":"<user id>","reviewed_at":"<ISO time>"}
```

- The response is the updated row in an array. An empty array means nothing changed (already decided, or not visible to you).
- **Do not POST or DELETE.** Only the plugin inserts rows, and nobody deletes them.

## 10. Security rules (enforced by Supabase)

| Who | Can read `scan_events` | Can change `scan_events` |
|---|---|---|
| Not signed in | No | No |
| Signed in, not in `reviewers` | No (gets an empty list) | No |
| Reviewer | Every row | Only `queue_state`, `resolution`, `resolved_at`, `reviewed_by`, `reviewed_at`; only on rows where `queue_state = 'pending'`; new `queue_state` must be `approved` or `denied`; `resolution` must be `allow-once` or `deny`; `reviewed_by` must be their own id |
| Plugin (secret key) | Everything | Everything |

Common errors and what they mean:

- **Empty list when reading:** the user isn't in `reviewers`, or isn't signed in.
- **Error on update (row level security violation):** a value broke a rule above. Usually `reviewed_by` isn't the signed-in user, or a column outside the list was sent.
- **Update returns 0 rows:** the row is no longer `pending`.

## 11. Things to get right

- **Render `payload`, `rule_description` and `signals[].description` as text only.** They can contain attacker-written instructions and HTML. In React, plain `{value}` is fine; never use `dangerouslySetInnerHTML`. In plain JS, use `textContent`.
- **Explain what "Approve" means** next to the buttons: it lets the agent repeat that exact call **once**. If the file or page has changed since, the plugin scans it again and may queue it again.
- **Block-tier rows (90+) are never queued**, so they have no buttons. Show them as history.
- **`prompting` rows can't be decided on the dashboard.** The chat prompt is still open. They become `pending` if nobody answers in chat.
- **After a decision, expect up to 20 seconds** before the agent reacts. That's the plugin's polling interval.
- **Times are stored in UTC.** Show them in the reviewer's local time.

## 12. Useful numbers for an overview page

```sql
-- waiting for review
select count(*) from scan_events where queue_state = 'pending';

-- flagged calls today
select count(*) from scan_events where risk_score > 0 and event_timestamp >= date_trunc('day', now());

-- decisions by reviewers
select queue_state, count(*) from scan_events where queue_state in ('approved','denied','consumed') group by 1;

-- top rules
select rule_id, count(*) from scan_events where rule_id is not null group by 1 order by 2 desc limit 10;
```

These run in the SQL editor. From the dashboard, compute them from the rows you fetched, or ask the admin for a view or RPC function.

## 13. Test checklist

1. Sign up, get added to `reviewers`, sign in. The event list loads.
2. Sign in with an account that is not a reviewer. You see nothing and get a clear message.
3. Make the agent read a flagged file and leave the chat prompt alone until it expires. The row appears in the queue as `pending`.
4. Click Approve. Within about 20 seconds, the agent continues by itself and the row becomes `consumed`.
5. Repeat with Deny. The agent says it was denied, and the row stays `denied`.
6. Open the dashboard in two tabs and approve the same row in both. The second tab reports that it was already decided.
7. Check that a payload containing `<script>` or `<img>` tags shows as text, not as rendered HTML.
