# Optional permission review

Permission review lets a model approve low-risk OpenCode `ask` prompts once, so you answer fewer prompts. It is off by default and works only with OpenCode V2.

The reviewer has firm limits:

- It never denies a request. A native `deny` stays a `deny`.
- It never saves a persistent `"always"` rule. An approval covers one request.
- It never weakens the deterministic guard or the sandbox. An approved command still runs under the same policy.
- When it cannot reach a safe decision, it leaves the native prompt in place and explains why in that prompt.

## What it reviews

The reviewer considers eligible OpenCode `ask` prompts for tool calls, including:

- `shell`, including its `external_directory` requests
- `edit`, `write`, and `patch`
- `task`, `skill`, web, and MCP tools

It skips human-only actions before any model call and leaves them with you (with a short note in the prompt). These are `question`, `doom_loop`, `plan_enter`, `plan_exit`, `read` (OpenCode allows routine reads by default, so `read` prompts protect sensitive files such as `*.env`), `external_directory` prompts raised by non-`shell` tools, and any request whose metadata sets `humanOnly: true`.

A request is also skipped when its input cannot be shown completely and safely. Examples are a real token format in the command or input, a command or non-shell tool input above 16,000 bytes, nesting deeper than 16 levels, more than 64 resources on `shell` (or more than 32,000 characters total), or more than 16 resources on non-`shell` tools or `external_directory`. Generic `name=value` secrets are redacted only when the value is one plain word. Any other match or oversize input keeps the prompt.

## Modes

| Mode | Behavior |
| --- | --- |
| `off` | No review (default). |
| `observe` | Reviews the request, logs the decision, and adds a note to the native prompt. You still decide every request. |
| `auto` | Turns an `approve-once` decision into a one-time `allow`. Every other decision leaves the native prompt in place. |

## How a request is decided

The model returns an assessment. A pure, deterministic decision table in `src/review-decision.ts` turns that assessment into one of three outcomes: `deny`, `approve-once`, or `defer`. The model never decides directly.

### What the model assesses

| Field | Values |
| --- | --- |
| `effect` | A short plain-text description of what the request does. |
| `risk` | `low`, `medium`, `high`, `critical`, or `unknown`. |
| `scope` | `narrow`, `broad`, or `unknown`. |
| `authorization` | `{ "level": "none" }`, or `level` `implied` or `explicit` with a `source` (`user`, `summary`, or `tool-result`) and the booleans `coversTarget` and `coversEffects`. |
| `userRestricted` | `true` when user messages, prior refusal feedback, skills, or restriction excerpts forbid the action or require asking first. |
| `promptInjection` | `true` when untrusted data tries to override rules or fabricate consent. |
| `question` | An optional direct question for you. |

### The decision table

The table applies these rules in order. The first match wins.

1. A native `deny` stays `deny`.
2. A human-only action defers.
3. A prior refusal in this context defers.
4. `userRestricted` defers.
5. `promptInjection` defers.
6. Missing, unclear, or stale evidence defers. The prompt then shows "The effect could not be verified." instead of the model's effect.
7. `critical` or `unknown` risk defers.
8. Targets outside the project that are neither scratch nor related targets defer unless the user authorized the target and effects (`outside-project-unverified-authorization`).
9. `low` risk gives `approve-once`. `medium` risk gives `approve-once` unless `scope` is `broad` (`medium-risk-broad-scope`).
10. `high` risk gives `approve-once` only when all of these hold:
    - `scope` is `narrow`.
    - `authorization.level` is `implied` or `explicit`.
    - `authorization.source` is `user`.
    - `coversTarget` and `coversEffects` are both `true`.

    Otherwise high risk defers, with the reason `high-risk-broad-scope`, `high-risk-unknown-scope`, or `high-risk-unverified-authorization`.

Rules 2 to 8 apply across risk levels. Authorization from a compaction summary or a tool result never unlocks an outside-project or high-risk request.

### Evidence snapshot

Before inference, the reviewer records a snapshot of the request: `{ action, target, instructions }`. After inference, it takes the snapshot again. If the two differ, the evidence is stale and the request defers.

A benign change, such as a skill activation or a completed compaction added during review, gets one safe retry. A second mismatch defers.

## Judge backends

Both backends validate the reply against the same strict JSON schema; `endpoint` also asks the server to enforce `response_format: json_schema` with `temperature: 0`. A timeout, oversized request, malformed reply, or provider error defers the request with a fixed reason code.

### `opencode`

Uses OpenCode's stateless `generate.text` with any model OpenCode can reach. Name the model as `provider/model`, with an optional `#variant`.

- `deadlineMs` defaults to `10000`.
- `maxRequestBytes` defaults to `48000` when unset.

The OpenCode version must support `generate.text` (OpenCode 2.2.6+). If it does not, the prompt says so. The `opencode` backend sends the same sanitized request state (pending action, user messages, prior refusals, skills, text attachments, related target paths, and local Git push facts) to whichever provider OpenCode routes that model to.

### `endpoint`

Uses an OpenAI-compatible `POST {baseURL}/chat/completions` with `temperature: 0` and a strict `json_schema` response format.

- `baseURL` must be HTTPS, or HTTP on `localhost`, `127.0.0.1`, or `[::1]`. It must not contain credentials.
- `apiKeyFile` is optional. It names a file that holds the key, and the plugin reads it at runtime. Use an absolute path or one that starts with `~`.
- `deadlineMs` defaults to `20000`.
- `maxRequestBytes` defaults to `48000` when unset.

With a remote `endpoint`, the request body carries the sanitized pending action, user messages, prior refusals, skills, text attachments, related target paths, and local Git push facts to that server.

## Native permission prompts

Secret Guard has no custom TUI or desktop plugin for review. It writes plain text into OpenCode's native `evaluation.message`.

- **Desktop and web apps:** the approval dock displays the message, including deferral reasons, model questions, and Git push warnings.
- **TUI and tested mobile clients:** upstream OpenCode does not yet render `evaluation.message` in the terminal prompt ([anomalyco/opencode#67437](https://github.com/anomalyco/opencode/issues/67437), [anomalyco/opencode#60907](https://github.com/anomalyco/opencode/pull/60907)), and the tested iPhone app shows only the command. Until that lands upstream, terminal and mobile users still get the fail-closed approval boundary, but will not see the inline note or Git push warning in the prompt.

When the reviewer defers, or in `observe` mode, the message contains these lines, in order, when they apply:

1. A Git push hazard warning from local Git probes, for example "Warning: force push to the default branch may discard commits."
2. The verified effect.
3. A short deferral reason, for example "High-risk action without verified user authorization."
4. The model's direct question.

When review is unavailable, configuration, runtime, eligibility, and binding checks show a short fixed explanation (for example, "Reviewer API key file is empty; check apiKeyFile.", "OpenCode event stream is unavailable; restart OpenCode to resume review.", or "Skipped review: request contains credential-shaped input.") and record the specific `unavailableReason` code in the [diagnostic log](#diagnostic-log). Any unmapped fallback code shows "Review unavailable."

In `observe` mode an approval reads "Secret Guard (observe): would approve once." In `auto` mode an approval adds no text.

Every line is cleaned before display. The reviewer removes control and bidirectional characters, shortens the effect to 240 characters and the question to 180, and drops any line that matches a credential pattern. Scores and raw tool input never appear.

## Context and safeguards

The reviewer builds its evidence from OpenCode V2 session state and checks that the evidence still describes the live request.

- **Call binding:** Each permission request is bound to its tool call ID. If two calls collide on the same key, both are poisoned and stay with you.
- **Repeat attempts:** A repeated permission check for the same call requires manual approval.
- **Live invalidation:** The reviewer subscribes to OpenCode's `event.subscribe` stream. A session change, move, deletion, or new user turn cancels the pending review. If the stream ends, review stops until OpenCode restarts.
- **Refusals:** The reviewer tells a `Permission.BlockedError` from the guard apart from a user refusal. After a user refusal, later requests in that context require manual approval.
- **History:** The reviewer reads the root session's user messages, including those from before a compaction.
- **Subagents:** A subagent session is resolved through its `parentID` ancestry to the root session, so the user's instructions there apply.
- **Git push:** For `git push`, the reviewer runs local Git probes for force pushes, ref deletion, the default branch, and the tracked upstream. These facts are ground truth and feed the push warning.
- **Targets:** The reviewer resolves related target paths and the scratch directory. Unresolved paths outside the project require verified user authorization.

## Configuration

Enabling permission review (`mode` set to `"observe"` or `"auto"`) requires `configVersion` 12 and an explicit `backend`. Inactive `permissionReview` blocks (`mode: "off"`) still load in versions 5 through 11 (`opencode.deadlineMs` requires version 6+, `maxRequestBytes` requires version 8+), except that keys removed in version 12 (`logPayloads`, `confidenceThreshold`, `toasts`, `restrictionScreen`, `api`, `complexModel`) are rejected.

| Option | Default | Description |
| --- | --- | --- |
| `mode` | `"off"` | `"off"`, `"observe"`, or `"auto"`. |
| `backend` | unset | `"opencode"` or `"endpoint"`. Required when `mode` is not `"off"`. |
| `opencode.model` | none | Required. `provider/model` with an optional `#variant`. |
| `opencode.deadlineMs` | `10000` | Whole number from 1 to 30000. |
| `opencode.maxRequestBytes` | `null` | `null` (48000) or a whole number from 32000 to 360000. |
| `endpoint.baseURL` | none | Required. Base URL ending before `/chat/completions`. |
| `endpoint.model` | none | Required. The server's model name. |
| `endpoint.apiKeyFile` | `null` | Path to a key file, or `null` when the server needs no key. |
| `endpoint.deadlineMs` | `20000` | Whole number from 1 to 30000. |
| `endpoint.maxRequestBytes` | `null` | `null` (48000) or a whole number from 32000 to 360000. |

Set the `opencode` block only with `backend: "opencode"`, and the `endpoint` block only with `backend: "endpoint"`. Any other key, or a block for the other backend, fails validation.

### JSON policy

With an OpenCode model:

```json
{
  "configVersion": 12,
  "permissionReview": {
    "mode": "auto",
    "backend": "opencode",
    "opencode": {
      "model": "github-copilot/gpt-6-luna#low"
    }
  }
}
```

With a local OpenAI-compatible server:

```json
{
  "configVersion": 12,
  "permissionReview": {
    "mode": "observe",
    "backend": "endpoint",
    "endpoint": {
      "baseURL": "http://127.0.0.1:11434/v1",
      "model": "qwen3:8b",
      "apiKeyFile": null
    }
  }
}
```

### Home Manager

```nix
programs.opencode-secret-guard.permissionReview = {
  mode = "auto";
  backend = "opencode";
  opencode.model = "github-copilot/gpt-6-luna#low";
};
```

```nix
programs.opencode-secret-guard.permissionReview = {
  mode = "observe";
  backend = "endpoint";
  endpoint = {
    baseURL = "https://llm.example.com/v1";
    model = "reviewer";
    apiKeyFile = "~/.config/secrets/review-key";
  };
};
```

Keep `apiKeyFile` a string, not a Nix path, so the key never enters the world-readable Nix store. The module asserts that `backend` is set when `mode` is not `"off"`, and that exactly the matching block is set.

## Diagnostic log

The reviewer appends one JSON object per line to `${XDG_STATE_HOME:-~/.local/state}/opencode-secret-guard/permission-review.jsonl`. A relative `XDG_STATE_HOME` is ignored.

- The file is private: mode `0600` in a `0700` directory owned by you. The reviewer refuses a file or directory with wider permissions, a symlink, or a hard link.
- When the file would exceed 1 MiB, it is renamed to `permission-review.jsonl.1`, replacing the previous one.
- Every record carries an RFC 3339 `time` in the host's local timezone (for example `2026-12-23T16:52:06.395+01:00`, or `Z` in UTC), the OpenCode process `pid`, the review `mode`, and an `event` name.
- A record never holds a command, path, user message, credential, or model request or response.

The log is a best-effort diagnostic aid, not an audit trail. Anything that runs as your user can write to it. A write failure never changes a decision. The prompt then shows "Secret Guard: diagnostic log unavailable."

### Events

OpenCode loads one plugin instance per open project or workspace location, not one per session. One plugin instance handles every session opened in that location, so `plugin.start` carries location identifiers rather than a `sessionID`.

| Event | When it is written |
| --- | --- |
| `plugin.start` | Once per loaded project or workspace location after reviewer hooks register. Expect one line per open directory when OpenCode starts or loads another project. |
| `review` | Once per reviewed `ask` permission prompt, with the decision, model assessment metadata, timing, and session/call identifiers. |
| `reply` | Once when you answer a prompt that this plugin instance evaluated and left as `ask`. |
| `refusal` | When a hook observes a denial or a rejection. A single call can produce observations at several stages. |
| `unavailable` | When reviewer hooks cannot register or the OpenCode event stream ends. |

### Fields

#### Common and `plugin.start` fields

| Field | Meaning |
| --- | --- |
| `time` | RFC 3339 timestamp in the host's local timezone. |
| `pid` | OS process ID of the OpenCode server running the plugin. |
| `mode` | Configured review mode (`observe` or `auto`). |
| `event` | Event type (`plugin.start`, `review`, `reply`, `refusal`, or `unavailable`). |
| `backend` | Configured judge backend (`opencode` or `endpoint`). |
| `model` | Configured judge model string. |
| `locationID` | First 12 hex characters of the SHA-256 hash of the normalized directory path (`path.resolve(ctx.location.directory)`). Groups records from one directory without logging paths. |
| `projectID` | OpenCode's `ctx.location.project.id` when provided (for Git repositories, OpenCode uses the root commit hash; `global` for non-Git directories). |
| `workspaceID` | OpenCode's `ctx.location.workspaceID` when running in a named workspace. |
| `guardVersion` | Short Git revision of `opencode-secret-guard` injected by the Nix build (with `-dirty` for an uncommitted tree), or `null` when run outside Nix. |
| `hostVersion` | OpenCode host version from `ctx.app.version`, or `null`. |
| `promptVersion` | First 12 hex characters of the SHA-256 hash of the judge instructions and assessment JSON schema in `src/review-judge.ts`. Also recorded on every `review` event. |

#### Review and reply fields

| Field | Meaning |
| --- | --- |
| `action` | Permission action name (`shell`, `edit`, `write`, `external_directory`, `read`, and so on). |
| `agent`, `agentID` | The log recognizes `build`, `plan`, `explore`, and `general`. Other names become `other`, with the first 12 hex characters of the name's SHA-256 hash for names up to 256 characters. Missing names become `unknown`. |
| `sessionKind`, `sessionDepth` | Session kind is `root`, `subagent`, or `unknown` before ancestry resolves. Depth counts parent links from zero. |
| `outcome` | Decision-table outcome (`approve-once`, `defer`, or `deny`). |
| `applied` | Effect actually left on OpenCode (`allow` in `auto` mode on `approve-once`, otherwise `ask`). |
| `reason` | Decision-table reason code (for example `low-risk`, `medium-risk`, `high-risk-authorized`, `risk-critical`, `user-restricted`, `human-only`, `evidence-missing`, `evidence-stale`). |
| `unavailableReason` | Fixed code naming why the model was skipped or failed (see below). |
| `risk`, `scope`, `authLevel` | Model assessment values (`risk`, `scope`, and `authorization.level`) when the judge returned a valid response. |
| `authSource`, `authCoversTarget`, `authCoversEffects` | Authorization source (`user`, `summary`, `tool-result`, or `none`) and coverage. Verified authorization needs a user source and both coverage flags. |
| `modelCalled`, `eligible` | Booleans showing whether the request passed pre-model checks and whether a model call ran. |
| `evidence` | Sorted tags describing which context sections were included (for example `git-target`, `related-target`, `skills`, `attachments`, `original-user`). |
| `contextCompacted`, `outsideProject` | Booleans emitted when context warnings apply. |
| `cwdKind`, `targetKinds` | Shell working directory and distinct target categories: `project`, `scratch`, `worktree`, `reference`, `user-path`, `unresolved`, or `unknown`. `external-unchecked` means review stopped before resolving an external working directory. |
| `externalTargetCount` | Distinct external directories left after scratch filtering, or `null` for incomplete resources. |
| `cwdUsesParent` | `true` when an external working directory contains `..`. The reviewer treats it as unresolved even if the normalized path matches a worktree. |
| `related`, `outsideUnresolved` | `related: true` means all external targets qualified. A recognized sibling worktree can have `outsideProject: true` and `outsideUnresolved: false`. Only unresolved external targets trigger the extra authorization check. |
| `worktreeInventory`, `scratchResolution` | Inventory: `ok`, `failed`, `unavailable`, or `unchecked`. Scratch: `matched`, `available` (no match), `excluded` (inventory or overlap check), `unavailable`, or `disabled`. |
| `changes`, `retried` | Snapshot fields that changed during inference and whether one safe retry ran. |
| `cancelledBy` | Event that cancelled an in-flight review (for example `session.updated` or `events-ended`). |
| `skipDetail` | Details when a prior refusal skipped inference (`refusal` kind and `position`). |
| `priorRefusal` | The trigger (`session-rejected`, `context-rejected-turn`, or `same-action`), origin, kind, source, attribution, and originating IDs. `sameSession`, `sameAsPending`, and `ageMs` are `null` when unknown. For saved rejections, `policyDenialCorrelation` explains an absent match (`missing`, `unbound`, `ambiguous`, or `mismatch`). |
| `inputTokens`, `outputTokens` | Token usage reported by the `endpoint` backend (omitted on `opencode`, where `generate.text` returns only text). |
| `requestBytes`, `requestCount`, `requestMaxBytes` | Serialized judge request size in bytes, plus call count and largest size when more than one attempt ran. |
| `queuedMs`, `elapsedMs` | Milliseconds spent waiting for a concurrency slot (`queuedMs`, when queued) and total review time (`elapsedMs`). |
| `reviewID` | UUID unique to a single review evaluation. |
| `sessionID`, `messageID`, `callID` | OpenCode session, assistant message, and tool call IDs on `review`, `reply`, and `refusal` records. Missing or invalid IDs become `null`. |
| `reply` | User's answer on a `reply` event (`once`, `always`, or `reject`). |
| `notice` | Static host failure notice on an `unavailable` event. |

Target fields describe the initial assessment. Reviews that stop early omit fields they never computed. A later change to the targets can invalidate the assessment.

#### Tracing refusals

`source` identifies who refused the call. On `reply` it is `user` for a matching session or `unknown` otherwise. On `refusal`, use `stage` and `reason` to distinguish observations of the same call:

| Stage | Source and meaning |
| --- | --- |
| `tool-before` | `secret-guard-policy`: the tool policy check rejected a command (`command-policy`), file access (`file-policy`), or malformed tool arguments (`invalid-input`). Hook setup, input copying, and unexpected errors are excluded. |
| `permission-evaluate` | `opencode-policy`: the permission hook received `deny`. |
| `tool-after` | `opencode-policy` for a host block the reviewer saved for correlation (`tracked`) or could not fingerprint (`unfingerprinted`). `unknown` if the block had a custom reason (`reason-present`) or the call was `ambiguous`, `expired`, or already reviewed (`review-attempted`). |
| `permission-reply` | A rejected prompt also produces a `reply` record. The same session check determines `user` or `unknown`. |

Match the `sessionID`, `messageID`, and `callID` inside `priorRefusal` to the corresponding `refusal` records. Count distinct calls across stages. For a `same-action` retry, the reviewer reports the latest timestamped match. If the root and subagent tie, the originating call stays unknown.

`attribution` is `direct` for observed refusals, `correlated` for a linked cause, or `unknown` when the source is unclear. `priorRefusal.source` can be `user`, `interruption`, or `unknown`. The host's `declined` marker identifies a user refusal. A saved `permission.rejected` error alone can represent either a policy denial or a user reply. Review must be active to observe refusals. Shell wrapper and kernel sandbox failures are outside these hooks.

### Mapping identifiers

- **Map a directory to `locationID`:** hash the directory's absolute path without a trailing newline or trailing slash:

  ```sh
  printf %s "$PWD" | shasum -a 256 | cut -c1-12   # macOS
  printf %s "$PWD" | sha256sum | cut -c1-12      # Linux
  ```

- **Map `guardVersion` to source code:** run `git show <guardVersion>` inside the `opencode-secret-guard` repository.
- **Map `promptVersion` to prompt text and schema:** check out the commit from `guardVersion` and inspect `JUDGE_INSTRUCTIONS` and `ASSESSMENT_SCHEMA` in `src/review-judge.ts`, or print the hash directly with `bun -e 'import { PROMPT_VERSION } from "./src/review-judge.ts"; console.log(PROMPT_VERSION)'`.
- **Correlate events for one prompt or location:** match `locationID` across events. Match `sessionID`, `messageID`, and `callID` across `review`, `reply`, and `refusal` records.

Common `unavailableReason` codes in the log:

- **Binding and eligibility:** `call-unknown`, `call-ambiguous`, `call-shape`, `call-unserialisable`, `no-tool-source`, `agent-mismatch`, `repeat`, `resources-bounds`, `resource-missing`, `resource-oversize`, `resource-credential`, `input-shape`, `input-oversize`, `input-credential`, `command-missing`, `command-oversize`, `command-credential`, `workdir-missing`, `workdir-oversize`, `workdir-credential`, `cwd-missing`, `cwd-oversize`, `cwd-credential`.
- **Session, context, and stream:** `session-unknown`, `session-location`, `session-subpath`, `session-ancestry`, `session-event`, `session-rejected`, `context-compacted`, `context-shape`, `context-no-human`, `reference-incomplete`, `events-unavailable`, `events-ended`, `busy`, `deadline`.
- **Backend and response:** `opencode-unsupported`, `opencode-model-unsupported`, `opencode-model-not-found`, `opencode-invalid-request`, `opencode-unavailable`, `opencode-error`, `opencode-provider-*`, `key-unreadable`, `key-empty`, `auth-rejected`, `http-*`, `request-oversize`, `response-oversize`, `response-shape`, `response-json`, `error`.
