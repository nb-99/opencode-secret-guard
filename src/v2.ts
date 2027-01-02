/**
 * The OpenCode V2 adapter: translates V2's hook events into the policy in
 * guard.ts and rewrites glob and grep results.
 *
 * A hook that throws rejects the call: V2 turns the throw into a defect, so the
 * tool does not run. `execute.after` has no failure channel at all, so its hook
 * must not throw; it withholds the result instead.
 */
import * as path from "node:path";
import { buildAgentGuidance } from "./agent-guidance.ts";
import { windowsDrives } from "./bubblewrap.ts";
import { CLEANUP_INPUT_SCHEMA, createCleanupTool } from "./cleanup.ts";
import { checkToolCall, FILES_ONLY_WARNING, GuardRefusal, guardsTool, hostDirectory, isRecord } from "./guard.ts";
import type { GuardConfig } from "./policy.ts";
import { setupPermissionReview } from "./permission-review.ts";
import type { GuardReporter, ReviewCleanup, ReviewContext, ReviewDependencies, ToolCallBefore, ToolCallIdentity } from "./permission-review.ts";
import { classifyPaths } from "./predicate.ts";
import { selectBackend } from "./sandbox.ts";
import { validateShell } from "./shell.ts";

type MaybePromise = void | Promise<void>;

type ToolBefore = ToolCallBefore;

interface ToolAfter extends ToolCallIdentity {
  tool: string;
  status: string;
  result?: { output?: unknown; content?: unknown; metadata?: unknown };
}

/** v2.0.29 `packages/plugin/src/permission.ts` `AssertInput`, in its encoded form. */
interface PermissionAssertion {
  sessionID: string;
  agent?: string;
  action: string;
  resources: string[];
  save?: string[];
  metadata?: Record<string, unknown>;
  source?: { type: "tool"; messageID: string; id: string };
}

/** v2.0.29 `packages/plugin/src/promise/tool.ts`: the members a tool executor gets that cleanup reads. */
interface ToolExecution {
  readonly sessionID: string;
  readonly agent: string;
  readonly messageID: string;
  readonly id: string;
  readonly signal: AbortSignal;
}

interface ToolDefinition {
  name: string;
  description: string;
  input: Readonly<Record<string, unknown>>;
  execute(input: unknown, context: ToolExecution): Promise<{ content: string }>;
}

export interface SessionContextEvent {
  system?: Array<{ type: string; text?: string }>;
}

/**
 * V2's context subset; see index.ts for the structural typing rationale. The
 * reviewer's members are optional and read only when it is enabled.
 */
export interface V2Context extends Omit<ReviewContext, "tool" | "permission" | "session"> {
  readonly location: { readonly directory: string };
  readonly shell: {
    hook(name: "create.before", callback: (event: { shell?: unknown }) => MaybePromise): Promise<unknown>;
  };
  readonly tool: {
    hook(name: "execute.before", callback: (event: ToolBefore) => MaybePromise): Promise<unknown>;
    hook(name: "execute.after", callback: (event: ToolAfter) => MaybePromise): Promise<unknown>;
    transform?(callback: (editor: { add(tool: ToolDefinition): void }) => void): Promise<unknown>;
  };
  readonly session?: ReviewContext["session"] & {
    hook?(name: "context", callback: (event: SessionContextEvent) => MaybePromise): Promise<unknown>;
  };
  /** `assert` exists from v2.0.29; cleanup_temp needs it. */
  readonly permission?: NonNullable<ReviewContext["permission"]> & {
    assert?(input: PermissionAssertion): Promise<void>;
  };
}

/** The first V2 release whose plugin tools can request a permission. */
const CLEANUP_MINIMUM_VERSION = "2.0.29";

const UNRECOGNISED = "secret-guard: search results withheld because their format was not recognised.";
const UNCHECKED = "secret-guard: search results withheld because they could not be checked.";
const NO_DIRECTORY = "secret-guard: search results withheld because OpenCode gave no project directory.";

type Entry = { path: string; type?: unknown };
type Match = { entry: Entry; line: number; text: string };

const isEntry = (value: unknown): value is Entry => isRecord(value) && typeof value.path === "string";

const isMatch = (value: unknown): value is Match =>
  isRecord(value) && isEntry(value.entry) && typeof value.line === "number" && typeof value.text === "string";

const truncation = (shown: number) =>
  ["", `(Results are truncated: showing first ${shown} results. Consider using a more specific path or pattern.)`];

/** The text the model reads for a glob, as V2's own tool formats it. */
function globContent(entries: Entry[], base: string, truncated: boolean): string {
  const lines = entries.length === 0 ? ["No files found"] : entries.map((entry) => path.resolve(base, entry.path));
  return [...lines, ...(truncated ? truncation(entries.length) : [])].join("\n");
}

/** The text the model reads for a grep, as V2's own tool formats it. */
function grepContent(matches: Match[], base: string, truncated: boolean): string {
  const lines = matches.length === 0 ? ["No matches found"] : [`Found ${matches.length} matches`];
  let current = "";
  for (const match of matches) {
    const file = path.resolve(base, match.entry.path);
    if (current !== file) {
      if (current) lines.push("");
      current = file;
      lines.push(`${file}:`);
    }
    lines.push(`  Line ${match.line}: ${match.text}`);
  }
  return [...lines, ...(truncated ? truncation(matches.length) : [])].join("\n");
}

/**
 * Removes every result whose file is denied from both the structured output and
 * the text built from it. The text is rebuilt from the surviving entries rather
 * than parsed, so a path spelled with a newline or a colon cannot confuse the
 * filter. Returns null when the result is not the shape this adapter knows.
 */
function filterSearchResult(
  tool: "glob" | "grep",
  result: NonNullable<ToolAfter["result"]>,
  config: GuardConfig,
  base: string,
): { output: unknown[]; content: string; metadata: Record<string, unknown> } | null {
  const output = result.output;
  if (!Array.isArray(output)) return null;
  const metadata = isRecord(result.metadata) ? result.metadata : {};
  const truncated = metadata.truncated === true;

  const fileOf = (item: unknown) => (tool === "glob" ? (item as Entry).path : (item as Match).entry.path);
  if (!output.every(tool === "glob" ? isEntry : isMatch)) return null;

  const targets = output.map((item) => path.resolve(base, fileOf(item)));
  const verdicts = classifyPaths([...new Set(targets)], config);
  const kept = output.filter((_, index) => verdicts.get(targets[index]!) !== "deny");

  return tool === "glob"
    ? {
        output: kept,
        content: globContent(kept as Entry[], base, truncated),
        metadata: { ...metadata, count: kept.length },
      }
    : {
        output: kept,
        content: grepContent(kept as Match[], base, truncated),
        metadata: { ...metadata, matches: kept.length },
      };
}

/** Marks the accessors `pin` installs, so a second guard instance recognises them. */
const PINNED = Symbol.for("opencode-secret-guard.pinned");

/**
 * Makes `event[key]` an accessor that V2 and later hooks go through, because V2
 * passes one event through every plugin's hook in registration order and only
 * then uses it. Returns false when a second guard instance pinned it already;
 * its setter checks new values.
 */
function pin(event: object, key: string, get: () => unknown, set: (value: unknown) => void): boolean {
  const descriptor = Object.getOwnPropertyDescriptor(event, key);
  if (descriptor?.get && PINNED in descriptor.get) return false;
  if (descriptor?.configurable === false) {
    throw new Error(`secret-guard: another plugin locked the ${key}, so the guard cannot keep it checked.`);
  }
  Object.defineProperty(event, key, {
    enumerable: true,
    configurable: false,
    get: Object.assign(get, { [PINNED]: true }),
    set,
  });
  return true;
}

/** A structured copy of `value` with every object in it frozen. */
function frozenCopy(value: unknown): unknown {
  let copy: unknown;
  try {
    copy = structuredClone(value);
  } catch {
    throw new Error("secret-guard: a tool call carries arguments the guard cannot copy.");
  }
  const freeze = (item: unknown) => {
    if (typeof item !== "object" || item === null) return;
    Object.values(item).forEach(freeze);
    Object.freeze(item);
  };
  freeze(copy);
  return copy;
}

/**
 * Recheck the tool/input pair on assignment; freeze a copy of guarded inputs
 * so in-place mutations and changing getters cannot bypass the check.
 * Unguarded inputs stay mutable until a rename makes the call guarded.
 * See docs/design.md for hook ordering and the rejected executor wrapper.
 */
function pinToolCall(event: ToolBefore, check: (tool: string, input: unknown) => void): void {
  const verified = (tool: string, input: unknown) => {
    if (!guardsTool(tool)) return input;
    const copy = frozenCopy(input);
    check(tool, copy);
    return copy;
  };
  let tool = event.tool;
  let input = verified(tool, event.input);
  const pinned = pin(
    event,
    "tool",
    () => tool,
    (name) => {
      input = verified(String(name), input);
      tool = String(name);
    },
  );
  if (!pinned) return;
  pin(
    event,
    "input",
    () => input,
    (value) => {
      input = verified(tool, value);
    },
  );
}

/**
 * Checks `event.shell` and keeps it at the checked value, because a
 * `create.before` hook of a plugin loaded later could otherwise replace it.
 * Assigning a new shell checks that one too. `env` stays writable: V2 sets it
 * after the hooks.
 */
function pinShell(event: { shell?: unknown }, check: (shell: unknown) => void): void {
  let current = event.shell;
  check(current);
  pin(
    event,
    "shell",
    () => current,
    (shell) => {
      check(shell);
      current = shell;
    },
  );
}

/**
 * Registers the guard on OpenCode V2. The shell check runs on every shell the
 * host creates, because V2 resolves the configured shell afresh and falls back
 * to the platform shell when that path is not a file.
 */
export async function setupV2(
  ctx: V2Context,
  guardConfig: GuardConfig,
  moduleDirectory: string,
  reviewDependencies: Partial<ReviewDependencies> = {},
): Promise<ReviewCleanup | undefined> {
  const backend = selectBackend(guardConfig);
  const base = hostDirectory(ctx.location?.directory);

  if (guardConfig.mode === "files-only") {
    process.stderr.write(FILES_ONLY_WARNING);
  } else {
    await ctx.shell.hook("create.before", (event) =>
      pinShell(event, (shell) => validateShell(shell, moduleDirectory)),
    );
  }

  let reportGuard: GuardReporter | undefined;
  await ctx.tool.hook("execute.before", (event) =>
    pinToolCall(event, (tool, input) => {
      try {
        checkToolCall(tool, input, guardConfig, base);
      } catch (error) {
        if (error instanceof GuardRefusal) reportGuard?.(event, tool, error.reason);
        throw error;
      }
    }),
  );

  await ctx.tool.hook("execute.after", (event) => {
    const tool = String(event.tool ?? "").toLowerCase();
    if (tool !== "glob" && tool !== "grep") return;
    // Whatever `status` says, a result that is present gets filtered: a host
    // that renamed the success status must not switch the filter off. Only a
    // failed call with no result at all has nothing to filter.
    if (event.result === undefined && event.status !== "completed") return;
    if (base === undefined) {
      event.result = { content: NO_DIRECTORY };
      return;
    }
    try {
      const filtered = isRecord(event.result) ? filterSearchResult(tool, event.result, guardConfig, base) : null;
      event.result = filtered ?? { content: UNRECOGNISED };
    } catch (error) {
      // Withholding is the safe answer, but say why: a git or filesystem failure
      // would otherwise look like every search returning nothing useful.
      process.stderr.write(
        `secret-guard: could not check ${tool} results: ${error instanceof Error ? error.message : String(error)}\n`,
      );
      event.result = { content: UNCHECKED };
    }
  });

  // After the guard's own hooks, so the reviewer sees only calls the guard let
  // through, and its failures never reach the guard's startup path.
  const review = guardConfig.permissionReview;
  const cleanup =
    review.mode === "off"
      ? undefined
      : await setupPermissionReview(ctx, { ...review, mode: review.mode }, base, guardConfig, reviewDependencies,
          (report) => { reportGuard = report; });

  const cleanupRegistered = guardConfig.cleanupRoot ? await registerCleanup(ctx, guardConfig) : false;
  await registerGuidance(ctx, guardConfig, backend, cleanupRegistered);
  return cleanup;
}

function safeWindowsDrives(): string[] {
  try {
    return windowsDrives();
  } catch {
    return [];
  }
}

/**
 * Injects runtime-aware Secret Guard guidance into outgoing session context.
 * Best-effort: a host without `session.hook` or one that rejects registration
 * leaves the guard's enforcement hooks running unaffected.
 */
async function registerGuidance(
  ctx: V2Context,
  guardConfig: GuardConfig,
  backend: ReturnType<typeof selectBackend>,
  cleanupRegistered: boolean,
): Promise<void> {
  const hook = ctx.session?.hook?.bind(ctx.session);
  if (!hook) return;
  const text = buildAgentGuidance({
    config: guardConfig,
    backend,
    cleanupRegistered,
    wslDrives: backend?.name === "bubblewrap" ? safeWindowsDrives() : [],
  });
  try {
    await hook("context", (event) => {
      if (Array.isArray(event?.system)) {
        event.system.push({ type: "text", text });
      }
    });
  } catch (error) {
    process.stderr.write(
      `secret-guard: could not register agent guidance: ${error instanceof Error ? error.message : String(error)}\n`,
    );
  }
}

/**
 * Registers `cleanup_temp`. `ctx.permission.assert` requests `edit` for every
 * path the call would delete, so the session's permission rules decide: an
 * allow runs it without a prompt, and a deny or a rejection fails the call
 * before anything is deleted. A host without the API, or one that rejects the
 * registration, leaves the guard running without it. V2 logs a definition it
 * skips as invalid itself; that does not reach here.
 */
async function registerCleanup(ctx: V2Context, guardConfig: GuardConfig): Promise<boolean> {
  const permission = ctx.permission;
  const assert = permission?.assert?.bind(permission);
  const transform = ctx.tool.transform?.bind(ctx.tool);
  if (!assert || !transform) {
    process.stderr.write(
      `secret-guard: cleanup_temp needs OpenCode ${CLEANUP_MINIMUM_VERSION} or newer, where plugin tools can request permission.\n`,
    );
    return false;
  }
  const tool = createCleanupTool(guardConfig);
  try {
    await transform((editor) =>
      editor.add({
        name: "cleanup_temp",
        description: tool.description,
        input: CLEANUP_INPUT_SCHEMA,
        execute: async (input, context) => ({
          content: await tool.execute(input, {
            abort: context.signal,
            ask: ({ permission: action, patterns, always, metadata }) =>
              assert({
                sessionID: context.sessionID,
                agent: context.agent,
                source: { type: "tool", messageID: context.messageID, id: context.id },
                action,
                resources: patterns,
                save: always,
                metadata,
              }),
          }),
        }),
      }),
    );
    return true;
  } catch (error) {
    process.stderr.write(
      `secret-guard: could not register cleanup_temp: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    return false;
  }
}

/**
 * Refuses every shell and guarded tool call with `message`. The tools come
 * first, so a failure to register the shell hook cannot leave them unguarded.
 */
export async function setupRefusingV2(ctx: V2Context, message: string): Promise<void> {
  const refuse = () => {
    throw new Error(message);
  };
  await ctx.tool.hook("execute.before", (event) => pinToolCall(event, refuse));
  try {
    await ctx.shell.hook("create.before", refuse);
  } catch (error) {
    process.stderr.write(`secret-guard: could not refuse shells: ${error instanceof Error ? error.message : error}\n`);
  }
}
