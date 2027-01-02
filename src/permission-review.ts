/**
 * Optional, approval-only review of OpenCode V2 permission prompts.
 *
 * Only an incoming `ask` is reviewed, and the only change this module ever makes
 * is `ask` -> `allow` for that one evaluation: never `deny`, never a saved rule.
 * Code owns the decision (`review-decision.ts`); the judge (`review-judge.ts`)
 * returns a structured assessment and every failure, gap, or staleness leaves
 * the prompt in place. The deterministic guard runs in its own hooks and is not
 * consulted or relaxed here.
 */
import { createHash, randomUUID } from "node:crypto";
import * as path from "node:path";
import { GUARD_REVISION } from "./build-info.ts";
import type { GuardRefusal } from "./guard.ts";
import type { GuardConfig, PermissionReviewMode, PermissionReviewSettings } from "./policy.ts";
import { decidePermission, snapshotsMatch, UNVERIFIED_EFFECT, type Decision } from "./review-decision.ts";
import {
  buildEvidence,
  buildSnapshot,
  canonicalJson,
  credentialCheck,
  effectiveDirectory,
  extractActionEvidence,
  humanOnlyEffect,
  isHumanOnly,
  MAX_COMMAND_CHARS,
  MAX_RESOURCES,
  parseContext,
  refusalGate,
  toolInputDigest,
  withinToolInputBound,
  type ContextWarnings,
  type EvidenceInput,
  type EvidenceTag,
  type Gate,
  type LiveRefusals,
  type ParsedContext,
  type RefusedCall,
  type ReviewAction,
  type SkipDetail,
  type UserEntry,
} from "./review-evidence.ts";
import { gitDestinationFingerprint, gitEvidence, type GitEvidence } from "./review-git.ts";
import { createReviewHistory } from "./review-history.ts";
import {
  createJudgeBackend,
  Ineligible,
  PROMPT_VERSION,
  within,
  type JudgeAssessment,
  type JudgeRequest,
  type ReviewFetch,
  type ReviewUsage,
} from "./review-judge.ts";
import { fileReviewLog, formatLocalTimestamp, reviewLogPath, type ReviewLogWriter, type ReviewRecord } from "./review-log.ts";
import {
  commandHazardFor,
  formatPermissionMessage,
  MAX_CONCERN_CHARS,
  MAX_EFFECT_CHARS,
  MAX_QUESTION_CHARS,
  pushAlertFor,
  pushWarningFor,
  sanitizePromptText,
  type CommandHazard,
  type PushAlert,
  type PushWarning,
} from "./review-message.ts";
import { relatedTargets, scratchAvailable, targetDiagnostics, targetInventory, type TargetHost, type TargetMatches } from "./review-targets.ts";
import { inspectScratchRoot, inScratch, sameScratchRoot } from "./scratch-paths.ts";

export type { ReviewFetch } from "./review-judge.ts";
export type { SecretNames } from "./review-evidence.ts";

const MAX_CONCURRENT_REVIEWS = 4;
const PENDING_TTL_MS = 15 * 60_000;
const MAX_PENDING_CALLS = 512;
const MAX_UNSAFE_CALLS = 1_024;
const MAX_ASKED = 1_024;
const REPLIES = new Set(["once", "always", "reject"]);
const MAX_PAUSED_SESSIONS = 1_024;
const MAX_REFUSED_CALL_SESSIONS = 1_024;
const MAX_REFUSED_CALLS = 8;
const MAX_ANCESTRY = 4;
const FIT_ATTEMPTS = 4;

type MaybePromise = void | Promise<void>;

export interface PermissionEvaluation {
  readonly sessionID: string;
  readonly agent?: string;
  readonly action: string;
  readonly resources: ReadonlyArray<string>;
  readonly metadata?: Record<string, unknown>;
  readonly source?: { readonly type: string; readonly messageID: string; readonly id: string };
  effect: "allow" | "ask" | "deny";
  message?: string;
}

export interface ToolCallIdentity {
  readonly sessionID?: string;
  readonly agent?: string;
  readonly messageID?: string;
  readonly id?: string;
}

export interface ToolCallBefore extends ToolCallIdentity {
  tool: string;
  input: unknown;
}

export interface PushSendEvent {
  readonly id: string;
  readonly type: "turn" | "form" | "permission" | "plugin";
  readonly sessionID: string;
  readonly directory: string;
  readonly time: number;
  attention: boolean;
  data: Record<string, unknown>;
  title: string;
  body: string;
  skip: boolean;
}

export interface ReviewContext {
  readonly location?: TargetHost["location"];
  readonly reference?: TargetHost["reference"];
  readonly worktree?: TargetHost["worktree"];
  readonly tool: {
    hook(name: "execute.before", callback: (event: ToolCallBefore) => MaybePromise): Promise<unknown>;
    hook(
      name: "execute.after",
      callback: (event: ToolCallIdentity & { tool: string; status?: string; error?: unknown }) => MaybePromise,
    ): Promise<unknown>;
  };
  readonly permission?: {
    hook(name: "evaluate", callback: (event: PermissionEvaluation) => MaybePromise): Promise<unknown>;
  };
  readonly session?: {
    get(input: { sessionID: string }): Promise<unknown>;
    context(input: { sessionID: string }): Promise<unknown>;
  };
  readonly event?: {
    subscribe(input: { signal: AbortSignal }): AsyncIterable<unknown> | Promise<AsyncIterable<unknown>>;
  };
  readonly generate?: {
    text?(input: unknown): Promise<unknown>;
  };
  readonly experimental?: {
    readonly generate?: {
      text?(input: unknown): Promise<unknown>;
    };
    readonly push?: {
      hook?(name: "send", callback: (event: PushSendEvent) => MaybePromise): Promise<unknown>;
    };
  };
  readonly app?: { readonly version?: unknown };
}

export type ReviewCleanup = () => void;
export type GuardReporter = (call: ToolCallIdentity, tool: string, reason: GuardRefusal["reason"]) => void;
type RefusalReason = GuardRefusal["reason"] | "reason-present" | "ambiguous" | "expired" | "review-attempted" |
  "tracked" | "unfingerprinted";

export interface ReviewDependencies {
  fetch: ReviewFetch;
  now: () => number;
  log: (line: string) => void;
  record: ReviewLogWriter;
  logPath: string;
}

const defaultDependencies = (): ReviewDependencies => {
  const logPath = reviewLogPath();
  return {
    fetch: (globalThis as unknown as { fetch: ReviewFetch }).fetch,
    now: Date.now,
    log: (line) => process.stderr.write(`secret-guard: permission review: ${line}\n`),
    record: fileReviewLog(logPath),
    logPath,
  };
};

const safeID = (value: unknown) => (typeof value === "string" && /^[A-Za-z0-9_.:-]{1,80}$/.test(value) ? value : null);
const safeAction = (value: unknown) => (typeof value === "string" && /^[A-Za-z0-9_.-]{1,40}$/.test(value) ? value : "other");
const knownAgents = new Set(["build", "plan", "explore", "general"]);
function agentFields(value: unknown): ReviewRecord {
  if (typeof value !== "string" || !value) return { agent: "unknown" };
  if (knownAgents.has(value)) return { agent: value };
  if (value.length > 256) return { agent: "other" };
  return { agent: "other", agentID: createHash("sha256").update(value).digest("hex").slice(0, 12) };
}
const safeVersion = (value: unknown) => (typeof value === "string" && /^[A-Za-z0-9._+-]{1,40}$/.test(value) ? value : null);
const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const inside = (root: string, target: string) => {
  const relative = path.relative(root, target);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
};

const MAX_SHELL_INPUT_BYTES = MAX_COMMAND_CHARS + 4_096;

function inputFingerprint(input: unknown): string | undefined {
  if (!isRecord(input) || !withinToolInputBound(input, MAX_SHELL_INPUT_BYTES)) return undefined;
  try {
    return createHash("sha256").update(canonicalJson(input)).digest("hex");
  } catch {
    return undefined;
  }
}

/**
 * A first-come slot queue. Resolves true when the review had to wait. A
 * review whose signal aborts while it waits leaves the queue as `busy`.
 */
export function createSlots(limit: number) {
  let running = 0;
  const waiting: Array<() => void> = [];
  return {
    acquire(signal: AbortSignal): Promise<boolean> {
      if (signal.aborted) return Promise.reject(new Ineligible("busy"));
      if (running < limit) {
        running++;
        return Promise.resolve(false);
      }
      return new Promise<boolean>((resolve, reject) => {
        const grant = () => {
          signal.removeEventListener("abort", abort);
          resolve(true);
        };
        const abort = () => {
          const index = waiting.indexOf(grant);
          if (index >= 0) waiting.splice(index, 1);
          reject(new Ineligible("busy"));
        };
        waiting.push(grant);
        signal.addEventListener("abort", abort, { once: true });
      });
    },
    release() {
      const next = waiting.shift();
      if (next) next();
      else running--;
    },
  };
}

interface PendingCall {
  event: ToolCallBefore;
  seen: number;
  externalResources?: string[] | null;
  attempted?: Set<ReviewAction>;
}

const pendingKey = (sessionID: unknown, messageID: unknown, id: unknown) =>
  typeof sessionID === "string" && typeof messageID === "string" && typeof id === "string"
    ? JSON.stringify([sessionID, messageID, id])
    : undefined;

function snapshotText(event: ToolCallBefore): string {
  if (typeof event.tool !== "string") throw new Ineligible("call-shape");
  try {
    return JSON.stringify([event.tool, event.input]);
  } catch {
    throw new Ineligible("call-unserialisable");
  }
}

function snapshot(event: ToolCallBefore): { tool: string; input: unknown; text: string } {
  const tool = event.tool;
  const input = event.input;
  if (typeof tool !== "string") throw new Ineligible("call-shape");
  const isShell = tool.toLowerCase() === "shell";
  if (input !== undefined && !withinToolInputBound(input, isShell ? MAX_SHELL_INPUT_BYTES : undefined)) {
    if (isShell && isRecord(input) && typeof input.command === "string" && input.command.length > MAX_COMMAND_CHARS) {
      throw new Ineligible("command-oversize");
    }
    throw new Ineligible("input-oversize");
  }
  const text = snapshotText(event);
  return { tool, input: JSON.parse(text)[1], text };
}

interface SessionChain {
  readonly identity: string;
  readonly depth: number;
  readonly rootID?: string;
  readonly forked: boolean;
}

async function resolveSession(
  sessions: NonNullable<ReviewContext["session"]>,
  sessionID: string,
  location: string,
  signal: AbortSignal,
): Promise<SessionChain> {
  const session = await within(sessions.get({ sessionID }), signal);
  if (!isRecord(session) || session.id !== sessionID) throw new Ineligible("session-unknown");
  if (!isRecord(session.location) || session.location.directory !== location) throw new Ineligible("session-location");
  if (session.subpath !== undefined && session.subpath !== null && session.subpath !== "") {
    throw new Ineligible("session-subpath");
  }
  const forked = session.fork !== undefined && session.fork !== null;
  const place = [session.location.directory, session.location.workspaceID ?? null];
  const chain = [sessionID];
  let current: Record<string, unknown> = session;
  while (current.parentID !== undefined && current.parentID !== null) {
    const parentID = current.parentID;
    if (typeof parentID !== "string" || chain.includes(parentID) || chain.length > MAX_ANCESTRY) {
      throw new Ineligible("session-ancestry");
    }
    const parent = await within(sessions.get({ sessionID: parentID }), signal).catch((error) => {
      throw error instanceof Ineligible ? error : new Ineligible("session-ancestry");
    });
    if (!isRecord(parent) || parent.id !== parentID) throw new Ineligible("session-ancestry");
    chain.push(parentID);
    current = parent;
  }
  return {
    identity: JSON.stringify([...place, chain]),
    depth: chain.length - 1,
    ...(chain.length > 1 ? { rootID: chain.at(-1)! } : {}),
    forked,
  };
}

const INVALIDATING_EVENTS = new Set([
  "session.execution.interrupted",
  "session.deleted",
  "session.moved",
  "session.inbox.enqueued",
  "session.inbox.delivered",
  "session.inbox.cancelled",
  "session.inbox.delivery.changed",
  "session.revert.staged",
  "session.revert.committed",
  "session.revert.cleared",
]);

type ChangeCategory = "user" | "refusal" | "attachment" | "skill" | "compaction" | "session" | "unknown";

interface ActiveReview {
  readonly sessionID: string;
  readonly info: ReviewInfo;
  rootSessionID?: string;
  readonly controller: AbortController;
  cancelled?: string;
}

interface ReviewInfo {
  eligible: boolean;
  sessionDepth?: number;
  targets?: ReturnType<typeof targetDiagnostics> | { cwdKind: "project" | "external-unchecked" };
  pushWarning?: PushWarning;
  commandHazard?: CommandHazard;
  changes?: ChangeCategory[];
  retried?: boolean;
  related?: boolean;
  cancelledBy?: string;
  skipDetail?: SkipDetail;
  priorRefusal?: Record<string, string | number | boolean | null>;
  tags?: Set<EvidenceTag>;
  usage?: ReviewUsage;
  queuedMs?: number;
  requestCount?: number;
  requestBytes?: number;
  requestMaxBytes?: number;
}

interface ReviewWindow {
  target: ParsedContext;
  root?: ParsedContext;
  previousUsers: UserEntry[];
  policyDenial: boolean;
}

interface ReviewResult {
  readonly decision: Decision;
  readonly assessment?: JudgeAssessment;
  readonly unavailableReason?: string;
  readonly targetChanged?: boolean;
  readonly contextWarnings?: ContextWarnings;
}

function changedEvidence(before: ReviewWindow, after: ReviewWindow): ChangeCategory[] {
  const groups = ({ target, root, previousUsers }: ReviewWindow) => {
    const contexts = root ? [target, root] : [target];
    return {
      user: contexts.map((context) =>
        [...(context === (root ?? target) ? previousUsers : []), ...context.users].map(({ id, text, at }) => [id, text, at]),
      ),
      refusal: contexts.map(({ refusals, users }) => {
        let position = 0;
        return refusals.map(({ index, ...refusal }) => {
          while (position < users.length && users[position]!.index < index) position++;
          return [users.length - position, refusal];
        });
      }),
      attachment: contexts.map((context) => context.attachments.map(({ index: _, ...attachment }) => attachment)),
      skill: contexts.map((context) => [context.skills, context.ids.filter((id) => Array.isArray(id) && id[0] === "skill")]),
      compaction: contexts.map((context) => context.compactions),
      session: contexts.map((context) => context.ids.filter((id) => Array.isArray(id) && id[0] === "restart")),
    };
  };
  const first = groups(before);
  const next = groups(after);
  const changed = (Object.keys(first) as (keyof typeof first)[]).filter(
    (key) => JSON.stringify(first[key]) !== JSON.stringify(next[key]),
  );
  return changed.length ? changed : ["unknown"];
}

function retainsSkills(before: ParsedContext, after: ParsedContext): boolean {
  const key = ({ name, text }: ParsedContext["skills"][number]) => JSON.stringify([name, text]);
  const available = new Set(after.skills.map(key));
  return before.skills.every((skill) => available.has(key(skill)));
}

const DEFER_MISSING: Decision = { outcome: "defer", reason: "evidence-missing", effect: UNVERIFIED_EFFECT };

export async function setupPermissionReview(
  ctx: ReviewContext,
  settings: PermissionReviewSettings & { mode: Exclude<PermissionReviewMode, "off"> },
  location: string | undefined,
  secrets: GuardConfig,
  overrides: Partial<ReviewDependencies> = {},
  registerGuardReporter?: (report: GuardReporter) => void,
): Promise<ReviewCleanup | undefined> {
  const dependencies = { ...defaultDependencies(), ...overrides };
  const { mode } = settings;
  const say = (line: string) => {
    try {
      dependencies.log(line);
    } catch {
      // A failing log must not turn a review into a host error.
    }
  };

  let logWritable = true;
  let logFailureReported = false;
  const record = (fields: ReviewRecord) => {
    try {
      dependencies.record({ time: formatLocalTimestamp(dependencies.now()), pid: process.pid, mode, ...fields });
      logWritable = true;
    } catch {
      logWritable = false;
      if (logFailureReported) return;
      logFailureReported = true;
      say(`review log unavailable at ${dependencies.logPath}; check permissions and disk space. Decisions are not affected.`);
    }
  };

  const locationID =
    location !== undefined
      ? createHash("sha256").update(path.resolve(location)).digest("hex").slice(0, 12)
      : null;
  const projectID = safeID(ctx.location?.project?.id);
  const workspaceID = safeID(ctx.location?.workspaceID);

  const unavailable = (line: string) => {
    record({
      event: "unavailable",
      ...(locationID ? { locationID } : {}),
      notice: line,
    });
    say(line);
  };

  const { permission, session: sessions, event: events } = ctx;
  if (!permission || !sessions || !events || location === undefined) {
    unavailable("unavailable: this OpenCode does not provide the permission, session and event APIs it needs; prompts are unchanged.");
    return undefined;
  }

  const generate = ctx.experimental?.generate?.text
    ? ctx.experimental.generate
    : ctx.generate?.text
      ? ctx.generate
      : undefined;
  const backend = createJudgeBackend(settings, {
    fetch: dependencies.fetch,
    text: generate?.text ? (input) => generate.text!(input) : undefined,
  });
  const { deadlineMs } = backend;
  const credentials = credentialCheck(secrets);
  const history = createReviewHistory(sessions, location, credentials);

  const inspectScratch = () => {
    try {
      return secrets.cleanupRoot ? inspectScratchRoot(secrets.cleanupRoot) : undefined;
    } catch {
      return undefined;
    }
  };
  const scratchPin = inspectScratch();
  const currentScratch = () => {
    if (!scratchPin) return undefined;
    const current = inspectScratch();
    return current && sameScratchRoot(current, scratchPin) ? current : undefined;
  };

  const pending = new Map<string, PendingCall>();
  const policyDenials = new Map<string, { permission: string; digest: string }>();
  const reviews = new Set<ActiveReview>();
  const slots = createSlots(MAX_CONCURRENT_REVIEWS);

  // Both states block reuse. Only a collision makes the original reply ambiguous.
  const unsafe = new Map<string, "retired" | "collision">();
  const isUnsafe = (key: string) => unsafe.size >= MAX_UNSAFE_CALLS || unsafe.has(key);
  const retire = (key: string) => {
    if (pending.delete(key) && !isUnsafe(key)) unsafe.set(key, "retired");
  };

  const asked = new Map<
    string,
    { sessionID: string; messageID?: string; callID?: string; action?: string; resources?: string[] }
  >();
  const evaluated = new Map<string, number>();
  const evaluatedKey = (
    sessionID: string,
    action: string | undefined,
    messageID: string | undefined,
    callID: string | undefined,
  ) => JSON.stringify([sessionID, action ?? null, messageID ?? null, callID ?? null]);
  const trackEvaluated = (key: string) => {
    const count = (evaluated.get(key) ?? 0) + 1;
    evaluated.delete(key);
    evaluated.set(key, count);
    if (evaluated.size > MAX_ASKED) evaluated.delete(evaluated.keys().next().value!);
  };
  const takeEvaluated = (key: string): boolean => {
    const count = evaluated.get(key);
    if (!count) return false;
    if (count === 1) evaluated.delete(key);
    else evaluated.set(key, count - 1);
    return true;
  };
  const pushAlerts = new Map<string, PushAlert>();
  const recordPushAlert = (key: string, alert: PushAlert | undefined) => {
    if (!alert) return;
    pushAlerts.delete(key);
    pushAlerts.set(key, alert);
    if (pushAlerts.size > MAX_ASKED) pushAlerts.delete(pushAlerts.keys().next().value!);
  };
  const shellCommandOf = (entry: PendingCall | undefined): string | undefined => {
    if (!entry || entry.event.tool.toLowerCase() !== "shell") return undefined;
    const input = entry.event.input;
    return isRecord(input) && typeof input.command === "string" ? input.command : undefined;
  };
  const pauses = new Map<string, number>();
  let overflowSince: number | undefined;
  let everySession = false;
  const refusedCalls = new Map<string, RefusedCall[]>();
  const liveFor = (sessionID: string): LiveRefusals => {
    const since = pauses.get(sessionID) ?? overflowSince;
    return { ...(since === undefined ? {} : { pausedSince: since }), everySession, calls: refusedCalls.get(sessionID) ?? [] };
  };
  const pause = (sessionID: string | undefined, call: RefusedCall | undefined, at: number) => {
    if (sessionID === undefined) {
      everySession = true;
      return;
    }
    if (pauses.has(sessionID) || pauses.size < MAX_PAUSED_SESSIONS) {
      pauses.delete(sessionID);
      pauses.set(sessionID, at);
    } else {
      overflowSince = at;
    }
    if (!call) return;
    const calls = [...(refusedCalls.get(sessionID) ?? []), call].slice(-MAX_REFUSED_CALLS);
    refusedCalls.delete(sessionID);
    refusedCalls.set(sessionID, calls);
    if (refusedCalls.size > MAX_REFUSED_CALL_SESSIONS) refusedCalls.delete(refusedCalls.keys().next().value!);
  };
  const lift = (sessionID: string, since: number | undefined) => {
    if (since !== undefined && pauses.get(sessionID) === since) pauses.delete(sessionID);
  };

  const subscription = new AbortController();
  let live = false;

  const refusal = (
    source: "opencode-policy" | "secret-guard-policy" | "user" | "unknown",
    stage: "permission-evaluate" | "tool-before" | "tool-after" | "permission-reply",
    call: ToolCallIdentity, action: unknown, reason?: RefusalReason,
  ) => {
    if (!live) return;
    record({
      event: "refusal", source, stage, locationID,
      attribution: source === "unknown" ? "unknown" : "direct",
      action: safeAction(action), ...agentFields(call.agent),
      sessionID: safeID(call.sessionID), messageID: safeID(call.messageID), callID: safeID(call.id),
      ...(reason ? { reason } : {}),
    });
  };

  const cancelSession = (sessionID: string | undefined, reason: string, event?: string) => {
    for (const active of reviews) {
      if (sessionID !== undefined && active.sessionID !== sessionID && active.rootSessionID !== sessionID) continue;
      active.cancelled = reason;
      if (event) active.info.cancelledBy = event;
      active.controller.abort(reason);
    }
    for (const [key, entry] of pending) {
      if (sessionID === undefined || entry.event.sessionID === sessionID) retire(key);
    }
  };

  const clearSessionState = (sessionID: string) => {
    refusedCalls.delete(sessionID);
    pauses.delete(sessionID);
    for (const [requestID, req] of asked) {
      if (req.sessionID === sessionID) asked.delete(requestID);
    }
    const prefix = `${JSON.stringify(sessionID)},`;
    for (const key of evaluated.keys()) {
      if (key.startsWith(`[${prefix}`)) evaluated.delete(key);
    }
    for (const key of pushAlerts.keys()) {
      if (key.startsWith(`[${prefix}`)) pushAlerts.delete(key);
    }
    for (const key of policyDenials.keys()) {
      if (key.startsWith(`[${prefix}`)) policyDenials.delete(key);
    }
  };

  const stop = (reason: string) => {
    live = false;
    history.dispose();
    subscription.abort();
    cancelSession(undefined, reason);
    refusedCalls.clear();
    pauses.clear();
    asked.clear();
    evaluated.clear();
    pushAlerts.clear();
    policyDenials.clear();
    unsafe.clear();
  };

  const expired = (entry: PendingCall) => entry.seen < dependencies.now() - PENDING_TTL_MS;
  const expire = () => {
    for (const [key, entry] of pending) {
      if (expired(entry) || pending.size > MAX_PENDING_CALLS) retire(key);
    }
  };

  const review = async (
    evaluation: PermissionEvaluation,
    started: number,
    info: ReviewInfo,
    onRequest: () => void,
  ): Promise<ReviewResult> => {
    if (!live) return { decision: DEFER_MISSING, unavailableReason: "events-unavailable" };
    const source = evaluation.source;
    if (!source || source.type !== "tool") return { decision: DEFER_MISSING, unavailableReason: "no-tool-source" };
    const callKey = pendingKey(evaluation.sessionID, source.messageID, source.id);
    const call = callKey === undefined ? undefined : pending.get(callKey);
    if (!call) return { decision: DEFER_MISSING, unavailableReason: "call-unknown" };
    if (expired(call)) {
      retire(callKey!);
      return { decision: DEFER_MISSING, unavailableReason: "call-unknown" };
    }
    if (evaluation.agent !== undefined && call.event.agent !== undefined && evaluation.agent !== call.event.agent) {
      return { decision: DEFER_MISSING, unavailableReason: "agent-mismatch" };
    }
    if (call.attempted?.has(evaluation.action)) return { decision: DEFER_MISSING, unavailableReason: "repeat" };
    call.attempted ??= new Set<ReviewAction>();
    call.attempted.add(evaluation.action);
    if (isUnsafe(callKey!)) return { decision: DEFER_MISSING, unavailableReason: "call-ambiguous" };

    const active: ActiveReview = { sessionID: evaluation.sessionID, controller: new AbortController(), info };
    reviews.add(active);
    const signal = active.controller.signal;
    const timer = setTimeout(() => active.controller.abort("deadline"), deadlineMs);
    const sessionID = evaluation.sessionID;
    let holding = false;
    let contextWarnings: ContextWarnings | undefined;

    try {
      const before = snapshot(call.event);
      info.commandHazard = commandHazardFor(shellCommandOf(call));
      const { action, redacted } = extractActionEvidence({
        action: evaluation.action,
        resources: evaluation.resources,
        tool: before.tool,
        toolInput: before.input,
        location,
        credentials,
      });

      const shellInput = action.kind === "shell" ? (before.input as { command: string; workdir?: string }) : undefined;
      const cwd = shellInput ? effectiveDirectory(location, shellInput.workdir) : location;
      const externalCwd = shellInput ? !inside(location, cwd) : false;
      if (shellInput) info.targets = { cwdKind: externalCwd ? "external-unchecked" : "project" };

      const queuedAt = dependencies.now();
      let waited = !signal.aborted;
      try {
        waited = await slots.acquire(signal);
      } finally {
        if (waited) info.queuedMs = dependencies.now() - queuedAt;
      }
      holding = true;
      info.eligible = true;

      type Settled<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: unknown };
      const settle = <T>(promise: Promise<T>): Promise<Settled<T>> =>
        promise.then(
          (value) => ({ ok: true as const, value }),
          (error: unknown) => ({ ok: false as const, error }),
        );
      const unwrap = async <T>(promise: Promise<Settled<T>>): Promise<T> => {
        const outcome = await promise;
        if (!outcome.ok) throw outcome.error;
        return outcome.value;
      };

      const probeGit = () =>
        action.kind === "shell" && shellInput && secrets.tools && !redacted
          ? gitEvidence({ command: shellInput.command, cwd, git: secrets.tools.git, credentials, signal })
          : Promise.resolve(undefined);

      const external = call.externalResources;
      const resourcesJson = JSON.stringify(evaluation.resources);
      const directories = (external ?? []).map((item) => (item.endsWith("/*") ? item.slice(0, -2) : item));
      if (externalCwd) directories.push(cwd);
      const dotdotCwd = externalCwd && Boolean(shellInput?.workdir?.split(path.sep).includes(".."));
      const externalTargets = (scratch: typeof scratchPin) =>
        directories.filter((dir) => (dotdotCwd && dir === cwd) || !inScratch(scratch, dir));

      // Overlap independent pre-inference RPCs and I/O while preserving exact
      // error and short-circuit precedence by settling eager work until needed.
      const eagerChain = settle(resolveSession(sessions, sessionID, location, signal));
      const eagerGit = settle(action.kind === "shell" ? probeGit() : Promise.resolve(undefined));
      const eagerTargetContext = settle(within(sessions.context({ sessionID }), signal));
      const eagerChannel = settle(backend.prepare(signal));
      const initialScratch = currentScratch();
      const eagerInventory =
        initialScratch !== undefined || directories.length > 0 ? settle(targetInventory(ctx, signal)) : undefined;

      const chain = await unwrap(eagerChain);
      info.sessionDepth = chain.depth;
      if (chain.rootID !== undefined) active.rootSessionID = chain.rootID;

      const parseWindow = (target: unknown, root: unknown): ReviewWindow => {
        let policyDenial = false;
        const parse = (id: string, context: unknown) => {
          const parsed = parseContext(context);
          const refusals = parsed.refusals.filter((refusal) => {
            if (refusal.kind !== "rejected" || typeof refusal.message !== "string") return true;
            const key = pendingKey(id, refusal.messageID, refusal.callID);
            const denied = key && !isUnsafe(key) ? policyDenials.get(key) : undefined;
            if (!denied || refusal.message !== `Permission denied: ${denied.permission}`) return true;
            return denied.digest !== inputFingerprint(refusal.input);
          });
          if (refusals.length !== parsed.refusals.length) policyDenial = true;
          return { ...parsed, refusals };
        };
        const parsed = parse(sessionID, target);
        const parent = chain.rootID === undefined ? undefined : parse(chain.rootID, root);
        const previousUsers = history.prior(chain.rootID ?? sessionID, parent ?? parsed);
        return { target: parsed, root: parent, previousUsers, policyDenial };
      };

      const read = async (): Promise<ReviewWindow> => {
        const [target, root] = await Promise.all([
          within(sessions.context({ sessionID }), signal),
          chain.rootID === undefined ? undefined : within(sessions.context({ sessionID: chain.rootID }), signal),
        ]);
        return parseWindow(target, root);
      };

      const gateFor = (contexts: ReviewWindow) =>
        refusalGate({
          ...contexts,
          live: liveFor(sessionID),
          ...(chain.rootID === undefined ? {} : { rootLive: liveFor(chain.rootID) }),
          action,
          location,
          credentials,
        });

      const recordPrior = (gate: Gate) => {
        if (gate.skip) info.skipDetail = gate.skip.detail;
        const cause = gate.cause;
        const id = cause?.inRoot ? chain.rootID : sessionID;
        const key = pendingKey(id, cause?.messageID, cause?.callID);
        const ambiguous = key && unsafe.get(key) === "collision";
        const knownUser = cause?.kind === "declined" || cause?.origin === "live" || (key && id && !ambiguous && liveFor(id).calls.some((call) =>
          call.messageID === cause?.messageID && call.callID === cause?.callID));
        const source = cause?.kind === "interrupted" ? "interruption" : knownUser ? "user" : "unknown";
        info.priorRefusal = {
          source, attribution: source === "unknown" ? "unknown" : "correlated",
          origin: cause?.origin ?? "unknown", kind: cause?.kind ?? gate.skip?.detail.refusal ?? "unknown",
          trigger: gate.skip?.reason ?? "same-action",
          sameAsPending: gate.skip ? cause?.sameAsPending ?? null : true,
          sameSession: cause ? id === sessionID : null,
          sessionID: cause ? safeID(id) : null, messageID: safeID(cause?.messageID), callID: safeID(cause?.callID),
          ageMs: cause?.at !== undefined ? Math.max(0, started - cause.at) : null,
          ...(cause?.kind === "rejected" ? { policyDenialCorrelation:
            !key ? "unbound" : ambiguous ? "ambiguous" : policyDenials.has(key) ? "mismatch" : "missing" } : {}),
        };
      };

      const eagerRootContext =
        chain.rootID === undefined
          ? Promise.resolve({ ok: true as const, value: undefined })
          : settle(within(sessions.context({ sessionID: chain.rootID }), signal));
      const [gitSettled, targetSettled, rootSettled] = await Promise.all([
        eagerGit,
        eagerTargetContext,
        eagerRootContext,
      ]);
      if (gitSettled.ok) info.pushWarning = pushWarningFor(gitSettled.value);
      const initialGit = await unwrap(Promise.resolve(gitSettled));
      const initialTargetContext = await unwrap(Promise.resolve(targetSettled));
      const initialRootContext = await unwrap(Promise.resolve(rootSettled));

      let contexts = parseWindow(initialTargetContext, initialRootContext);
      const pausedSince = liveFor(sessionID).pausedSince;
      let gate = gateFor(contexts);
      if (gate.skip || gate.prior.some((item) => item.same_as_pending)) {
        recordPrior(gate);
        return {
          decision: decidePermission({
            nativeEffect: "ask",
            humanOnly: false,
            priorRefusal: true,
            effect: UNVERIFIED_EFFECT,
          }),
        };
      }
      if (gate.lifted) lift(sessionID, pausedSince);

      const collect = async (
        window: ReviewWindow,
        initial?: { git: GitEvidence | undefined; inventory: typeof eagerInventory },
      ) => {
        const cachedInventory = initial?.inventory;
        const current = currentScratch();
        const inventory = current
          ? cachedInventory
            ? await unwrap(cachedInventory)
            : await targetInventory(ctx, signal)
          : undefined;
        const authority = window.root ?? window.target;
        const users = [...window.previousUsers, ...authority.users].map((user) => user.text);
        const scratch =
          current && inventory && scratchAvailable(current.root, location, directories, users, inventory) ? current : undefined;
        const targets = externalTargets(scratch);
        const outsideProject = external === null || targets.length > 0;
        const resolveRelated = outsideProject && external !== null && !redacted;
        const known = inventory ?? (resolveRelated && cachedInventory ? await unwrap(cachedInventory) : undefined);
        const matches: TargetMatches | undefined = initial ? new Map() : undefined;
        const [related, git] = await Promise.all([
          resolveRelated
            ? relatedTargets(ctx, targets, users, credentials, signal, known, matches)
            : undefined,
          initial ? initial.git : probeGit(),
        ]);
        const allRelated = !dotdotCwd && (related?.allRelated ?? false);
        // Keep initial observations out of the judge payload and the freshness comparison.
        if (matches) {
          info.targets = targetDiagnostics({
            cwd: shellInput ? cwd : undefined, externalCwd, dotdotCwd, directories, targets, matches, allRelated,
            unknownResources: external === null, inventory: known,
            hasWorktreeAPI: Boolean(ctx.worktree && ctx.location?.project?.id),
            scratch: !secrets.cleanupRoot ? "disabled" : !current ? "unavailable" : scratch ? "available" : "excluded",
          });
        }
        const relatedTargetsList = allRelated
          ? related?.targets
          : related?.targets.filter((target) => target.source === "reference");
        return {
          outsideProject,
          scratchDirectory: scratch?.root,
          ...(relatedTargetsList?.length ? { related_targets: relatedTargetsList } : {}),
          allRelated,
          ...(git ? { git } : {}),
        };
      };

      const facts = await collect(contexts, { git: initialGit, inventory: eagerInventory });
      if (facts.scratchDirectory && !credentials.any(facts.scratchDirectory)) action.scratch_directory = facts.scratchDirectory;
      if (facts.related_targets) action.related_targets = facts.related_targets;
      if (action.kind === "shell" && facts.git) action.git = facts.git;
      if (facts.allRelated) info.related = true;

      const channel = await unwrap(eagerChannel);
      const build = (parsed: ReviewWindow, ready: EvidenceInput["gate"], budget: number) =>
        buildEvidence({
          action,
          ...parsed,
          gate: ready,
          warnings: { outside_project: facts.outsideProject, forked: chain.forked, credential_removed: redacted },
          budget,
          credentials,
        });
      const makeSnapshot = (
        sessionIdentity: string,
        currentFacts: Awaited<ReturnType<typeof collect>>,
        instructionsIdentity: string,
      ) =>
        buildSnapshot({
          actionText: before.text,
          permissionAction: evaluation.action,
          resources: evaluation.resources,
          sessionIdentity,
          outsideProject: currentFacts.outsideProject,
          scratchDirectory: currentFacts.scratchDirectory,
          relatedTargets: currentFacts.related_targets,
          git: currentFacts.git,
          instructionsIdentity,
        });

      for (;;) {
        let budget = backend.maxRequestBytes - backend.requestBytes({ state: {} });
        let evidence = build(contexts, gate, budget);
        let requestSize = backend.requestBytes({ state: evidence.state });
        let prevRequestSize = requestSize;
        let step = 0;
        for (
          let attempt = 1;
          attempt < FIT_ATTEMPTS && !evidence.incompleteHistory && requestSize > backend.maxRequestBytes;
          attempt++
        ) {
          const over = requestSize - backend.maxRequestBytes + 1_024;
          step = attempt > 1 && requestSize >= prevRequestSize ? Math.max(over, step * 2) : over;
          prevRequestSize = requestSize;
          const stateBytes = Buffer.byteLength(JSON.stringify(evidence.state));
          budget = Math.min(budget, stateBytes) - step;
          evidence = build(contexts, gate, budget);
          requestSize = backend.requestBytes({ state: evidence.state });
        }
        contextWarnings = evidence.state.context_warnings;
        info.tags = evidence.tags;
        if (contexts.policyDenial) evidence.tags.add("policy-denial");
        if (evidence.incompleteHistory) {
          return {
            decision: decidePermission({
              nativeEffect: "ask",
              humanOnly: false,
              priorRefusal: false,
              userRestricted: false,
              promptInjection: false,
              outsideUnresolved: false,
              evidence: "unclear",
              effect: UNVERIFIED_EFFECT,
              risk: "unknown",
              scope: "unknown",
              authorization: { level: "none" },
            }),
            contextWarnings,
          };
        }
        if (requestSize > backend.maxRequestBytes) throw new Ineligible("request-oversize");
        const request: JudgeRequest = { state: evidence.state };
        if (signal.aborted) throw new Ineligible("deadline");

        const assessedSnapshot = makeSnapshot(chain.identity, facts, evidence.identity);
        info.requestCount = (info.requestCount ?? 0) + 1;
        info.requestBytes = (info.requestBytes ?? 0) + requestSize;
        info.requestMaxBytes = Math.max(info.requestMaxBytes ?? 0, requestSize);

        const judgment = await channel.assess(request, { signal, onRequest });
        if (judgment.usage) {
          const usage = { ...info.usage };
          for (const key of ["inputTokens", "outputTokens"] as const) {
            if (judgment.usage[key] !== undefined) usage[key] = (usage[key] ?? 0) + judgment.usage[key];
          }
          info.usage = usage;
        }

        const { assessment } = judgment;
        const sanitizedEffect = sanitizePromptText(assessment.effect, MAX_EFFECT_CHARS, credentials);
        const sanitizedConcern = sanitizePromptText(assessment.concern, MAX_CONCERN_CHARS, credentials);
        const sanitizedQuestion = sanitizePromptText(assessment.question, MAX_QUESTION_CHARS, credentials);

        const staleResult = (targetChanged = false): ReviewResult => ({
          decision: decidePermission({
            nativeEffect: "ask",
            humanOnly: false,
            priorRefusal: false,
            userRestricted: false,
            promptInjection: false,
            outsideUnresolved: false,
            evidence: "stale",
            effect: UNVERIFIED_EFFECT,
            risk: assessment.risk,
            scope: assessment.scope,
            authorization: assessment.authorization,
          }),
          assessment,
          targetChanged,
          contextWarnings,
        });

        const checkSync = (): { stale: boolean; targetChanged: boolean } => {
          const syncTargetChanged =
            external !== call.externalResources || resourcesJson !== JSON.stringify(evaluation.resources);
          const stale =
            signal.aborted ||
            pending.get(callKey!) !== call ||
            isUnsafe(callKey!) ||
            syncTargetChanged ||
            snapshotText(call.event) !== before.text;
          return { stale, targetChanged: syncTargetChanged };
        };

        const preSync = checkSync();
        if (preSync.stale) return staleResult(preSync.targetChanged);

        const needsFreshFacts = Boolean(facts.outsideProject || facts.git || facts.scratchDirectory);
        const freshChainEager = settle(resolveSession(sessions, sessionID, location, signal));
        const freshFactsEager = needsFreshFacts
          ? settle(collect(contexts))
          : Promise.resolve({ ok: true as const, value: facts });

        const freshChain = await unwrap(freshChainEager);
        if (freshChain.identity !== chain.identity) return staleResult(false);

        const freshFacts = await unwrap(freshFactsEager);
        const scratchLost = !facts.outsideProject && directories.length > 0 && externalTargets(currentScratch()).length > 0;
        const targetChanged =
          JSON.stringify(freshFacts) !== JSON.stringify(facts) ||
          Boolean(
            facts.git &&
              freshFacts.git &&
              gitDestinationFingerprint(facts.git) !== gitDestinationFingerprint(freshFacts.git),
          ) ||
          scratchLost;
        if (targetChanged) return staleResult(true);

        const fresh = await read();
        const freshGate = gateFor(fresh);

        if (freshGate.skip || freshGate.prior.some((item) => item.same_as_pending)) {
          recordPrior(freshGate);
          return {
            decision: decidePermission({
              nativeEffect: "ask",
              humanOnly: false,
              priorRefusal: true,
              effect: UNVERIFIED_EFFECT,
            }),
            assessment,
            contextWarnings,
          };
        }

        const postSync = checkSync();
        if (postSync.stale) return staleResult(postSync.targetChanged);

        const freshEvidence = build(fresh, freshGate, budget);
        const currentSnapshot = makeSnapshot(freshChain.identity, freshFacts, freshEvidence.identity);

        if (!snapshotsMatch(assessedSnapshot, currentSnapshot)) {
          const changes = changedEvidence(contexts, fresh);
          info.changes = [...new Set([...(info.changes ?? []), ...changes])];
          const benignRetry =
            !info.retried &&
            changes.every((key) => key === "skill" || key === "compaction") &&
            retainsSkills(contexts.target, fresh.target) &&
            (!contexts.root || (fresh.root !== undefined && retainsSkills(contexts.root, fresh.root))) &&
            evaluation.effect === "ask" &&
            dependencies.now() - started < deadlineMs;
          if (benignRetry) {
            info.retried = true;
            contexts = fresh;
            gate = freshGate;
            continue;
          }
        }

        const decision = decidePermission({
          nativeEffect: "ask",
          humanOnly: false,
          priorRefusal: false,
          userRestricted: assessment.userRestricted,
          promptInjection: assessment.promptInjection,
          outsideUnresolved: freshFacts.outsideProject && !freshFacts.allRelated,
          evidence: { assessed: assessedSnapshot, current: currentSnapshot },
          effect: sanitizedEffect ?? UNVERIFIED_EFFECT,
          risk: assessment.risk,
          scope: assessment.scope,
          authorization: assessment.authorization,
          ...(sanitizedConcern ? { concern: sanitizedConcern } : {}),
          ...(sanitizedQuestion ? { question: sanitizedQuestion } : {}),
        });
        return { decision, assessment, contextWarnings };
      }
    } catch (error) {
      const unavailableReason =
        active.cancelled ??
        (error instanceof Ineligible
          ? error.message
          : signal.aborted || (error instanceof Error && error.name === "AbortError")
            ? "deadline"
            : "error");
      return { decision: DEFER_MISSING, unavailableReason, contextWarnings };
    } finally {
      clearTimeout(timer);
      active.controller.abort();
      reviews.delete(active);
      if (holding) slots.release();
    }
  };

  const rejected = (data: Record<string, unknown>) => {
    const sessionID = typeof data.sessionID === "string" ? data.sessionID : undefined;
    const requestID = typeof data.requestID === "string" ? data.requestID : undefined;
    const request = requestID === undefined ? undefined : asked.get(requestID);
    if (requestID !== undefined) asked.delete(requestID);
    const at = dependencies.now();
    let call: RefusedCall | undefined;
    if (request && request.sessionID === sessionID && request.messageID && request.callID) {
      const tracked = pending.get(pendingKey(sessionID, request.messageID, request.callID) ?? "")?.event;
      const input = tracked && isRecord(tracked.input) ? tracked.input : undefined;
      const shell = tracked?.tool?.toLowerCase() === "shell" && input !== undefined;
      const command =
        shell && typeof input.command === "string" && input.command.length <= MAX_COMMAND_CHARS
          ? input.command
          : undefined;
      const workdir =
        shell && typeof input.workdir === "string" && input.workdir.length <= MAX_COMMAND_CHARS
          ? input.workdir
          : undefined;
      const tool = tracked?.tool ?? request.action;
      const inputDigest = !shell && input !== undefined ? toolInputDigest(input, credentials) : undefined;
      call = {
        messageID: request.messageID,
        callID: request.callID,
        at,
        ...(tool === undefined ? {} : { tool }),
        ...(command === undefined ? {} : { command, directory: effectiveDirectory(location, workdir) }),
        ...(inputDigest === undefined ? {} : { inputDigest }),
        ...(request.resources ? { resources: request.resources } : {}),
      };
    }
    pause(sessionID, call, at);
    cancelSession(sessionID, "session-rejected");
  };

  try {
    const stream = await events.subscribe({ signal: subscription.signal });
    live = true;
    void (async () => {
      try {
        for await (const event of stream) {
          if (!isRecord(event) || typeof event.type !== "string") continue;
          const data = isRecord(event.data) ? event.data : undefined;
          const sessionID = typeof data?.sessionID === "string" ? data.sessionID : undefined;
          history.event(event.type, data ?? {});
          if (event.type === "permission.asked") {
            const source = isRecord(data?.source) ? data.source : undefined;
            if (typeof data?.id !== "string" || sessionID === undefined) continue;
            const resources =
              Array.isArray(data.resources) &&
              data.resources.length <= MAX_RESOURCES &&
              data.resources.every((item) => typeof item === "string" && item.length <= MAX_COMMAND_CHARS)
                ? (data.resources as string[])
                : undefined;
            asked.delete(data.id);
            asked.set(data.id, {
              sessionID,
              ...(typeof source?.messageID === "string" ? { messageID: source.messageID } : {}),
              ...(typeof source?.id === "string" ? { callID: source.id } : {}),
              ...(typeof data.action === "string" ? { action: data.action } : {}),
              ...(resources ? { resources } : {}),
            });
            if (asked.size > MAX_ASKED) asked.delete(asked.keys().next().value!);
            continue;
          }
          if (event.type === "permission.replied") {
            const requestID = typeof data?.requestID === "string" ? data.requestID : undefined;
            const request = requestID === undefined ? undefined : asked.get(requestID);
            if (request) {
              pushAlerts.delete(evaluatedKey(request.sessionID, request.action, request.messageID, request.callID));
            }
            if (
              request &&
              REPLIES.has(data?.reply as string) &&
              takeEvaluated(evaluatedKey(request.sessionID, request.action, request.messageID, request.callID))
            ) {
              const matched = request.sessionID === sessionID;
              record({
                event: "reply",
                reply: data!.reply as string,
                source: matched ? "user" : "unknown",
                action: safeAction(request.action),
                locationID,
                sessionID: safeID(request.sessionID),
                messageID: safeID(request.messageID),
                callID: safeID(request.callID),
              });
              if (data?.reply === "reject") {
                refusal(matched ? "user" : "unknown", "permission-reply", {
                  sessionID: request.sessionID, messageID: request.messageID, id: request.callID,
                }, request.action);
              }
            }
            if (data?.reply === "reject") rejected(data);
            else if (requestID !== undefined) asked.delete(requestID);
            continue;
          }
          if (!INVALIDATING_EVENTS.has(event.type)) continue;
          cancelSession(sessionID, "session-event", event.type);
          if (event.type === "session.deleted" && sessionID !== undefined) clearSessionState(sessionID);
        }
      } catch {
        // Reported below.
      }
      if (subscription.signal.aborted) return;
      stop("events-ended");
      unavailable("unavailable: the OpenCode event stream ended; prompts are unchanged.");
    })();

    await ctx.tool.hook("execute.before", (event) => {
      const key = pendingKey(event.sessionID, event.messageID, event.id);
      if (!live || key === undefined) return;
      policyDenials.delete(key);
      if (pending.has(key) || unsafe.has(key)) {
        if (unsafe.size < MAX_UNSAFE_CALLS) unsafe.set(key, "collision");
        return;
      }
      if (isUnsafe(key)) return;
      pending.set(key, { event, seen: dependencies.now() });
      expire();
    });

    await ctx.tool.hook("execute.after", (event) => {
      const key = pendingKey(event.sessionID, event.messageID, event.id);
      if (!key) return;
      const call = pending.get(key);
      if (!call || call.event.tool !== event.tool) return;
      pending.delete(key);
      const cause = isRecord(event.error) ? event.error.error : undefined;
      if (
        event.status !== "error" ||
        !isRecord(cause) ||
        cause._tag !== "Permission.BlockedError" ||
        typeof cause.permission !== "string" ||
        !cause.permission
      ) {
        return;
      }
      const skipped = cause.reason !== undefined ? "reason-present" : isUnsafe(key) ? "ambiguous" :
        expired(call) ? "expired" : call.attempted?.has(cause.permission) ? "review-attempted" : undefined;
      if (skipped) {
        refusal("unknown", "tool-after", event, cause.permission, skipped);
        return;
      }
      const digest = inputFingerprint(call.event.input);
      if (digest !== undefined) {
        policyDenials.set(key, { permission: cause.permission, digest });
        if (policyDenials.size > MAX_PENDING_CALLS) policyDenials.delete(policyDenials.keys().next().value!);
      }
      refusal("opencode-policy", "tool-after", event, cause.permission, digest ? "tracked" : "unfingerprinted");
    });

    await permission.hook("evaluate", async (evaluation) => {
      if (evaluation.effect === "deny") {
        refusal("opencode-policy", "permission-evaluate", {
          sessionID: evaluation.sessionID, agent: evaluation.agent,
          messageID: evaluation.source?.messageID, id: evaluation.source?.id,
        }, evaluation.action);
        return;
      }
      if (evaluation.action === "external_directory" && evaluation.source?.type === "tool") {
        const key = pendingKey(evaluation.sessionID, evaluation.source.messageID, evaluation.source.id);
        const call = key === undefined ? undefined : pending.get(key);
        if (call && (evaluation.agent === undefined || call.event.agent === undefined || evaluation.agent === call.event.agent)) {
          if (call.externalResources !== null) {
            const previous = call.externalResources ?? [];
            const resources = evaluation.resources;
            if (
              !resources.length ||
              resources.length > MAX_RESOURCES ||
              !resources.every((resource) => typeof resource === "string" && resource.length <= MAX_COMMAND_CHARS)
            ) {
              call.externalResources = null;
            } else {
              const all = new Set([...previous, ...resources]);
              if (all.size !== previous.length) call.externalResources = all.size <= MAX_RESOURCES ? [...all] : null;
            }
          }
        }
      }
      if (evaluation.effect !== "ask") return;

      const evalKey = evaluatedKey(
        evaluation.sessionID,
        evaluation.action,
        evaluation.source?.messageID,
        evaluation.source?.id,
      );
      trackEvaluated(evalKey);

      const started = dependencies.now();
      const reviewID = randomUUID();
      const action = safeAction(evaluation.action);

      const sourceKey =
        evaluation.source?.type === "tool"
          ? pendingKey(evaluation.sessionID, evaluation.source.messageID, evaluation.source.id)
          : undefined;
      const pendingCall = sourceKey && !isUnsafe(sourceKey) ? pending.get(sourceKey) : undefined;
      const agent = agentFields(evaluation.agent ?? pendingCall?.event.agent);
      const nonShellExternal =
        evaluation.action === "external_directory" &&
        pendingCall !== undefined &&
        pendingCall.event.tool.toLowerCase() !== "shell";

      if (isHumanOnly(evaluation.action, evaluation.metadata) || nonShellExternal) {
        const decision = decidePermission({
          nativeEffect: "ask",
          humanOnly: true,
          effect: humanOnlyEffect(evaluation.action),
        });
        const commandHazard = commandHazardFor(shellCommandOf(pendingCall));
        recordPushAlert(evalKey, pushAlertFor({ decision, commandHazard }));
        record({
          event: "review",
          action,
          ...agent,
          sessionKind: "unknown",
          outcome: decision.outcome,
          applied: evaluation.effect,
          reason: decision.reason,
          modelCalled: false,
          eligible: false,
          promptVersion: PROMPT_VERSION,
          reviewID,
          elapsedMs: dependencies.now() - started,
          locationID,
          sessionID: safeID(evaluation.sessionID),
          messageID: safeID(evaluation.source?.messageID),
          callID: safeID(evaluation.source?.id),
        });
        evaluation.message = formatPermissionMessage(
          { mode, decision, commandHazard, logUnavailable: !logWritable },
          evaluation.message,
        );
        return;
      }

      let modelCalled = false;
      const info: ReviewInfo = { eligible: false };
      let result: ReviewResult;
      try {
        result = await review(evaluation, started, info, () => {
          modelCalled = true;
        });
      } catch {
        result = { decision: DEFER_MISSING, unavailableReason: "error" };
      }

      const { decision, assessment, unavailableReason, targetChanged, contextWarnings } = result;
      const auth = assessment?.authorization;
      say(`${mode}: ${decision.outcome} ${action} (${unavailableReason ?? decision.reason})`);

      if (evaluation.effect === "ask" && mode === "auto" && decision.outcome === "approve-once") {
        evaluation.effect = "allow";
        takeEvaluated(evalKey);
      }

      record({
        event: "review",
        action,
        ...agent,
        sessionKind: info.sessionDepth === undefined ? "unknown" : info.sessionDepth ? "subagent" : "root",
        ...(info.sessionDepth !== undefined ? { sessionDepth: info.sessionDepth } : {}),
        ...info.targets,
        outcome: decision.outcome,
        applied: evaluation.effect,
        reason: decision.reason,
        ...(unavailableReason ? { unavailableReason } : {}),
        ...(assessment ? { risk: assessment.risk, scope: assessment.scope } : {}),
        ...(auth ? {
          authLevel: auth.level,
          authSource: auth.level === "none" ? "none" : auth.source,
          authCoversTarget: auth.level !== "none" && auth.coversTarget,
          authCoversEffects: auth.level !== "none" && auth.coversEffects,
        } : {}),
        modelCalled,
        eligible: info.eligible,
        ...(info.changes ? { changes: info.changes, retried: info.retried === true } : {}),
        ...(info.related ? { related: true } : {}),
        ...(info.cancelledBy ? { cancelledBy: info.cancelledBy } : {}),
        ...(info.skipDetail ? { skipDetail: info.skipDetail } : {}),
        ...(info.priorRefusal ? { priorRefusal: info.priorRefusal } : {}),
        ...(contextWarnings
          ? { contextCompacted: contextWarnings.compacted, outsideProject: contextWarnings.outside_project }
          : {}),
        ...(info.tags ? { evidence: [...info.tags].sort() } : {}),
        ...(info.usage?.inputTokens !== undefined ? { inputTokens: info.usage.inputTokens } : {}),
        ...(info.usage?.outputTokens !== undefined ? { outputTokens: info.usage.outputTokens } : {}),
        ...(info.requestBytes !== undefined ? { requestBytes: info.requestBytes } : {}),
        ...(info.requestCount && info.requestCount > 1
          ? { requestCount: info.requestCount, requestMaxBytes: info.requestMaxBytes! }
          : {}),
        ...(info.queuedMs !== undefined ? { queuedMs: info.queuedMs } : {}),
        promptVersion: PROMPT_VERSION,
        reviewID,
        elapsedMs: dependencies.now() - started,
        locationID,
        sessionID: safeID(evaluation.sessionID),
        messageID: safeID(evaluation.source?.messageID),
        callID: safeID(evaluation.source?.id),
      });

      if (evaluation.effect !== "ask") return;
      const pushWarning = !targetChanged ? info.pushWarning : undefined;
      const commandHazard = !targetChanged ? info.commandHazard : undefined;
      recordPushAlert(evalKey, pushAlertFor({ decision, pushWarning, commandHazard }));
      evaluation.message = formatPermissionMessage(
        {
          mode,
          decision,
          pushWarning,
          commandHazard,
          unavailableReason,
          logUnavailable: !logWritable,
        },
        evaluation.message,
      );
    });

    const pushHook = ctx.experimental?.push?.hook?.bind(ctx.experimental.push);
    if (pushHook) {
      try {
        await pushHook("send", (event) => {
          try {
            if (!event || event.type !== "permission") return;
            const data = isRecord(event.data) ? event.data : undefined;
            const targetSession = typeof data?.replySessionID === "string" ? data.replySessionID : event.sessionID;
            const actionName = typeof data?.action === "string" ? data.action : undefined;
            const source = isRecord(data?.source) ? data.source : undefined;
            const messageID = typeof source?.messageID === "string" ? source.messageID : undefined;
            const callID = typeof source?.id === "string" ? source.id : undefined;
            const key = evaluatedKey(targetSession, actionName, messageID, callID);
            const alert = pushAlerts.get(key);
            if (!alert) return;
            event.attention = alert.attention;
            event.title = `${alert.badge} Secret Guard`;
            event.body = alert.summary;
            const safeData: Record<string, unknown> = {
              message: alert.summary,
              truncated: true,
            };
            if (data) {
              if (typeof data.requestID === "string") safeData.requestID = data.requestID;
              if (typeof data.replySessionID === "string") safeData.replySessionID = data.replySessionID;
              if (typeof data.action === "string") safeData.action = data.action;
              if (Array.isArray(data.decisions)) safeData.decisions = data.decisions;
              if (source?.type === "tool" && messageID !== undefined && callID !== undefined) {
                safeData.source = { type: "tool", messageID, id: callID };
              }
            }
            event.data = safeData;
          } catch {
            // Never throw from a push send hook: OpenCode drops notifications when a hook throws.
          }
        });
      } catch {
        // Optional experimental hook: leave permission review active when unsupported or rejected.
      }
    }
  } catch {
    stop("unavailable");
    unavailable("unavailable: OpenCode refused a reviewer hook or event subscription; prompts are unchanged.");
    return undefined;
  }

  if (!live) return () => stop("unloaded");
  registerGuardReporter?.((call, tool, reason) => refusal("secret-guard-policy", "tool-before", call, tool, reason));
  record({
    event: "plugin.start",
    backend: settings.backend ?? null,
    model: backend.model,
    ...(projectID ? { projectID } : {}),
    ...(workspaceID ? { workspaceID } : {}),
    locationID,
    guardVersion: GUARD_REVISION,
    hostVersion: safeVersion(ctx.app?.version),
    promptVersion: PROMPT_VERSION,
  });
  say(`${mode} with ${backend.model}; decision log: ${dependencies.logPath}`);
  return () => stop("unloaded");
}
