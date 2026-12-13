import { describe, expect, mock, test } from "bun:test";
import { createReviewDisplay, reviewToast, type RefreshResult, type ReviewDisplayContext } from "../src/review-display.ts";
import { JevRpc, setupReviewStatus, type ReviewEvent, type ReviewRpcContext, type ReviewRpcRegistration, type ReviewSnapshot } from "../src/review-rpc.ts";
import { type ReviewStatus } from "../src/review-status.ts";

function status(overrides: Partial<ReviewStatus> = {}): ReviewStatus {
  return {
    reviewID: "review-1", sessionID: "session-1", workspaceID: "workspace-1",
    messageID: "message-1", callID: "call-1",
    action: "bash", mode: "auto", phase: "checking", modelCalled: false,
    startedAt: 1_000, elapsedMs: 0, threshold: 0.9, toasts: "all",
    ...overrides,
  };
}

function completed(overrides: Partial<ReviewStatus> = {}): ReviewStatus {
  return status({
    phase: "completed", modelCalled: true, elapsedMs: 250,
    proposed: "ask", applied: "ask", reason: "model-confirmation-required",
    ...overrides,
  });
}

const reviewedScores = {
  explicitly_authorized: 0.98, within_scope: 0.95, confirmation_required: 0.22, sensitive_effect: 0.05, remote_effect: 0.04, named_by_user: 0.2, read_only: 0, local_reversible: 0,
};
const confirmToast = "Looks like it needs your confirmation (22%).\nDetails in the Guard sidebar.";

type SnapshotHandler = (input: unknown) => Promise<ReviewSnapshot>;
function rpcHarness(options: {
  emit?: ReviewRpcRegistration["events"]["emit"];
  dispose?: ReviewRpcRegistration["dispose"];
  registerError?: boolean;
} = {}) {
  let definition: typeof JevRpc | undefined;
  let handlers: { snapshot: SnapshotHandler } | undefined;
  const emitted: ReviewEvent[] = [];
  const unregister = mock(options.dispose ?? (async () => {}));
  const permissionHook = mock(() => { throw new Error("Display must not register permission hooks"); });
  const toolHook = mock(() => { throw new Error("Display must not invoke tools"); });
  const ctx: ReviewRpcContext & { permission: { hook: typeof permissionHook }; tool: { hook: typeof toolHook } } = {
    location: project,
    permission: { hook: permissionHook },
    tool: { hook: toolHook },
    rpc: {
      async register(value, registeredHandlers) {
        definition = value;
        handlers = registeredHandlers;
        if (options.registerError) throw new Error("Registration unavailable");
        return {
          dispose: unregister,
          events: {
            emit(name, data) {
              emitted.push({ name, data } as ReviewEvent);
              return options.emit?.(name, data) ?? Promise.resolve();
            },
          },
        };
      },
    },
  };
  return {
    ctx, emitted, unregister, permissionHook, toolHook,
    get definition() { return definition; },
    get handlers() { return handlers!; },
    snapshot(input: unknown) { return handlers!.snapshot(input); },
  };
}

type Location = NonNullable<ReviewDisplayContext["location"]>;
type Event = { type: string; location?: { directory: string }; data?: unknown };
type Toast = Parameters<ReviewDisplayContext["ui"]["toast"]["show"]>[0];
const project = { directory: "/synthetic/project", workspaceID: "workspace-1" };
const reviewEventType = "rpc.opencode-secret-guard.jev.review";

function displayHarness(options: {
  location?: Location;
  defaultLocation?: Location;
  useDefaultLocation?: boolean;
  noLocation?: boolean;
  snapshot?: (input: { sessionID: string }, options: { location: Location; signal: AbortSignal }) => Promise<unknown>;
  toastError?: boolean;
  refreshTimeoutMs?: number;
} = {}) {
  let listener: ((event: { details: Event }) => void) | undefined;
  const definitions: (typeof JevRpc)[] = [];
  const toasts: Toast[] = [];
  const snapshotCalls: { input: { sessionID: string }; options: { location: Location; signal: AbortSignal } }[] = [];
  const unsubscribe = mock(() => {});
  const defaultLocation = mock(() => options.defaultLocation ?? project);
  const ctx: ReviewDisplayContext = {
    location: options.noLocation || options.useDefaultLocation ? undefined : options.location ?? project,
    data: {
      ...(options.noLocation ? {} : { location: { default: defaultLocation } }),
      listen(callback) {
        listener = callback;
        return unsubscribe;
      },
    },
    client: {
      rpc(definition) {
        definitions.push(definition);
        return {
          async snapshot(input, requestOptions) {
            snapshotCalls.push({ input, options: requestOptions });
            return options.snapshot ? options.snapshot(input, requestOptions) : { reviews: [] };
          },
        };
      },
    },
    ui: {
      toast: {
        show(toast) {
          toasts.push(toast);
          if (options.toastError) throw new Error("Toast unavailable");
        },
      },
    },
  };
  const display = createReviewDisplay(ctx, options.refreshTimeoutMs);
  return {
    display, definitions, toasts, snapshotCalls, unsubscribe, defaultLocation,
    event(event: Event) { listener!({ details: event }); },
    emit(data: unknown, location: { directory: string } = options.location ?? options.defaultLocation ?? project) {
      listener!({ details: { type: reviewEventType, location: { directory: location.directory }, data } });
    },
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

describe("review RPC boundary", () => {
  test("registers a portable definition with only snapshot and the review and summary events", async () => {
    const rpc = rpcHarness();
    const publisher = await setupReviewStatus(rpc.ctx);
    expect(rpc.definition).toBe(JevRpc);
    expect(JSON.parse(JSON.stringify(rpc.definition))).toEqual(JevRpc);
    expect(JevRpc.id).toBe("opencode-secret-guard.jev");
    expect(Object.keys(JevRpc.methods)).toEqual(["snapshot"]);
    expect(Object.keys(rpc.handlers)).toEqual(["snapshot"]);
    expect(Object.keys(JevRpc.events)).toEqual(["review", "summary"]);
    expect(JevRpc.methods.snapshot.output.required).toEqual(["reviews"]);
    expect(JevRpc.events.summary.schema.additionalProperties).toBe(false);
    expect(JevRpc.events.summary.schema.required).not.toContain("average");
    expect(JevRpc.methods.snapshot.input).toEqual({
      type: "object", properties: { sessionID: { type: "string", minLength: 1, maxLength: 80 } },
      required: ["sessionID"], additionalProperties: false,
    });
    expect(JevRpc.methods.snapshot.output.properties.reviews.maxItems).toBe(4);
    expect(JevRpc.events.review.schema.additionalProperties).toBe(false);
    expect(JevRpc.events.review.schema.required).toContain("workspaceID");
    expect(JevRpc.events.review.schema.properties.workspaceID).toEqual({
      anyOf: [{ type: "string", minLength: 1, maxLength: 80 }, { type: "null" }],
    });
    expect(Object.keys(JevRpc.events.review.schema.properties).sort()).toEqual([
      "action", "applied", "callID", "changes", "consentUnverified", "contextWarnings", "elapsedMs", "eligible", "explains", "explanation", "explicitOnly", "judge", "messageID", "mode", "modelCalled",
      "phase", "proposed", "pushWarning", "reason", "related", "retried", "reviewID", "rootSessionID", "scores", "screened", "sessionID", "startedAt", "threshold", "toasts", "workspaceID",
    ]);
    publisher.dispose();
  });

  test("uses no JSON Schema pattern, which OpenCode 2.2.5 rejects as rpc.invalid_input", () => {
    const keywords = new Set<string>();
    const visit = (value: unknown) => {
      if (Array.isArray(value)) value.forEach(visit);
      else if (typeof value === "object" && value !== null) {
        for (const [key, child] of Object.entries(value)) {
          keywords.add(key);
          visit(child);
        }
      }
    };
    visit(JevRpc);
    expect(keywords.has("pattern")).toBe(false);
    expect(keywords.has("patternProperties")).toBe(false);
  });

  test("publishes and snapshots only content-free status fields", async () => {
    const rpc = rpcHarness();
    const publisher = await setupReviewStatus(rpc.ctx);
    const safe = completed({ scores: { ...reviewedScores }, contextWarnings: { compacted: true, outside_project: false } });
    publisher.publish({
      ...safe,
      command: "synthetic-private-command", prompt: "synthetic-private-prompt",
      path: "/synthetic/private/path", response: { body: "synthetic-private-response" },
      scores: { ...reviewedScores, explanation: "synthetic-private-explanation" },
      contextWarnings: { compacted: true, outside_project: false, token: "synthetic-private-token" },
    } as ReviewStatus);
    const summary = {
      sessionID: "session-1", workspaceID: "workspace-1", mode: "auto", threshold: 0.9,
      reviews: 1, approved: 0, manual: 1, skipped: 0, failed: 0, scored: 1,
      eligible: 0, invalidated: 0, screens: 0,
      average: { ...reviewedScores },
      authorization: 0.98,
      passed: { explicitly_authorized: 1, within_scope: 1, confirmation_required: 0, sensitive_effect: 1, remote_effect: 1 },
    };
    expect(rpc.emitted).toEqual([{ name: "review", data: safe }, { name: "summary", data: summary }]);
    expect(await rpc.snapshot({ sessionID: "session-1" })).toEqual({ reviews: [safe], summary });
    expect(JSON.stringify(rpc.emitted)).not.toContain("synthetic-private");
    publisher.dispose();
  });

  test("snapshot reads cannot invoke actions or change the stored permission outcome", async () => {
    const rpc = rpcHarness();
    const publisher = await setupReviewStatus(rpc.ctx);
    const decision = completed({ mode: "observe", proposed: "allow", applied: "ask", reason: "model-approved" });
    publisher.publish(decision);
    const result = await rpc.snapshot({ sessionID: "session-1", action: "allow", command: "synthetic-command" });
    expect(result.reviews).toEqual([decision]);
    result.reviews[0]!.applied = "allow";
    result.summary!.approved = 5;
    const again = await rpc.snapshot({ sessionID: "session-1" });
    expect(again.reviews).toEqual([decision]);
    expect(again.summary).toMatchObject({ reviews: 1, approved: 0, failed: 1 });
    for (const input of [null, undefined, [], "session-1", {}, { sessionID: 1 }, { sessionID: "other-session" }]) {
      expect(await rpc.snapshot(input)).toEqual({ reviews: [] });
    }
    expect(rpc.emitted.map((event) => event.name)).toEqual(["review", "summary"]);
    expect(rpc.permissionHook).not.toHaveBeenCalled();
    expect(rpc.toolHook).not.toHaveBeenCalled();
    publisher.dispose();
  });

  test("drops invalid statuses and scores before emitting or snapshotting", async () => {
    const rpc = rpcHarness();
    const publisher = await setupReviewStatus(rpc.ctx);
    for (const value of [
      null, [], { ...status(), phase: "failed" }, { ...status(), action: "cat synthetic-file" },
      { ...status(), workspaceID: undefined }, { ...status(), workspaceID: "invalid workspace" },
      { ...completed(), applied: undefined }, { ...completed(), reason: "private response text" },
      { ...completed(), scores: { ...reviewedScores, sensitive_effect: Infinity } },
      { ...completed(), scores: { ...reviewedScores, confirmation_required: -0.1 } },
      { ...completed(), scores: { ...reviewedScores, within_scope: 1.01 } },
      { ...completed(), scores: { explicitly_authorized: 0.98 } },
    ]) publisher.publish(value as ReviewStatus);
    expect(rpc.emitted).toEqual([]);
    expect(await rpc.snapshot({ sessionID: "session-1" })).toEqual({ reviews: [] });
    publisher.dispose();
  });

  test("a pending registration does not block setup and is disposed if it arrives after unload", async () => {
    const registration = deferred<ReviewRpcRegistration>();
    const dispose = mock(async () => {});
    const publisher = await setupReviewStatus({ rpc: { register: () => registration.promise } });
    publisher.publish(status());
    publisher.dispose();
    registration.resolve({ dispose, events: { emit: async () => {} } });
    await Promise.resolve();
    expect(dispose).toHaveBeenCalledTimes(1);
  });

  for (const failure of ["synchronous", "asynchronous"] as const) {
    test(`${failure} emit failure cannot throw or change permission state`, async () => {
      const rpc = rpcHarness({
        emit: () => {
          if (failure === "synchronous") throw new Error("Emit unavailable");
          return Promise.reject(new Error("Emit unavailable"));
        },
      });
      const publisher = await setupReviewStatus(rpc.ctx);
      const decision = completed({ applied: "deny", reason: "permission-denied" });
      expect(() => publisher.publish(decision)).not.toThrow();
      await Promise.resolve();
      expect((await rpc.snapshot({ sessionID: "session-1" })).reviews).toEqual([decision]);
      expect(decision.applied).toBe("deny");
      expect(rpc.permissionHook).not.toHaveBeenCalled();
      expect(rpc.toolHook).not.toHaveBeenCalled();
      publisher.dispose();
    });
  }

  test("snapshot returns at most four reviews for the requested session", async () => {
    const rpc = rpcHarness();
    const publisher = await setupReviewStatus(rpc.ctx);
    for (let index = 1; index <= 6; index++) {
      publisher.publish(completed({ reviewID: `review-${index}`, startedAt: index }));
    }
    publisher.publish(status({ reviewID: "other-review", sessionID: "session-2" }));
    expect((await rpc.snapshot({ sessionID: "session-1" })).reviews.map((entry) => entry.reviewID)).toEqual([
      "review-6", "review-5", "review-4", "review-3",
    ]);
    expect(await rpc.snapshot({ sessionID: "session-2" })).toEqual({
      reviews: [status({ reviewID: "other-review", sessionID: "session-2" })],
    });
    publisher.dispose();
  });

  test("dispose unregisters, clears snapshots and ignores future publishes", async () => {
    const rpc = rpcHarness();
    const publisher = await setupReviewStatus(rpc.ctx);
    publisher.publish(status());
    publisher.dispose();
    expect(rpc.unregister).toHaveBeenCalledTimes(1);
    expect(() => publisher.publish(completed())).not.toThrow();
    expect(await rpc.snapshot({ sessionID: "session-1" })).toEqual({ reviews: [] });
    expect(rpc.emitted).toEqual([{ name: "review", data: status() }]);
  });

  test("missing or failed registration leaves publication and cleanup safe", async () => {
    const missing = await setupReviewStatus({});
    expect(() => missing.publish(status())).not.toThrow();
    expect(() => missing.dispose()).not.toThrow();
    const rpc = rpcHarness({ registerError: true });
    const failed = await setupReviewStatus(rpc.ctx);
    expect(() => failed.publish(completed())).not.toThrow();
    expect(() => failed.dispose()).not.toThrow();
    expect(rpc.emitted).toEqual([]);
    expect(rpc.unregister).not.toHaveBeenCalled();
  });

  for (const failure of ["synchronous", "asynchronous"] as const) {
    test(`${failure} unregister failure cannot throw or retain status`, async () => {
      const rpc = rpcHarness({
        dispose: () => {
          if (failure === "synchronous") throw new Error("Unregister unavailable");
          return Promise.reject(new Error("Unregister unavailable"));
        },
      });
      const publisher = await setupReviewStatus(rpc.ctx);
      publisher.publish(status());
      expect(() => publisher.dispose()).not.toThrow();
      await Promise.resolve();
      expect(await rpc.snapshot({ sessionID: "session-1" })).toEqual({ reviews: [] });
    });
  }
});

describe("review display boundary", () => {
  test("identifies the changed session for sidebar updates and reconnect invalidation", async () => {
    const ui = displayHarness();
    const updates: Array<string | undefined> = [];
    ui.display.subscribe((sessionID) => updates.push(sessionID));
    ui.emit(status());
    ui.emit(status({ reviewID: "review-2", sessionID: "session-2" }));
    await ui.display.refresh("session-1");
    ui.event({ type: "server.connected" });
    expect(updates).toEqual(["session-1", "session-2", "session-1", undefined]);
    ui.display.dispose();
  });

  test("a hung snapshot expires, cancels its request and permits later recovery", async () => {
    let hang = true;
    const ui = displayHarness({ refreshTimeoutMs: 10, snapshot: async () =>
      hang ? new Promise(() => {}) : { reviews: [completed({ scores: reviewedScores })] } });
    expect(await ui.display.refresh("session-1")).toMatchObject({ ok: false });
    expect(ui.snapshotCalls[0]!.options.signal.aborted).toBe(true);
    hang = false;
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")[0]!.scores).toEqual(reviewedScores);
    expect(ui.toasts).toEqual([]);
    ui.display.dispose();
  });

  test("accepts only host review events with the exact directory and payload workspace", () => {
    const ui = displayHarness();
    const changed = mock(() => {});
    ui.display.subscribe(changed);
    for (const location of [
      { directory: "/synthetic/other" },
      { directory: "/synthetic/project/" },
    ]) ui.emit(status(), location);
    for (const workspaceID of ["workspace-2", null, undefined, "invalid workspace", 1]) {
      ui.emit({ ...status(), workspaceID });
    }
    ui.event({ type: reviewEventType, data: status() });
    ui.event({ type: reviewEventType, location: { directory: project.directory } });
    ui.event({ type: reviewEventType, location: { directory: project.directory }, ...status() });
    ui.event({ type: "review", location: { directory: project.directory }, data: status() });
    ui.event({ type: "rpc.other-plugin.review", location: { directory: project.directory }, data: status() });
    expect(ui.toasts).toEqual([]);
    expect(ui.display.snapshot("session-1")).toEqual([]);
    expect(changed).not.toHaveBeenCalled();
    ui.event({ type: reviewEventType, location: { directory: project.directory }, data: status() });
    expect(ui.display.snapshot("session-1")).toEqual([status()]);
    expect(ui.toasts).toHaveLength(1);
    expect(ui.definitions).toEqual([]);
    ui.display.dispose();
  });

  test("uses the default location only when no explicit location exists", async () => {
    const fallback = { directory: "/synthetic/fallback" };
    const ui = displayHarness({ useDefaultLocation: true, defaultLocation: fallback });
    ui.emit(status({ workspaceID: "unexpected-workspace" }), fallback);
    const accepted = status({ workspaceID: null });
    ui.emit(accepted, fallback);
    expect(ui.toasts).toHaveLength(1);
    expect(ui.display.snapshot("session-1")).toEqual([accepted]);
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.snapshotCalls).toMatchObject([{ input: { sessionID: "session-1" }, options: { location: fallback } }]);
    expect(ui.snapshotCalls[0]!.options.signal).toBeInstanceOf(AbortSignal);
    expect(ui.snapshotCalls[0]!.options.signal.aborted).toBe(false);
    ui.display.dispose();
    const explicit = displayHarness({ defaultLocation: fallback });
    explicit.emit(status(), fallback);
    expect(explicit.toasts).toEqual([]);
    expect(explicit.defaultLocation).not.toHaveBeenCalled();
    explicit.display.dispose();
  });

  test("notifies every unique live phase with reviewed status and all scores", () => {
    const ui = displayHarness();
    const checking = status();
    const evaluating = status({ phase: "evaluating", modelCalled: true, elapsedMs: 50 });
    const done = completed({ reason: "model-confirmation-required", scores: { ...reviewedScores }, contextWarnings: { compacted: true, outside_project: true } });
    const updates: ReviewStatus[][] = [];
    ui.display.subscribe(() => { updates.push(ui.display.snapshot("session-1")); });
    ui.emit(checking);
    ui.emit(evaluating);
    ui.emit(done);
    expect(updates).toEqual([[checking], [evaluating], [done]]);
    expect(ui.toasts).toEqual([
      {
        title: "… Reviewing bash…", sessionID: "session-1", variant: "info", duration: 4_000,
        message: "Checking whether Guard can review this request.",
      },
      {
        title: "… Reviewing bash…", sessionID: "session-1", variant: "info", duration: 4_000,
        message: "The reviewer is evaluating this request.",
      },
      {
        title: "● Needs confirmation · bash", sessionID: "session-1", variant: "warning", duration: 10_000,
        message: confirmToast,
      },
    ]);
    ui.display.dispose();
  });

  test("notifies every review rather than limiting notifications to snapshot capacity", () => {
    const ui = displayHarness();
    for (let index = 1; index <= 6; index++) {
      ui.emit(completed({ reviewID: `review-${index}` }));
    }
    expect(ui.toasts.map((toast) => toast.sessionID)).toEqual([
      "session-1", "session-1", "session-1", "session-1", "session-1", "session-1",
    ]);
    ui.display.dispose();
  });

  test("duplicates and stale snapshots cannot regress status or replay old toasts", async () => {
    const pending = deferred<unknown>();
    const ui = displayHarness({ snapshot: () => pending.promise });
    const restored = ui.display.refresh("session-1");
    const checking = status();
    const evaluating = status({ phase: "evaluating", modelCalled: true });
    const done = completed({ scores: { ...reviewedScores } });
    ui.emit(checking);
    ui.emit(checking);
    ui.emit(evaluating);
    ui.emit(checking);
    ui.emit(done);
    ui.emit(done);
    ui.emit(evaluating);
    pending.resolve({ reviews: [checking] });
    expect(await restored).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([done]);
    expect(ui.toasts).toHaveLength(3);
    ui.emit(checking);
    ui.emit(done);
    expect(ui.toasts).toHaveLength(3);
    ui.display.dispose();
  });

  test("failed and skipped reviews never invent scores", () => {
    const ui = displayHarness();
    const failed = completed({ reason: "opencode-error" });
    const skipped = completed({ reviewID: "review-2", modelCalled: false, reason: "action-unsupported" });
    ui.emit(failed);
    ui.emit(skipped);
    expect(ui.toasts.map((toast) => toast.message)).toEqual([
      "OpenCode failed to run the reviewer\nDetails in the Guard sidebar.",
      "This action is outside the reviewer's scope\nDetails in the Guard sidebar.",
    ]);
    expect(ui.toasts.map((toast) => toast.variant)).toEqual(["info", "info"]);
    for (const entry of ui.display.snapshot("session-1")) expect(entry).not.toHaveProperty("scores");
    ui.display.dispose();
  });

  test("shows proposed allow separately from applied ask in observe mode", () => {
    const ui = displayHarness();
    ui.emit(completed({
      mode: "observe", proposed: "allow", applied: "ask", reason: "model-approved",
      scores: { ...reviewedScores, confirmation_required: 0.02 },
    }));
    expect(ui.toasts[0]).toEqual({
      title: "✓ Would approve · bash", sessionID: "session-1", variant: "success", duration: 10_000,
      message: "All checks passed. You decide.\nDetails in the Guard sidebar.",
    });
    expect(ui.display.snapshot("session-1")[0]!.applied).toBe("ask");
    ui.display.dispose();
  });

  test("attention toasts hide progress and approvals but keep them in the display", () => {
    const ui = displayHarness();
    const attention = { toasts: "attention" } as const;
    ui.emit(status(attention));
    ui.emit(status({ ...attention, phase: "evaluating", modelCalled: true }));
    ui.emit(completed({ ...attention, proposed: "allow", applied: "allow", reason: "model-approved", scores: reviewedScores }));
    expect(ui.toasts).toEqual([]);
    expect(ui.display.snapshot("session-1")[0]!.applied).toBe("allow");
    ui.emit(completed({ ...attention, reviewID: "manual-review", reason: "model-high-impact", scores: reviewedScores }));
    expect(ui.toasts.map((toast) => toast.title)).toEqual(["○ Review unavailable · bash"]);
    ui.display.dispose();
  });

  test("an absent toasts setting means attention", () => {
    const ui = displayHarness();
    ui.emit(status({ toasts: undefined }));
    ui.emit(completed({ toasts: undefined, proposed: "allow", applied: "allow", reason: "model-approved", scores: reviewedScores }));
    expect(ui.toasts).toEqual([]);
    ui.emit(completed({ toasts: undefined, reviewID: "manual-review", scores: reviewedScores }));
    expect(ui.toasts).toHaveLength(1);
    ui.display.dispose();
  });

  test("a text-API explanation stays out of the toast", () => {
    const ui = displayHarness();
    ui.emit(completed({
      proposed: "allow", applied: "allow", reason: "model-approved",
      scores: { ...reviewedScores, confirmation_required: 0.02 },
      explanation: { summary: "Runs the test suite.", rationale: "You asked to run the tests; it changes nothing." },
    }));
    expect(ui.toasts[0]).toMatchObject({ title: "✓ Approved · bash", variant: "success", message: "All checks passed." });
    expect(JSON.stringify(ui.toasts)).not.toContain("test suite");
    ui.display.dispose();
  });

  test("applied allow succeeds but applied deny never requests manual approval", () => {
    const ui = displayHarness();
    const passingScores = { ...reviewedScores, confirmation_required: 0.02 };
    ui.emit(completed({ proposed: "allow", applied: "allow", reason: "model-approved", scores: passingScores }));
    ui.emit(completed({
      reviewID: "denied-review", proposed: "allow", applied: "deny", reason: "model-approved", scores: passingScores,
    }));
    ui.emit(completed({ reviewID: "rule-allow", proposed: "ask", applied: "allow", reason: "model-confirmation-required", scores: reviewedScores }));
    expect(ui.toasts.map(({ title, message, variant }) => ({ title, message, variant }))).toEqual([
      { title: "✓ Approved · bash", message: "All checks passed.", variant: "success" },
      { title: "Denied · bash", message: "Denied; the review did not override it.", variant: "warning" },
      { title: "Allowed · bash", message: "Allowed; the review did not approve it.", variant: "info" },
    ]);
    expect(ui.toasts[1]!.message).not.toContain("manual approval required");
    ui.display.dispose();
  });

  test("passing scores with cancelled approval never claim automatic or observe approval", () => {
    const ui = displayHarness();
    const passing = { ...reviewedScores, confirmation_required: 0.02 };
    for (const mode of ["auto", "observe"] as const) {
      ui.emit(completed({
        reviewID: `cancelled-${mode}`, mode, proposed: "allow", applied: "ask",
        reason: "context-changed", scores: passing,
      }));
    }
    for (const toast of ui.toasts) {
      expect(toast.title).toContain("Review unavailable");
      expect(toast.message).toStartWith("The review context changed\n");
      expect(toast.message).not.toContain("%");
    }
    expect(ui.toasts.map((toast) => toast.variant)).toEqual(["info", "info"]);
    ui.display.dispose();
  });

  test("actionable reasons include a fixed remedy without exposing response details", () => {
    const ui = displayHarness();
    ui.emit({
      ...completed({ reason: "auth-rejected" }), response: "synthetic-private-auth-response",
    });
    expect(ui.toasts[0]!.message).toBe([
      "The reviewer API rejected the saved key", "Next: Replace the OpenCode Zen key in OpenCode, or the endpoint key in apiKeyFile.", "Details in the Guard sidebar.",
    ].join("\n"));
    expect(ui.display.snapshot("session-1")).toEqual([completed({ reason: "auth-rejected" })]);
    expect(JSON.stringify(ui.toasts)).not.toContain("synthetic-private-auth-response");
    ui.display.dispose();
  });

  test("invalid live data produces no toast or sidebar update", () => {
    const ui = displayHarness();
    const changes = mock(() => {});
    ui.display.subscribe(changes);
    for (const value of [null, [], {}, { ...status(), phase: "unknown" },
      { ...completed(), scores: { ...reviewedScores, sensitive_effect: NaN } },
      { ...completed(), applied: "approved" }]) ui.emit(value);
    expect(ui.toasts).toEqual([]);
    expect(ui.display.snapshot("session-1")).toEqual([]);
    expect(changes).not.toHaveBeenCalled();
    ui.display.dispose();
  });

  test("snapshot recovery updates sidebar subscribers without replaying notifications", async () => {
    const done = completed({ scores: { ...reviewedScores } });
    const other = completed({ reviewID: "other-review", sessionID: "session-2" });
    const ui = displayHarness({ snapshot: async () => ({ reviews: [done, other] }) });
    const updates: ReviewStatus[][] = [];
    ui.display.subscribe(() => { updates.push(ui.display.snapshot("session-1")); });
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.snapshotCalls).toMatchObject([{ input: { sessionID: "session-1" }, options: { location: project } }]);
    expect(ui.snapshotCalls[0]!.options.signal).toBeInstanceOf(AbortSignal);
    expect(ui.snapshotCalls[0]!.options.signal.aborted).toBe(false);
    expect(ui.definitions).toEqual([JevRpc]);
    expect(updates).toEqual([[done]]);
    expect(ui.display.snapshot("session-2")).toEqual([]);
    expect(ui.toasts).toEqual([]);
    ui.display.dispose();
  });

  test("a completed snapshot cannot consume the later live completion toast", async () => {
    const done = completed({ scores: { ...reviewedScores } });
    const ui = displayHarness({ snapshot: async () => ({ reviews: [done] }) });
    const checking = status();
    const evaluating = status({ phase: "evaluating", modelCalled: true });
    ui.emit(checking);
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([done]);
    expect(ui.toasts).toHaveLength(1);
    ui.emit(evaluating);
    ui.emit(done);
    ui.emit(done);
    expect(ui.display.snapshot("session-1")).toEqual([done]);
    expect(ui.toasts.map((toast) => toast.message)).toEqual([
      "Checking whether Guard can review this request.",
      "The reviewer is evaluating this request.",
      confirmToast,
    ]);
    ui.display.dispose();
  });

  test("snapshot reconciliation removes missed old reviews and restores four new completions", async () => {
    const recovered = [1, 2, 3, 4].map((index) => completed({ reviewID: `new-${index}`, startedAt: 2_000 + index }));
    const ui = displayHarness({ snapshot: async () => ({ reviews: recovered }) });
    ui.emit(status({ reviewID: "old-active" }));
    ui.emit(completed({ reviewID: "old-completed" }));
    const other = status({ reviewID: "other-review", sessionID: "session-2" });
    ui.emit(other);
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([
      completed({ reviewID: "new-4", startedAt: 2_004 }),
      completed({ reviewID: "new-3", startedAt: 2_003 }),
      completed({ reviewID: "new-2", startedAt: 2_002 }),
      completed({ reviewID: "new-1", startedAt: 2_001 }),
    ]);
    expect(ui.display.snapshot("session-2")).toEqual([other]);
    expect(ui.toasts).toHaveLength(3);
    ui.display.dispose();
  });

  test("subagent reviews roll up into root RPC snapshots, summaries and root-session toasts", async () => {
    const rpc = rpcHarness();
    const publisher = await setupReviewStatus(rpc.ctx);
    const sub = completed({
      reviewID: "sub-review-1", sessionID: "child-1", rootSessionID: "session-1",
      scores: { ...reviewedScores },
    });
    publisher.publish(sub);
    expect(rpc.emitted.map((event) => ({ name: event.name, sessionID: event.data.sessionID }))).toEqual([
      { name: "review", sessionID: "child-1" },
      { name: "summary", sessionID: "child-1" },
      { name: "summary", sessionID: "session-1" },
    ]);
    const rootSnap = await rpc.snapshot({ sessionID: "session-1" });
    expect(rootSnap.reviews).toEqual([sub]);
    expect(rootSnap.summary).toMatchObject({ sessionID: "session-1", reviews: 1, manual: 1 });
    publisher.dispose();

    const ui = displayHarness({ snapshot: async () => rootSnap });
    const listener = mock(() => {});
    ui.display.subscribe(listener);
    ui.emit(sub);
    expect(ui.display.snapshot("session-1")).toEqual([sub]);
    expect(ui.toasts[0]).toMatchObject({ sessionID: "session-1" });
    expect(ui.toasts[0]!.title).toBe("● Needs confirmation · bash · subagent");
    expect(listener).toHaveBeenCalled();
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([sub]);
    ui.display.dispose();
  });

  test("an empty snapshot clears ghost reviews without replaying notifications", async () => {
    const ui = displayHarness();
    const checking = status();
    const done = completed({ reviewID: "completed-ghost" });
    const updates: ReviewStatus[][] = [];
    ui.display.subscribe(() => { updates.push(ui.display.snapshot("session-1")); });
    ui.emit(checking);
    ui.emit(done);
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([]);
    expect(updates.at(-1)).toEqual([]);
    expect(ui.toasts).toHaveLength(2);
    ui.emit(done);
    expect(ui.toasts).toHaveLength(2);
    ui.display.dispose();
  });

  test("reconciliation preserves new live reviews received while a snapshot is in flight", async () => {
    const pending = deferred<unknown>();
    const ui = displayHarness({ snapshot: () => pending.promise });
    ui.emit(status({ reviewID: "old-ghost" }));
    const refresh = ui.display.refresh("session-1");
    const live = status({ reviewID: "new-live", startedAt: 2_000 });
    ui.emit(live);
    pending.resolve({ reviews: [] });
    expect(await refresh).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([live]);
    expect(ui.toasts).toHaveLength(2);
    ui.display.dispose();
  });

  test("reconciliation keeps a higher phase for IDs still present in the snapshot", async () => {
    const done = completed({ scores: { ...reviewedScores } });
    const ui = displayHarness({ snapshot: async () => ({ reviews: [status()] }) });
    ui.emit(done);
    expect(await ui.display.refresh("session-1")).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([done]);
    expect(ui.toasts).toHaveLength(1);
    ui.display.dispose();
  });

  test("a snapshot with the wrong payload workspace fails without changing cached status", async () => {
    for (const workspaceID of ["workspace-2", null, undefined, "invalid workspace"]) {
      const ui = displayHarness({ snapshot: async () => ({ reviews: [{ ...completed(), workspaceID }] }) });
      const checking = status();
      ui.emit(checking);
      expect(await ui.display.refresh("session-1")).toMatchObject({ ok: false });
      expect(ui.display.snapshot("session-1")).toEqual([checking]);
      expect(ui.toasts).toHaveLength(1);
      ui.display.dispose();
    }
  });

  test("malformed and oversized snapshot results return false without state or toasts", async () => {
    for (const result of [null, undefined, [], "result", {}, { reviews: null }, { reviews: {} },
      { reviews: "reviews" }, { reviews: Array.from({ length: 5 }, (_, index) => completed({ reviewID: `review-${index}` })) }]) {
      const ui = displayHarness({ snapshot: async () => result });
      const changes = mock(() => {});
      ui.display.subscribe(changes);
      expect(await ui.display.refresh("session-1")).toMatchObject({ ok: false, code: "invalid-response" });
      expect(ui.display.snapshot("session-1")).toEqual([]);
      expect(ui.toasts).toEqual([]);
      expect(changes).not.toHaveBeenCalled();
      ui.display.dispose();
    }
  });

  test("a malformed status in the requested session makes snapshot recovery fail", async () => {
    const ui = displayHarness({ snapshot: async () => ({ reviews: [{ ...completed(), scores: { ...reviewedScores, sensitive_effect: Infinity } }] }) });
    expect(await ui.display.refresh("session-1")).toMatchObject({ ok: false });
    expect(ui.display.snapshot("session-1")).toEqual([]);
    expect(ui.toasts).toEqual([]);
    ui.display.dispose();
  });

  for (const failure of ["synchronous", "asynchronous"] as const) {
    test(`${failure} snapshot failure returns false without a toast or exception`, async () => {
      const ui = displayHarness({
        snapshot: () => {
          if (failure === "synchronous") throw new Error("Snapshot unavailable");
          return Promise.reject(new Error("Snapshot unavailable"));
        },
      });
      expect(await ui.display.refresh("session-1")).toEqual({ ok: false, code: "error" });
      expect(ui.toasts).toEqual([]);
      expect(ui.display.snapshot("session-1")).toEqual([]);
      ui.display.dispose();
    });
  }

  test("host RPC failures report only their fixed rpc code", async () => {
    for (const [thrown, code] of [
      [{ type: "rpc.invalid_input", message: "synthetic host detail" }, "rpc.invalid_input"],
      [{ type: "rpc.unavailable", message: "synthetic host detail" }, "rpc.unavailable"],
      [{ type: "private text with spaces", message: "synthetic host detail" }, "error"],
      [{ type: "rpc." + "x".repeat(41) }, "error"],
    ] as const) {
      const ui = displayHarness({ snapshot: () => Promise.reject(thrown) });
      const result = await ui.display.refresh("session-1");
      expect(result).toEqual({ ok: false, code });
      expect(JSON.stringify(result)).not.toContain("synthetic host detail");
      ui.display.dispose();
    }
  });

  test("a snapshot that exceeds its deadline reports timeout", async () => {
    const ui = displayHarness({ refreshTimeoutMs: 1, snapshot: () => new Promise(() => {}) });
    expect(await ui.display.refresh("session-1")).toEqual({ ok: false, code: "timeout" });
    ui.display.dispose();
  });

  test("missing location ignores live events and does not issue a snapshot request", async () => {
    const ui = displayHarness({ noLocation: true });
    ui.emit(status());
    expect(await ui.display.refresh("session-1")).toEqual({ ok: false, code: "no-location" });
    expect(ui.snapshotCalls).toEqual([]);
    expect(ui.toasts).toEqual([]);
    expect(ui.display.snapshot("session-1")).toEqual([]);
    ui.display.dispose();
  });

  test("throwing toast and subscriber callbacks cannot prevent status updates", () => {
    const ui = displayHarness({ toastError: true });
    ui.display.subscribe(() => { throw new Error("Subscriber unavailable"); });
    const updates: ReviewStatus[][] = [];
    ui.display.subscribe(() => { updates.push(ui.display.snapshot("session-1")); });
    expect(() => ui.emit(status())).not.toThrow();
    expect(() => ui.emit(completed())).not.toThrow();
    expect(updates).toEqual([[status()], [completed()]]);
    expect(ui.display.snapshot("session-1")).toEqual([completed()]);
    ui.display.dispose();
  });

  test("subscriber cleanup stops sidebar updates without stopping the live display", () => {
    const ui = displayHarness();
    const updates: ReviewStatus[][] = [];
    const stop = ui.display.subscribe(() => { updates.push(ui.display.snapshot("session-1")); });
    ui.emit(status());
    stop();
    ui.emit(completed());
    expect(updates).toEqual([[status()]]);
    expect(ui.display.snapshot("session-1")).toEqual([completed()]);
    expect(ui.toasts).toHaveLength(2);
    ui.display.dispose();
  });

  test("server reconnect clears cached reviews and notifies reconnect subscribers before new live events", () => {
    const ui = displayHarness();
    const checking = status();
    const other = status({ reviewID: "other-review", sessionID: "session-2" });
    ui.emit(checking);
    ui.emit(other);
    const updates: ReviewStatus[][] = [];
    ui.display.subscribe(() => { updates.push(ui.display.snapshot("session-1")); });
    const reconnectSnapshots: ReviewStatus[][] = [];
    ui.display.onReconnect(() => { reconnectSnapshots.push(ui.display.snapshot("session-1")); });
    ui.event({ type: "server.connected" });
    expect(updates).toEqual([[]]);
    expect(reconnectSnapshots).toEqual([[]]);
    expect(ui.display.snapshot("session-2")).toEqual([]);
    expect(ui.toasts).toHaveLength(2);
    expect(ui.unsubscribe).not.toHaveBeenCalled();
    const done = completed();
    ui.emit(done);
    expect(ui.display.snapshot("session-1")).toEqual([done]);
    expect(updates).toEqual([[], [done]]);
    expect(ui.toasts).toHaveLength(3);
    ui.emit(checking);
    expect(ui.toasts).toHaveLength(3);
    ui.display.dispose();
  });

  test("reconnect callbacks can restore status without replaying snapshot toasts", async () => {
    const done = completed({ scores: { ...reviewedScores } });
    const ui = displayHarness({ snapshot: async () => ({ reviews: [done] }) });
    let recovery: Promise<RefreshResult> | undefined;
    ui.display.onReconnect(() => { recovery = ui.display.refresh("session-1"); });
    ui.event({ type: "server.connected" });
    expect(recovery).toBeDefined();
    expect(await recovery).toEqual({ ok: true });
    expect(ui.display.snapshot("session-1")).toEqual([done]);
    expect(ui.snapshotCalls).toMatchObject([{ input: { sessionID: "session-1" }, options: { location: project } }]);
    expect(ui.toasts).toEqual([]);
    ui.display.dispose();
  });

  test("reconnect aborts an old snapshot before it can refill the cache", async () => {
    const pending = deferred<unknown>();
    const ui = displayHarness({ snapshot: () => pending.promise });
    ui.emit(status());
    const refresh = ui.display.refresh("session-1");
    ui.event({ type: "server.connected" });
    expect(ui.snapshotCalls[0]!.options.signal.aborted).toBe(true);
    expect(await refresh).toMatchObject({ ok: false });
    pending.resolve({ reviews: [completed()] });
    await Promise.resolve();
    expect(ui.display.snapshot("session-1")).toEqual([]);
    expect(ui.toasts).toHaveLength(1);
    ui.display.dispose();
  });

  test("reconnect subscriber cleanup and throwing callbacks leave the host listener usable", () => {
    const ui = displayHarness();
    const removed = mock(() => {});
    const stop = ui.display.onReconnect(removed);
    stop();
    ui.display.onReconnect(() => { throw new Error("Reconnect subscriber unavailable"); });
    const reconnects: ReviewStatus[][] = [];
    ui.display.onReconnect(() => { reconnects.push(ui.display.snapshot("session-1")); });
    expect(() => ui.event({ type: "server.connected" })).not.toThrow();
    expect(removed).not.toHaveBeenCalled();
    expect(reconnects).toEqual([[]]);
    ui.emit(status());
    expect(ui.display.snapshot("session-1")).toEqual([status()]);
    ui.display.dispose();
    ui.event({ type: "server.connected" });
    expect(reconnects).toEqual([[]]);
    expect(ui.unsubscribe).toHaveBeenCalledTimes(1);
  });

  test("dispose unsubscribes and ignores queued events and an in-flight snapshot", async () => {
    const pending = deferred<unknown>();
    const ui = displayHarness({ snapshot: () => pending.promise });
    const updates: ReviewStatus[][] = [];
    ui.display.subscribe(() => { updates.push(ui.display.snapshot("session-1")); });
    ui.emit(status());
    const refresh = ui.display.refresh("session-1");
    ui.display.dispose();
    expect(ui.unsubscribe).toHaveBeenCalledTimes(1);
    expect(ui.snapshotCalls[0]!.options.signal.aborted).toBe(true);
    ui.emit(completed());
    pending.resolve({ reviews: [completed()] });
    expect(await refresh).toMatchObject({ ok: false });
    expect(ui.display.snapshot("session-1")).toEqual([]);
    expect(updates).toEqual([[status()]]);
    expect(ui.toasts).toHaveLength(1);
    expect(await ui.display.refresh("session-1")).toMatchObject({ ok: false });
    expect(ui.snapshotCalls).toHaveLength(1);
  });
});

describe("review summary display", () => {
  const summaryEventType = "rpc.opencode-secret-guard.jev.summary";
  const totals = (reviews: number, overrides: Record<string, unknown> = {}) => ({
    sessionID: "session-1", workspaceID: "workspace-1", mode: "auto", threshold: 0.9,
    reviews, approved: reviews, manual: 0, skipped: 0, failed: 0, scored: reviews,
    eligible: reviews, invalidated: 0, screens: 0,
    average: { ...reviewedScores },
    authorization: 0.98,
    passed: { explicitly_authorized: reviews, within_scope: reviews, confirmation_required: 0, sensitive_effect: reviews, remote_effect: reviews },
    ...overrides,
  });

  test("live summary events replace older totals for their session only", () => {
    const ui = displayHarness();
    const updates: Array<string | undefined> = [];
    ui.display.subscribe((sessionID) => updates.push(sessionID));
    const send = (data: unknown, directory = project.directory) =>
      ui.event({ type: summaryEventType, location: { directory }, data });
    send(totals(2));
    send(totals(1));
    send(totals(5), "/synthetic/other");
    send(totals(6, { workspaceID: "workspace-2" }));
    send(totals(7, { approved: 1 }));
    expect(ui.display.summary("session-1")).toEqual(totals(2));
    expect(ui.display.summary("session-2")).toBeUndefined();
    expect(updates).toEqual(["session-1"]);
    expect(ui.toasts).toEqual([]);
    ui.event({ type: "server.connected" });
    expect(ui.display.summary("session-1")).toBeUndefined();
    ui.display.dispose();
  });

  test("a snapshot restores totals without regressing newer live totals", async () => {
    const pending = deferred<unknown>();
    const ui = displayHarness({ snapshot: () => pending.promise });
    const restored = ui.display.refresh("session-1");
    ui.event({ type: summaryEventType, location: { directory: project.directory }, data: totals(3) });
    pending.resolve({ reviews: [], summary: totals(2) });
    expect(await restored).toEqual({ ok: true });
    expect(ui.display.summary("session-1")).toEqual(totals(3));
    const fresh = displayHarness({ snapshot: async () => ({ reviews: [], summary: totals(4) }) });
    expect(await fresh.display.refresh("session-1")).toEqual({ ok: true });
    expect(fresh.display.summary("session-1")).toEqual(totals(4));
    ui.display.dispose();
    fresh.display.dispose();
  });

  test("a snapshot with invalid or foreign totals fails without changing state", async () => {
    for (const summary of [totals(2, { reviews: 9 }), totals(2, { sessionID: "session-2" }), totals(2, { workspaceID: null }), "totals"]) {
      const ui = displayHarness({ snapshot: async () => ({ reviews: [], summary }) });
      expect(await ui.display.refresh("session-1")).toEqual({ ok: false, code: "invalid-response" });
      expect(ui.display.summary("session-1")).toBeUndefined();
      ui.display.dispose();
    }
  });
});

describe("reviewToast", () => {
  const passing = { ...reviewedScores, confirmation_required: 0.02 };
  const view = ({ title, message, variant }: ReturnType<typeof reviewToast>) => ({ title, message, variant });

  test("an automatic approval takes its label and color from the review", () => {
    const approved = completed({ proposed: "allow", applied: "allow", reason: "model-approved", scores: passing });
    expect(view(reviewToast(approved))).toEqual({ title: "✓ Approved · bash", message: "All checks passed.", variant: "success" });
    expect(view(reviewToast({ ...approved, pushWarning: "force-default" }))).toEqual({
      title: "✖ High risk · bash", variant: "error",
      message: "Force push to the default branch may discard commits.\nApproved; all checks passed.",
    });
    expect(view(reviewToast({ ...approved, pushWarning: "different-upstream" }))).toMatchObject({
      title: "▲ Warning · bash", variant: "warning",
    });
  });

  test("observe mode never claims an approval, even when the host allowed the request", () => {
    const allowed = completed({ mode: "observe", proposed: "allow", applied: "allow", reason: "model-approved", scores: passing });
    expect(view(reviewToast(allowed))).toEqual({
      title: "Allowed · bash", message: "Allowed; observe mode applies no approval.", variant: "info",
    });
    expect(view(reviewToast({ ...allowed, pushWarning: "delete" }))).toEqual({
      title: "Allowed · bash", message: "Deletes a remote ref.\nAllowed; observe mode applies no approval.", variant: "error",
    });
    expect(JSON.stringify(reviewToast(allowed))).not.toContain("Approved");
  });

  test("a denied request keeps a risky push's color", () => {
    const denied = completed({ applied: "deny", scores: reviewedScores });
    expect(view(reviewToast(denied))).toEqual({
      title: "Denied · bash", message: "Denied; the review did not override it.", variant: "warning",
    });
    expect(view(reviewToast({ ...denied, pushWarning: "force" }))).toEqual({
      title: "Denied · bash", message: "Force push may discard remote commits.\nDenied; the review did not override it.", variant: "error",
    });
  });

  test("missing consent evidence is not reported as a request you did not make", () => {
    const unverified = completed({ reason: "consent-unverified", consentUnverified: true, scores: { ...passing, explicitly_authorized: 0.98 } });
    expect(reviewToast(unverified).message).toStartWith("Your consent could not be verified.\n");
    expect(reviewToast(completed({ reason: "model-not-authorized", scores: { ...passing, explicitly_authorized: 0.4 } })).message)
      .toStartWith("You did not clearly ask for this (40%).\n");
  });

  test("a settled request has no next step, a pending one has the fixed step", () => {
    const auth = completed({ modelCalled: false, reason: "auth-error" });
    expect(reviewToast(auth).message).toBe([
      "OpenCode could not look up the OpenCode Zen connection",
      "Next: Check the OpenCode Zen connection in OpenCode, then retry.",
      "Details in the Guard sidebar.",
    ].join("\n"));
    expect(reviewToast({ ...auth, applied: "allow" }).message).not.toContain("Next:");
  });
});
