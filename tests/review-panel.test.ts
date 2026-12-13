/**
 * Tests `src/review-panel.ts` against the real client-side Solid runtime
 * (`solid-js/dist/solid.js`, pinned in Nix via `tuiTypes.solidJs`) with a
 * minimal `@opentui/solid` `Dynamic` stub so composer pinning, reconnect
 * recovery, toast coordination and sidebar rendering run in `nix flake check`.
 */
import { describe, expect, mock, test } from "bun:test";
import * as solidClient from "solid-js/dist/solid.js";
import { createReviewDisplay, type ReviewDisplayContext } from "../src/review-display.ts";
import { formatNote } from "../src/review-notes.ts";
import { promptMessage, type PendingPermission } from "../src/review-prompt.ts";
import { JevRpc } from "../src/review-rpc.ts";
import type { ReviewStatus } from "../src/review-status.ts";
import { createReviewSummaryStore } from "../src/review-summary.ts";

mock.module("solid-js", () => solidClient);
mock.module("@opentui/solid", () => ({
  Dynamic(props: Record<string, unknown>) {
    return props;
  },
}));

const { registerReviewPanel } = await import("../src/review-panel.ts");

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}

function renderLines(node: unknown): string[] {
  if (node === null || node === undefined || typeof node === "boolean") return [];
  if (typeof node === "function") return renderLines((node as () => unknown)());
  if (typeof node === "string" || typeof node === "number") return [String(node)];
  if (Array.isArray(node)) return node.flatMap(renderLines);
  if (typeof node === "object") {
    const record = node as { component?: unknown; children?: unknown };
    if (record.component === "text") {
      const text = renderLines(record.children).join("");
      return text ? [text] : [];
    }
    return renderLines(record.children);
  }
  return [];
}

function statusFor(sessionID: string, id: string, overrides: Partial<ReviewStatus> = {}): ReviewStatus {
  return {
    reviewID: `review-${id}`,
    action: "shell",
    sessionID,
    ...(sessionID === "parent" ? {} : { rootSessionID: "parent" }),
    messageID: "turn",
    callID: `call-${id}`,
    workspaceID: null,
    phase: "completed",
    mode: "observe",
    threshold: 0.9,
    modelCalled: true,
    startedAt: 10,
    elapsedMs: 1,
    proposed: "ask",
    applied: "ask",
    reason: "model-sensitive-effect",
    scores: {
      sensitive_effect: 0.95,
      explicitly_authorized: 1,
      within_scope: 1,
      confirmation_required: 0,
      remote_effect: 0,
      named_by_user: 0,
      read_only: 0,
      local_reversible: 0,
    },
    ...overrides,
  };
}

function pendingFor(status: ReviewStatus, id = `perm-${status.reviewID}`): PendingPermission {
  return {
    id,
    sessionID: status.sessionID,
    action: status.action,
    source: { type: "tool", messageID: status.messageID!, id: status.callID! },
    message: `${promptMessage(status)}\n${formatNote("manual approval", status.reason!)}`,
  };
}

function harness(options: {
  sync?: (sessionID: string) => Promise<void>;
  snapshot?: () => Promise<unknown>;
  rejectComposerSlot?: boolean;
} = {}) {
  const [requests, setRequests] = solidClient.createSignal<PendingPermission[]>([]);
  const toasts: { title: string; message: string; variant: string }[] = [];
  let emitEvent!: (event: { details: { type: string; location?: { directory: string }; data?: unknown } }) => void;
  const slots = new Map<string, (props: { readonly sessionID: string }) => unknown>();
  const unregisters: string[] = [];

  const data: ReviewDisplayContext["data"] = {
    listen(listener) {
      emitEvent = listener;
      return () => {};
    },
    session: {
      get: (id) => (id === "parent" ? {} : { parentID: "parent" }),
      family: () => ["parent", "child"],
      permission: {
        list: (id) => requests().filter((item) => item.sessionID === id),
        sync: options.sync ?? (async () => {}),
      },
    },
  };

  const display = createReviewDisplay({
    location: { directory: "/repo" },
    data,
    client: {
      rpc: () => ({
        snapshot: options.snapshot ?? (async () => ({ reviews: [] })),
      }),
    },
    ui: {
      toast: {
        show: ({ title, message, variant }) => { toasts.push({ title, message, variant }); },
      },
    },
  });

  const unregister = registerReviewPanel(
    {
      data,
      ui: {
        slot(claim) {
          if (claim.append === "session.composer.top" && options.rejectComposerSlot) {
            throw new Error("unsupported slot");
          }
          slots.set(claim.append, claim.render);
          return () => { unregisters.push(claim.append); };
        },
      },
    },
    display,
  );

  const mountSlot = (name: "session.composer.top" | "sidebar.content" | "prompt.footer.status", initialSessionID = "parent") => {
    const render = slots.get(name);
    if (!render) throw new Error(`slot ${name} not registered`);
    const [sessionID, setSessionID] = solidClient.createSignal(initialSessionID);
    let lines: string[] = [];
    const dispose = solidClient.createRoot((stop) => {
      const view = render({ get sessionID() { return sessionID(); } });
      solidClient.createEffect(() => { lines = renderLines(view); });
      return stop;
    });
    return {
      lines: () => lines,
      setSessionID,
      dispose,
    };
  };

  const settle = async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Bun.sleep(0);
  };

  const reconnect = () => emitEvent({ details: { type: "server.connected" } });
  const emitReview = (status: ReviewStatus) =>
    emitEvent({ details: { type: `rpc.${JevRpc.id}.review`, location: { directory: "/repo" }, data: status } });

  return {
    setRequests,
    toasts,
    slots,
    unregisters,
    mountSlot,
    settle,
    reconnect,
    emitReview,
    cleanup() {
      unregister();
      display.dispose();
    },
  };
}

describe("review panel (Solid reactivity)", () => {
  test("composer renders bound warning, pins across overlapping requests, and clears when empty", async () => {
    const h = harness();
    const prompt = h.mountSlot("session.composer.top");
    await h.settle();
    expect(prompt.lines()).toEqual([]);

    const childHigh = pendingFor(statusFor("child", "1", { judge: "haiku#low" }));
    const parentWarn = pendingFor(statusFor("parent", "2", {
      scores: { ...statusFor("parent", "2").scores!, sensitive_effect: 0.55 },
    }));
    const childThird = pendingFor(statusFor("child", "3", {
      reason: "deadline",
      modelCalled: false,
      scores: undefined,
    }));

    h.setRequests([childHigh]);
    await h.settle();
    expect(prompt.lines()).toEqual([
      " ✖ HIGH RISK   shell · subagent",
      "⛨ haiku#low",
      "✗ May affect sensitive data or systems.       95%  max 10%",
    ]);

    // Overlapping requests keep the pinned request.
    h.setRequests([childHigh, parentWarn, childThird]);
    await h.settle();
    expect(prompt.lines()[0]).toBe(" ✖ HIGH RISK   shell · subagent");

    // Answering the pinned request advances to the first remaining request.
    h.setRequests([parentWarn, childThird]);
    await h.settle();
    expect(prompt.lines()).toEqual([
      " ▲ WARNING   shell",
      "⛨ Guard",
      "✗ May affect sensitive data or systems.       55%  max 10%",
    ]);

    // A reason without an action to take renders no Next line.
    h.setRequests([childThird]);
    await h.settle();
    expect(prompt.lines()).toEqual([
      " ○ REVIEW UNAVAILABLE   shell · subagent",
      "⛨ Guard",
      "Review timed out",
    ]);

    h.setRequests([]);
    await h.settle();
    expect(prompt.lines()).toEqual([]);

    prompt.dispose();
    h.cleanup();
  });

  test("reconnect withholds requests while permission sync is in flight and clears the old pin", async () => {
    const syncGate = new Map<string, ReturnType<typeof deferred>>();
    const h = harness({
      sync: (id) => {
        const gate = deferred();
        syncGate.set(id, gate);
        return gate.promise;
      },
    });
    const prompt = h.mountSlot("session.composer.top");
    await h.settle();

    const first = pendingFor(statusFor("parent", "1"));
    const second = pendingFor(statusFor("child", "2", {
      scores: { ...statusFor("child", "2").scores!, sensitive_effect: 0.55 },
    }));

    h.setRequests([first]);
    await h.settle();
    expect(prompt.lines()[0]).toBe(" ✖ HIGH RISK   shell");

    // Reconnect pauses display while sync is in flight.
    h.setRequests([first, second]);
    h.reconnect();
    await h.settle();
    expect(prompt.lines()).toEqual([]);

    // Once sync resolves, the pin is gone, so an ambiguous queue names no request.
    for (const gate of syncGate.values()) gate.resolve();
    await h.settle();
    expect(prompt.lines()).toEqual([
      " ✖ 2 REQUESTS PENDING   strongest: High risk",
      "  Details appear when one request is active.",
    ]);

    // When only one request remains, it renders again.
    h.setRequests([second]);
    await h.settle();
    expect(prompt.lines()).toEqual([
      " ▲ WARNING   shell · subagent",
      "⛨ Guard",
      "✗ May affect sensitive data or systems.       55%  max 10%",
    ]);

    prompt.dispose();
    h.cleanup();
  });

  test("a failed permission sync on reconnect does not permanently hide later composer warnings", async () => {
    let shouldFail = false;
    const h = harness({
      sync: async (id) => {
        if (shouldFail && id === "child") throw new Error("sync timed out");
      },
    });
    const prompt = h.mountSlot("session.composer.top");
    await h.settle();

    const first = pendingFor(statusFor("parent", "1"));
    const second = pendingFor(statusFor("child", "2", {
      scores: { ...statusFor("child", "2").scores!, sensitive_effect: 0.55 },
    }));
    const later = pendingFor(statusFor("parent", "3"));

    h.setRequests([first]);
    await h.settle();
    expect(prompt.lines()[0]).toBe(" ✖ HIGH RISK   shell");

    // One child sync rejects during reconnect.
    shouldFail = true;
    h.setRequests([first, second]);
    h.reconnect();
    await h.settle();
    shouldFail = false;

    // The pin was dropped, so the ambiguous queue names no request.
    expect(prompt.lines()).toEqual([
      " ✖ 2 REQUESTS PENDING   strongest: High risk",
      "  Details appear when one request is active.",
    ]);

    // Clearing the queue and receiving a brand-new single request must render again.
    h.setRequests([]);
    await h.settle();
    h.setRequests([later]);
    await h.settle();
    expect(prompt.lines()).toEqual([
      " ✖ HIGH RISK   shell",
      "⛨ Guard",
      "✗ May affect sensitive data or systems.       95%  max 10%",
    ]);

    prompt.dispose();
    h.cleanup();
  });

  test("a slow earlier reconnect sync settlement does not unblock a newer reconnect", async () => {
    const gates: ReturnType<typeof deferred>[] = [];
    const h = harness({
      sync: () => {
        const gate = deferred();
        gates.push(gate);
        return gate.promise;
      },
    });
    const prompt = h.mountSlot("session.composer.top");
    await h.settle();

    const req = pendingFor(statusFor("parent", "1"));
    h.setRequests([req]);
    await h.settle();
    expect(prompt.lines()[0]).toBe(" ✖ HIGH RISK   shell");

    // First reconnect starts 2 syncs (parent, child), then a second reconnect starts 2 more.
    h.reconnect();
    await h.settle();
    const firstBatch = gates.splice(0);
    h.reconnect();
    await h.settle();
    const secondBatch = gates.splice(0);

    // Settling the stale first batch must not clear refreshing while the second batch is pending.
    for (const gate of firstBatch) gate.reject(new Error("stale failure"));
    await h.settle();
    expect(prompt.lines()).toEqual([]);

    // Settling the current batch restores rendering.
    for (const gate of secondBatch) gate.resolve();
    await h.settle();
    expect(prompt.lines()[0]).toBe(" ✖ HIGH RISK   shell");

    prompt.dispose();
    h.cleanup();
  });

  test("the callout shows the judge's explanation, also when the review record arrives after the request", async () => {
    let calls = 0;
    const h = harness({ snapshot: async () => { calls++; return { reviews: [] }; } });
    const prompt = h.mountSlot("session.composer.top");
    const explained = statusFor("child", "1", {
      explanation: { summary: "Rebases the branch onto main.", rationale: "You asked only about merge conflicts." },
    });
    h.setRequests([pendingFor(explained)]);
    await h.settle();
    // The footer that would load the record is hidden while OpenCode asks, so the callout loads it.
    expect(calls).toBe(1);
    expect(prompt.lines().join("\n")).toContain("HIGH RISK");
    expect(prompt.lines().join("\n")).not.toContain("Rebases");

    h.emitReview(explained);
    await h.settle();
    expect(prompt.lines().join("\n")).toContain("Rebases the branch onto main. You asked only about merge conflicts.");
    expect(calls).toBe(1);

    // A record without a current judgment shows no explanation.
    const unscored = statusFor("parent", "2", {
      scores: undefined, reason: "timeout", modelCalled: false,
      explanation: { summary: "Stale text.", rationale: "From no judgment." },
    });
    h.emitReview(unscored);
    h.setRequests([pendingFor(unscored)]);
    await h.settle();
    expect(prompt.lines().join("\n")).not.toContain("Stale text.");
    expect(calls).toBe(1);

    prompt.dispose();
    h.cleanup();
  });

  test("mounted matching prompt suppresses the deferred completion toast while mounted", async () => {
    const h = harness();
    const prompt = h.mountSlot("session.composer.top");
    await h.settle();

    const firstStatus = statusFor("parent", "1");
    const firstRequest = pendingFor(firstStatus);
    const secondStatus = statusFor("parent", "2");

    // Mount the matching prompt before the 150ms deferral window expires.
    h.emitReview(firstStatus);
    h.setRequests([firstRequest]);
    await h.settle();

    // Emit a different review that is NOT mounted in the composer.
    h.emitReview(secondStatus);
    await Bun.sleep(200);
    expect(h.toasts.map((t) => t.title)).toEqual(["✖ High risk · shell"]);

    // Unmounting clears display.showing so a later unmounted completion still toasts.
    prompt.dispose();
    const thirdStatus = statusFor("parent", "3");
    h.emitReview(thirdStatus);
    await Bun.sleep(200);
    expect(h.toasts).toHaveLength(2);

    h.cleanup();
  });

  test("falls back to sidebar only when composer slot throws", () => {
    const h = harness({ rejectComposerSlot: true });
    expect([...h.slots.keys()]).toEqual(["sidebar.content", "prompt.footer.status"]);
    h.cleanup();
    expect(h.unregisters.toSorted()).toEqual(["prompt.footer.status", "sidebar.content"]);
  });

  test("sidebar renders session summary and refreshes on reconnect", async () => {
    const summaries = createReviewSummaryStore();
    let calls = 0;
    const h = harness({
      snapshot: async () => {
        calls++;
        const latest = statusFor("parent", `${calls}`, { startedAt: calls * 10 });
        const summary = summaries.add(latest);
        return {
          reviews: [latest],
          summary,
        };
      },
    });
    const sidebar = h.mountSlot("sidebar.content");
    await h.settle();
    expect(sidebar.lines().join("\n")).toContain("1 review");
    expect(sidebar.lines().join("\n")).toContain("High risk");

    h.reconnect();
    await h.settle();
    expect(sidebar.lines().join("\n")).toContain("2 reviews");

    sidebar.dispose();
    h.cleanup();
  });

  test("the footer loads the session without the sidebar, and shares one request with it", async () => {
    let calls = 0;
    const h = harness({
      snapshot: async () => {
        calls++;
        return { reviews: [statusFor("parent", `${calls}`, { startedAt: calls * 10 })] };
      },
    });
    const footer = h.mountSlot("prompt.footer.status");
    await h.settle();
    expect(calls).toBe(1);
    expect(footer.lines().join("\n")).toContain("High risk · shell");

    h.reconnect();
    await h.settle();
    expect(calls).toBe(2);
    expect(footer.lines().join("\n")).toContain("High risk · shell");

    const sidebar = h.mountSlot("sidebar.content");
    h.reconnect();
    await h.settle();
    expect(calls).toBe(4);
    sidebar.dispose();
    footer.dispose();
    h.cleanup();
  });
});
