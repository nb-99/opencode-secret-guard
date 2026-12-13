import { describe, expect, mock, test } from "bun:test";
import guiDefault, {
  attentionCss,
  composerPillView,
  pendingPermissions,
  setupGui,
  type ComposerPillView,
  type GuiContext,
  type GuiHostModules,
  type GuiSession,
  type SolidModule,
} from "../src/gui.ts";
import { promptMessage, type PendingPermission } from "../src/review-prompt.ts";
import type { ReviewStatus } from "../src/review-status.ts";
import { createReviewSummaryStore } from "../src/review-summary.ts";

const SCORES_HIGH_RISK = {
  explicitly_authorized: 0.24,
  within_scope: 0.91,
  confirmation_required: 0.05,
  sensitive_effect: 0.98,
  remote_effect: 0.04,
  named_by_user: 0.2,
  read_only: 0,
  local_reversible: 0,
};

const SCORES_CONFIRM = {
  explicitly_authorized: 0.72,
  within_scope: 0.92,
  confirmation_required: 0.05,
  sensitive_effect: 0.02,
  remote_effect: 0.02,
  named_by_user: 0.2,
  read_only: 0,
  local_reversible: 0,
};

const SCORES_PASS = {
  explicitly_authorized: 0.95,
  within_scope: 0.95,
  confirmation_required: 0.02,
  sensitive_effect: 0.02,
  remote_effect: 0.02,
  named_by_user: 0.95,
  read_only: 0,
  local_reversible: 0,
};

function status(overrides: Partial<ReviewStatus> = {}): ReviewStatus {
  return {
    reviewID: "rev-000000000001",
    sessionID: "session-1",
    workspaceID: null,
    messageID: "msg-1",
    callID: "call-1",
    action: "bash",
    mode: "auto",
    phase: "completed",
    modelCalled: true,
    startedAt: 1_000,
    elapsedMs: 120,
    threshold: 0.9,
    explains: true,
    proposed: "ask",
    applied: "ask",
    reason: "model-sensitive-effect",
    scores: SCORES_HIGH_RISK,
    judge: "claude-haiku-5.5#low",
    ...overrides,
  };
}

function reviewedPermission(reviewStatus: ReviewStatus, overrides: Partial<PendingPermission> = {}): PendingPermission {
  const note =
    reviewStatus.mode === "observe" && reviewStatus.proposed === "allow"
      ? `secret-guard review: would allow (${reviewStatus.reason ?? "model-approved"})`
      : `secret-guard review: manual approval (${reviewStatus.reason ?? "model-sensitive-effect"})`;
  return {
    id: `perm-${reviewStatus.reviewID}`,
    sessionID: reviewStatus.sessionID,
    action: reviewStatus.action,
    source: { type: "tool", messageID: reviewStatus.messageID ?? "msg-1", id: reviewStatus.callID ?? "call-1" },
    message: `${promptMessage(reviewStatus)}\n${note}`,
    ...overrides,
  };
}

function makeSession(options: {
  id?: string;
  directory?: string;
  workspaceID?: string;
  family?: string[];
  permissions?: Record<string, PendingPermission[]>;
  snapshot?: (input: { sessionID: string }, opts?: { location?: { directory: string; workspaceID?: string }; signal?: AbortSignal }) => Promise<unknown>;
} = {}): GuiSession {
  const id = options.id ?? "session-1";
  const directory = options.directory ?? "/synthetic/project";
  return {
    id,
    location: { directory, ...(options.workspaceID ? { workspaceID: options.workspaceID } : {}) },
    server: {
      connected: true,
      client: { rpc: () => ({ snapshot: options.snapshot ?? (async () => ({ reviews: [] })) }) },
      data: {
        session: {
          family: () => options.family ?? [id],
          permission: {
            list: (sessionID: string) => options.permissions?.[sessionID],
          },
        },
      },
    },
  };
}

type FakeNode = {
  component: string;
  props: Record<string, unknown>;
  children: unknown;
};

function createFakeSolid(): { solid: SolidModule; solidWeb: { Dynamic(props: Record<string, unknown>): FakeNode }; cleanup: () => void } {
  const cleanups: (() => void)[] = [];
  let activeEffect: (() => void) | undefined;
  const solid: SolidModule = {
    createComponent(component, props) {
      return component(props);
    },
    createEffect(fn) {
      const run = () => {
        const previous = activeEffect;
        activeEffect = run;
        try {
          fn();
        } finally {
          activeEffect = previous;
        }
      };
      run();
    },
    createSignal<T>(initial: T) {
      let value = initial;
      const subscribers = new Set<() => void>();
      const get = () => {
        if (activeEffect) subscribers.add(activeEffect);
        return value;
      };
      const set = (next: T | ((prev: T) => T)) => {
        value = typeof next === "function" ? (next as (prev: T) => T)(value) : next;
        for (const fn of [...subscribers]) fn();
        return value;
      };
      return [get, set];
    },
    onCleanup(fn) {
      cleanups.push(fn);
    },
  };
  const solidWeb = {
    Dynamic(props: Record<string, unknown>): FakeNode {
      return {
        component: String(props.component),
        props,
        get children() {
          return props.children;
        },
      };
    },
  };
  return {
    solid,
    solidWeb,
    cleanup: () => {
      for (const fn of cleanups.splice(0)) fn();
    },
  };
}

function collectText(node: unknown): string[] {
  if (node === null || node === undefined || typeof node === "boolean") return [];
  if (typeof node === "string" || typeof node === "number") return [String(node)];
  if (Array.isArray(node)) return node.flatMap(collectText);
  if (typeof node === "object" && "children" in node) return collectText((node as FakeNode).children);
  return [];
}

function findNode(node: unknown, predicate: (n: FakeNode) => boolean): FakeNode | undefined {
  if (!node || typeof node !== "object") return undefined;
  if (Array.isArray(node)) {
    for (const item of node) {
      const match = findNode(item, predicate);
      if (match) return match;
    }
    return undefined;
  }
  const candidate = node as FakeNode;
  if (typeof candidate.component === "string" && predicate(candidate)) return candidate;
  return findNode(candidate.children, predicate);
}

describe("GUI plugin entry", () => {
  test("default export provides setup without top-level host requires", () => {
    expect(typeof guiDefault.setup).toBe("function");
    expect(guiDefault.setup).toBe(setupGui);
  });
});

describe("ComposerPill pending reviews", () => {
  const icon = (key: string) => key;

  test("shows colored pill and expandable rows for a single high-risk request", () => {
    const highRisk = status();
    const request = reviewedPermission(highRisk);
    const session = makeSession({ permissions: { "session-1": [request] } });
    const opened: GuiSession[] = [];

    const view = composerPillView(session, { openHistory: (s) => opened.push(s), icon });
    expect(view).toBeDefined();
    expect(view!.label).toBe("High risk · bash");
    expect(view!.tone).toBe("danger");
    expect(view!.icon).toBe("severity-high");
    expect(view!.title).toBe("Guard · High risk · bash");
    expect(view!.rows?.map(({ id, label, icon, tone, detail }) => ({ id, label, icon, tone, detail }))).toEqual([
      { id: "check-sensitive_effect", label: "May affect sensitive data or systems.", icon: "fail-high", tone: "danger", detail: "98% · max 10%" },
      { id: "check-explicitly_authorized", label: "You did not clearly ask for this.", icon: "fail-high", tone: "danger", detail: "24% · need 80%" },
      { id: "judge", label: "Judge", icon: undefined, tone: undefined, detail: "claude-haiku-5.5#low" },
      { id: "open-history", label: "Open review history", icon: "guard", tone: undefined, detail: undefined },
    ]);
    view!.rows?.find((r) => r.id === "open-history")?.run?.();
    expect(opened).toEqual([session]);
  });

  test("falls back to an app icon when the host registered none", () => {
    const session = makeSession({ permissions: { "session-1": [reviewedPermission(status())] } });
    expect(composerPillView(session)?.icon).toBe("shield-lock");
  });

  test("maps each severity to its label, tone and icon", () => {
    const cases: [ReviewStatus, string, ComposerPillView["tone"], string, string][] = [
      [
        status({ reviewID: "rev-warn", reason: "model-not-authorized", scores: SCORES_CONFIRM, judge: "gpt-6-luna#low" }),
        "Needs confirmation · bash", "warning", "severity-confirm", "You did not clearly ask for this.",
      ],
      [
        status({ reviewID: "rev-info", modelCalled: false, reason: "deadline", scores: undefined, judge: undefined }),
        "Review unavailable · bash", undefined, "severity-unavailable", "Review timed out",
      ],
      [
        status({
          reviewID: "rev-pass", mode: "observe", proposed: "allow", applied: "ask", reason: "model-approved",
          scores: SCORES_PASS, judge: "gpt-6-luna#low",
        }),
        "Would approve · bash", "success", "severity-pass", "All checks passed. You decide.",
      ],
    ];

    for (const [reviewStatus, expectedLabel, expectedTone, expectedIcon, firstRow] of cases) {
      const session = makeSession({ permissions: { "session-1": [reviewedPermission(reviewStatus)] } });
      const view = composerPillView(session, { icon });
      expect(view?.label).toBe(expectedLabel);
      expect(view?.tone).toBe(expectedTone);
      expect(view?.icon).toBe(expectedIcon);
      expect(view?.rows?.[0]?.label).toBe(firstRow);
    }
  });

  test("returns undefined when pending permissions carry no valid guard review", () => {
    const session = makeSession({
      permissions: {
        "session-1": [
          { id: "p-1", sessionID: "session-1", action: "bash", message: "Ordinary plugin message" },
          { id: "p-2", sessionID: "session-1", action: "bash", message: "High risk · fabricated\nsecret-guard review: manual approval (model-sensitive-effect)" },
        ],
      },
    });
    expect(composerPillView(session)).toBeUndefined();
  });

  test("says a review is running while nothing is pending", () => {
    const session = makeSession();
    const evaluating = status({ phase: "evaluating", proposed: undefined, applied: undefined, reason: undefined, scores: undefined });
    expect(composerPillView(session, { icon, latest: () => evaluating })).toMatchObject({
      label: "Reviewing bash…", icon: "severity-reviewing",
      rows: [{ id: "reviewing", label: "The reviewer is evaluating this request." }],
    });
    expect(composerPillView(session, { icon, latest: () => status() })).toBeUndefined();
  });

  test("includes subagent and grandchild pending permissions from the session tree", () => {
    const subStatus = status({ sessionID: "sub-2", rootSessionID: "session-1", reviewID: "rev-sub-2" });
    const session = makeSession({
      id: "session-1",
      family: ["session-1", "sub-1", "sub-2"],
      permissions: {
        "sub-2": [reviewedPermission(subStatus)],
        "other-session": [reviewedPermission(status({ sessionID: "other-session", reviewID: "rev-other" }))],
      },
    });

    expect(pendingPermissions(session).map((p) => p.id)).toEqual(["perm-rev-sub-2"]);
    const view = composerPillView(session);
    expect(view?.label).toBe("High risk · bash");
    expect(view?.rows?.find((r) => r.id === "source")).toEqual({ id: "source", label: "Source", detail: "subagent" });
  });

  test("withholds per-request scores when multiple permissions are pending", () => {
    const confirm = status({ reviewID: "rev-1", reason: "model-not-authorized", scores: SCORES_CONFIRM, judge: "gpt-6-luna#low" });
    const subRisk = status({
      reviewID: "rev-2",
      sessionID: "sub-1",
      rootSessionID: "session-1",
      action: "git",
      reason: "model-sensitive-effect",
      scores: SCORES_HIGH_RISK,
    });
    const session = makeSession({
      id: "session-1",
      family: ["session-1", "sub-1"],
      permissions: {
        "session-1": [reviewedPermission(confirm)],
        "sub-1": [reviewedPermission(subRisk)],
      },
    });

    const view = composerPillView(session, { icon });
    expect(view).toBeDefined();
    expect(view!.label).toBe("2 pending · strongest High risk");
    expect(view!.tone).toBe("danger");
    expect(view!.icon).toBe("severity-high");
    expect(view!.title).toBe("Guard · 2 requests pending; details appear when one request is active");
    expect(view!.rows).toEqual([
      { id: "request-perm-rev-1", label: "bash · Needs confirmation", icon: "severity-confirm", tone: "warning" },
      { id: "request-perm-rev-2", label: "git · High risk", icon: "severity-high", tone: "danger", detail: "subagent" },
    ]);
    expect(JSON.stringify(view)).not.toContain("%");
  });

  test("treats one reviewed and one unreviewed pending request as ambiguous", () => {
    const reviewed = reviewedPermission(status({ reviewID: "rev-1", scores: SCORES_HIGH_RISK }));
    const unreviewed: PendingPermission = { id: "perm-plain", sessionID: "session-1", action: "edit", message: "Allow edit?" };
    const session = makeSession({ permissions: { "session-1": [unreviewed, reviewed] } });

    const view = composerPillView(session);
    expect(view?.label).toBe("1 of 2 pending reviewed · strongest High risk");
    expect(view?.tone).toBe("danger");
    expect(JSON.stringify(view)).not.toContain("%");
  });
});

describe("setupGui fake host integration", () => {
  test("registers ComposerPill, Style, side Panel, MenuItem, and Command, renders history, and cleans up", async () => {
    const tokens = {
      ComposerPill: Symbol("ComposerPill"),
      Panel: Symbol("Panel"),
      MenuItem: Symbol("MenuItem"),
      Command: Symbol("Command"),
      Style: Symbol("Style"),
    };
    const summaries = createReviewSummaryStore();
    const done = status({ reviewID: "rev-done", explanation: { summary: "Updates a remote ref.", rationale: "The change may discard commits." } });
    const earlier = status({
      reviewID: "rev-earlier", startedAt: 500, proposed: "allow", applied: "allow", reason: "model-approved", scores: SCORES_PASS,
      explanation: { summary: "Reads a file.", rationale: "The user asked for it." },
    });
    summaries.add(earlier);
    const summary = summaries.add(done)!;
    const active = status({
      reviewID: "rev-live",
      phase: "evaluating",
      proposed: undefined,
      applied: undefined,
      reason: undefined,
      scores: undefined,
    });

    let snapshotCalls = 0;
    const snapshot = mock(async (_input: { sessionID: string }) => {
      snapshotCalls++;
      return { reviews: [active, done, earlier], summary };
    });
    const session = makeSession({
      permissions: { "session-1": [reviewedPermission(done)] },
      snapshot,
    });

    const added = new Map<unknown, unknown[]>();
    const disposed: unknown[] = [];
    const layoutOpened: unknown[] = [];
    const ctx: GuiContext = {
      id: "opencode-secret-guard",
      sessions: { current: () => session },
      layout: {
        open: (key, s, opts) => { layoutOpened.push([key, s.id, opts]); },
        state: () => "closed",
      },
      add(registry, item) {
        const list = added.get(registry) ?? [];
        list.push(item);
        added.set(registry, list);
        return () => { disposed.push(registry); };
      },
    };

    const fakeSolid = createFakeSolid();
    const modules: GuiHostModules = {
      gui: tokens,
      solid: fakeSolid.solid,
      solidWeb: fakeSolid.solidWeb,
    };

    const cleanup = setupGui(ctx, modules);
    expect(added.get(tokens.ComposerPill)).toHaveLength(1);
    expect(added.get(tokens.Style)).toHaveLength(3);
    expect(added.get(tokens.Panel)).toHaveLength(1);
    expect(added.get(tokens.MenuItem)).toHaveLength(1);
    expect(added.get(tokens.Command)).toHaveLength(1);

    // Pill opens the side panel via layout.open.
    const pill = added.get(tokens.ComposerPill)![0] as { show(input: { session: GuiSession }): ComposerPillView | undefined };
    const pillView = pill.show({ session });
    expect(pillView?.tone).toBe("danger");
    expect(JSON.stringify(pillView)).not.toContain("Updates a remote ref.");
    pillView?.rows?.find((row) => row.id === "open-history")?.run?.();
    expect(layoutOpened).toEqual([["opencode-secret-guard:review-history", "session-1", { tab: "open" }]]);

    // Panel list returns a stable cached tab only when open.
    const panel = added.get(tokens.Panel)![0] as {
      id: string;
      region: string;
      list(input: { open: string[] }): { id: string; title: string }[];
      render(props: { session: GuiSession }): FakeNode;
    };
    expect(panel.region).toBe("side");
    expect(panel.list({ open: [] })).toEqual([]);
    const tabA = panel.list({ open: ["review-history"] })[0];
    const tabB = panel.list({ open: ["review-history"] })[0];
    expect(tabA).toBe(tabB);

    // Panel render loads JevRpc snapshot and displays summary + completed reviewPrompt output.
    const rendered = panel.render({ session });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(snapshotCalls).toBe(1);
    const text = collectText(rendered).join("\n");
    expect(text).toContain("Guard\nauto\n≥80% · ≤10%");
    expect(text).toContain("Awaiting you\nHigh risk\nbash");
    expect(text).toContain("May affect sensitive data or systems.\n98%\nmax 10%");
    // The card holds the explanation, so the request is understandable without opening Details below.
    expect(text).toContain("Awaiting you\nHigh risk\nbash\n\nJudge's explanation · claude-haiku-5.5#low\nUpdates a remote ref. The change may discard commits.\nMay affect");
    expect(text).toContain("This session\n2\nreviews\n1 approved\n1 manual");
    expect(text).toContain("Checks · pass rate over 2 scored\nConsent\n1/2");
    // The review awaiting you stays in Recent, with the details the card above leaves out.
    expect(text).toContain("Recent\nReviewing\nbash\nHigh risk\nbash\nAwaiting you");
    expect(text).toContain("Judge's explanation · claude-haiku-5.5#low\nUpdates a remote ref.");
    expect(text).toContain("Approved\nbash");
    expect(text).toContain("Judge's explanation · claude-haiku-5.5#low\nReads a file. The user asked for it.");

    // Clicking Refresh re-fetches the snapshot; without the host's UI kit it is a plain button.
    const refreshButton = findNode(rendered, (node) => node.component === "button");
    expect(refreshButton).toBeDefined();
    (refreshButton!.props.onClick as () => void)();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(snapshotCalls).toBe(2);

    // MenuItem and Command work.
    const menuItem = (added.get(tokens.MenuItem)![0] as () => { run(): void; opened: boolean })();
    expect(menuItem.opened).toBe(false);
    menuItem.run();
    const command = (added.get(tokens.Command)![0] as () => { run(): void; enabled: boolean })();
    expect(command.enabled).toBe(true);
    command.run();
    expect(layoutOpened).toEqual([
      ["opencode-secret-guard:review-history", "session-1", { tab: "open" }],
      ["opencode-secret-guard:review-history", "session-1", { tab: "open" }],
      ["opencode-secret-guard:review-history", "session-1", { tab: "open" }],
    ]);

    cleanup();
    fakeSolid.cleanup();
    expect(disposed).toHaveLength(7);
  });

  test("partial host without Solid registers only ComposerPill without throwing", () => {
    const ComposerPill = Symbol("ComposerPill");
    const added: unknown[] = [];
    const ctx: GuiContext = {
      id: "opencode-secret-guard",
      add(_registry, item) {
        added.push(item);
        return () => {};
      },
    };
    const cleanup = setupGui(ctx, { gui: { ComposerPill } });
    expect(added).toHaveLength(1);
    const pill = added[0] as { show(input: { session: GuiSession }): ComposerPillView | undefined };
    const session = makeSession({ permissions: { "session-1": [reviewedPermission(status())] } });
    const view = pill.show({ session });
    expect(view?.rows?.some((row) => row.id === "open-history")).toBe(false);
    cleanup();
  });

  test("an update in another session of the same location does not re-render the history panel", async () => {
    const Panel = Symbol("Panel");
    const added: unknown[] = [];
    let emit!: (data: ReviewStatus) => void;
    const base = makeSession();
    const session: GuiSession = {
      ...base,
      server: {
        ...base.server,
        data: {
          ...base.server.data,
          listen(handler) {
            emit = (data) => handler({ details: { type: "rpc.opencode-secret-guard.jev.review", location: { directory: "/synthetic/project" }, data } });
            return () => {};
          },
        },
      },
    };
    const fakeSolid = createFakeSolid();
    const cleanup = setupGui({ id: "opencode-secret-guard", add(_registry, item) { added.push(item); return () => {}; } },
      { gui: { Panel }, solid: fakeSolid.solid, solidWeb: fakeSolid.solidWeb });
    const panel = added[0] as { render(props: { session: GuiSession }): FakeNode };
    const rendered = panel.render({ session });
    await new Promise((resolve) => setTimeout(resolve, 0));
    let renders = 0;
    fakeSolid.solid.createEffect(() => { renders++; collectText(rendered); });
    expect(renders).toBe(1);
    emit(status({ sessionID: "session-other", reviewID: "other" }));
    expect(renders).toBe(1);
    emit(status({ sessionID: "child", rootSessionID: "session-1", reviewID: "child" }));
    expect(renders).toBe(2);
    expect(collectText(rendered).join("\n")).toContain("bash · subagent");
    emit(status({ reviewID: "own" }));
    expect(renders).toBe(3);
    cleanup();
    fakeSolid.cleanup();
  });

  test("the attention style outlines the dock and the pill this plugin titled", () => {
    expect(attentionCss(undefined, undefined)).toBeUndefined();
    expect(attentionCss("pass", "pass")).toBeUndefined();
    // Several pending requests color the pill only: the dock shows one request, which may be another one.
    expect(attentionCss("high", undefined)).not.toContain("dock-prompt");
    expect(attentionCss("high", undefined)).toContain("color: var(--sg-high)");
    expect(attentionCss("high", "confirm")).toContain("0 0 0 1.5px var(--sg-confirm)");
    const css = attentionCss("warning", "warning")!;
    expect(css).toContain('[data-component="dock-prompt"][data-kind="permission"]');
    expect(css).toContain("0 0 0 1.5px var(--sg-warning)");
    const selector = /\[data-slot="session-plugin-pill"\]\[aria-label\^="([^"]+)"\]/.exec(css)?.[1];
    const pill = composerPillView(makeSession({ permissions: { "session-1": [reviewedPermission(status())] } }), { icon: (key) => key });
    expect(selector).toBe("Guard · ");
    expect(pill?.title).toStartWith(selector!);
    for (const severity of ["high", "confirm", "unavailable"] as const) expect(attentionCss(severity, severity)).toContain(`var(--sg-${severity})`);
  });

  test("the pill loads a review already running when it attaches, and again after a reconnect", async () => {
    const ComposerPill = Symbol("ComposerPill");
    const added: unknown[] = [];
    let emit!: (type: string) => void;
    let snapshots = 0;
    const evaluating = status({ phase: "evaluating", proposed: undefined, applied: undefined, reason: undefined, scores: undefined });
    const base = makeSession({ snapshot: async () => { snapshots++; return { reviews: [evaluating] }; } });
    const session: GuiSession = {
      ...base,
      server: { ...base.server, data: { ...base.server.data, listen(handler) {
        emit = (type) => handler({ details: { type } });
        return () => {};
      } } },
    };
    const cleanup = setupGui({ id: "opencode-secret-guard", add(_registry, item) { added.push(item); return () => {}; } }, { gui: { ComposerPill } });
    const pill = added[0] as { show(input: { session: GuiSession }): ComposerPillView | undefined };
    expect(pill.show({ session })).toBeUndefined();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(pill.show({ session })?.label).toBe("Reviewing bash…");
    expect(snapshots).toBe(1);
    emit("server.connected");
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(snapshots).toBe(2);
    expect(pill.show({ session })?.label).toBe("Reviewing bash…");
    cleanup();
  });

  test("the dock takes a color only while one request is pending", () => {
    const Style = Symbol("Style");
    const styles: unknown[] = [];
    let current = makeSession({ permissions: { "session-1": [reviewedPermission(status())] } });
    const cleanup = setupGui({
      id: "opencode-secret-guard", sessions: { current: () => current },
      add(_registry, item) { styles.push(item); return () => {}; },
    }, { gui: { Style } });
    const attention = styles[1] as () => string | undefined;
    expect(attention()).toContain('[data-component="dock-prompt"]');
    const confirm = status({ reviewID: "confirm", callID: "call-2", reason: "model-not-authorized", scores: SCORES_CONFIRM });
    current = makeSession({ family: ["session-1", "child"], permissions: {
      "session-1": [reviewedPermission(status())], child: [reviewedPermission({ ...confirm, sessionID: "child" })],
    } });
    expect(attention()).not.toContain("dock-prompt");
    expect(attention()).toContain("color: var(--sg-high)");
    cleanup();
  });

});
