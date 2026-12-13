/**
 * Experimental OpenCode 2.5.1 desktop GUI plugin (`./gui-experimental`).
 * Uses local host `require` inside `setup` so the prebuilt CJS bundle has no
 * top-level external requires and evaluates safely in both main and window
 * processes, as well as in hermetic unit tests without Solid installed.
 */
import { historyExplanation, permissionReview, reviewPrompt, type PendingPermission, type PromptReview } from "./review-prompt.ts";
import { readReviewSnapshot, type ReviewClient } from "./review-snapshot.ts";
import {
  formatPercent,
  negativeThreshold,
  positiveThreshold,
  type ReviewStatus,
} from "./review-status.ts";
import { SCORE_CATEGORIES, type ReviewSummary } from "./review-summary.ts";

export type ComposerPillTone = "success" | "warning" | "danger";

export interface ComposerPillRow {
  readonly id: string;
  readonly label: string;
  readonly icon?: string;
  readonly tone?: ComposerPillTone;
  readonly detail?: string;
  run?(): void;
}

export interface ComposerPillView {
  readonly label: string;
  readonly icon?: string;
  readonly tone?: ComposerPillTone;
  readonly title?: string;
  readonly rows?: readonly ComposerPillRow[];
  run?(): void;
}

export interface GuiSession {
  readonly id: string;
  readonly location?: { directory: string; workspaceID?: string };
  readonly server: {
    readonly connected: boolean;
    readonly client: ReviewClient;
    readonly data: { session: {
      family(id: string): string[];
      permission: { list(id: string): PendingPermission[] | undefined };
    } };
  };
}

export interface GuiPanelTab {
  readonly id: string;
  readonly title: string;
  readonly closable?: "compact" | "hover" | false;
}

export interface GuiContext {
  readonly id: string;
  readonly sessions?: {
    current(): GuiSession | undefined;
  };
  readonly layout?: {
    open(key: string, session: GuiSession, options?: { tab?: "open" | "preview" | "append" | "select"; background?: boolean }): void;
    state?(key: string, session: GuiSession): "closed" | "open" | "active" | "visible";
  };
  add<T>(registry: unknown, item: T | (() => T | undefined)): () => void;
}

export interface GuiHostModule {
  readonly ComposerPill?: unknown;
  readonly Panel?: unknown;
  readonly MenuItem?: unknown;
  readonly Command?: unknown;
  readonly Style?: unknown;
}

export interface SolidModule {
  createComponent<P extends Record<string, unknown>>(component: (props: P) => unknown, props: P): unknown;
  createEffect(fn: () => void): void;
  createSignal<T>(value: T): [() => T, (next: T | ((prev: T) => T)) => T];
  onCleanup(fn: () => void): void;
}

export interface SolidWebModule {
  Dynamic(props: Record<string, unknown>): unknown;
}

export interface GuiHostModules {
  readonly gui?: GuiHostModule;
  readonly solid?: SolidModule;
  readonly solidWeb?: SolidWebModule;
}

const PANEL_TAB_ID = "review-history";
const PANEL_TITLE = "Guard Review";

const TONE_PRIORITY: Readonly<Record<PromptReview["tone"], number>> = {
  error: 3,
  warning: 2,
  info: 1,
  success: 0,
};

const PANEL_CSS = `
[data-secret-guard-panel] {
  display: flex;
  flex-direction: column;
  gap: 12px;
  height: 100%;
  overflow-y: auto;
  padding: 12px;
  color: var(--v2-text-text-base);
  font-size: 13px;
  line-height: 1.4;
}
[data-secret-guard-panel] [data-slot="header"] {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
[data-secret-guard-panel] [data-slot="title"] {
  font-weight: 600;
  font-size: 13px;
}
[data-secret-guard-panel] [data-slot="refresh"] {
  border: 1px solid color-mix(in srgb, currentColor 18%, transparent);
  border-radius: 6px;
  background: transparent;
  color: var(--v2-text-text-muted);
  cursor: pointer;
  font-size: 12px;
  padding: 2px 8px;
}
[data-secret-guard-panel] [data-slot="refresh"]:hover {
  color: var(--v2-text-text-base);
}
[data-secret-guard-panel] [data-slot="card"] {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px;
  border-radius: 8px;
  background: var(--v2-background-bg-layer-01);
  border: 1px solid color-mix(in srgb, currentColor 10%, transparent);
}
[data-secret-guard-panel] [data-slot="row"] {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
}
[data-secret-guard-panel] [data-slot="muted"] {
  color: var(--v2-text-text-muted);
  font-size: 12px;
}
[data-secret-guard-panel] [data-slot="faint"] {
  color: var(--v2-text-text-faint);
  font-size: 12px;
}
[data-secret-guard-panel] [data-slot="badge"] {
  font-weight: 600;
}
[data-secret-guard-panel] [data-tone="error"] {
  color: var(--v2-state-fg-danger);
}
[data-secret-guard-panel] [data-tone="warning"] {
  color: var(--v2-state-fg-warning);
}
[data-secret-guard-panel] [data-tone="success"] {
  color: var(--v2-state-fg-success);
}
[data-secret-guard-panel] [data-tone="info"] {
  color: var(--v2-text-text-muted);
}
[data-secret-guard-panel] [data-slot="lines"] {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding-left: 16px;
}
[data-secret-guard-panel] [data-slot="action"] {
  font-family: var(--v2-font-family-code);
  font-size: 12px;
}
`.trim();

function pillTone(tone: PromptReview["tone"]): ComposerPillTone | undefined {
  if (tone === "error") return "danger";
  if (tone === "warning") return "warning";
  if (tone === "success") return "success";
  return undefined;
}

function toneIcon(tone: PromptReview["tone"]): string {
  if (tone === "error" || tone === "warning") return "warning";
  if (tone === "success") return "circle-check";
  return "info";
}

function strongestTone(tones: readonly PromptReview["tone"][]): PromptReview["tone"] {
  let best: PromptReview["tone"] = "success";
  for (const tone of tones) {
    if (TONE_PRIORITY[tone] > TONE_PRIORITY[best]) best = tone;
  }
  return best;
}

/** The host mounts pills on the root composer and indexes the session family reactively. */
export function pendingPermissions(session: GuiSession | undefined): PendingPermission[] {
  if (!session?.server.connected) return [];
  const data = session.server.data.session;
  const ids = new Set([session.id, ...data.family(session.id)]);
  return [...ids].flatMap((id) => data.permission.list(id) ?? []);
}

/**
 * Builds the ComposerPill view for pending permission reviews in `session`.
 * When more than one permission is pending, avoids guessing which prompt is
 * active and omits per-request scores from the top-level pill and rows.
 */
export function composerPillView(
  session: GuiSession | undefined,
  openHistory?: (session: GuiSession) => void,
): ComposerPillView | undefined {
  if (!session) return undefined;
  const pending = pendingPermissions(session);
  const reviewed: { request: PendingPermission; review: PromptReview }[] = [];
  for (const request of pending) {
    const review = permissionReview(request);
    if (review) reviewed.push({ request, review });
  }
  if (reviewed.length === 0) return undefined;

  const historyRow: ComposerPillRow[] = openHistory
    ? [{ id: "open-history", label: "Open review history", icon: "shield", run: () => openHistory(session) }]
    : [];

  if (pending.length === 1 && reviewed.length === 1) {
    const { request, review } = reviewed[0]!;
    const icon = toneIcon(review.tone);
    const tone = pillTone(review.tone);
    const rows: ComposerPillRow[] = [
      ...review.lines.map((line, index) => ({
        id: `line-${index}`,
        label: line,
        ...(index === 0 ? { icon, tone } : {}),
      })),
      ...(review.judge ? [{ id: "judge", label: "Judge", detail: review.judge }] : []),
      ...(request.sessionID !== session.id ? [{ id: "source", label: "Source", detail: "subagent" }] : []),
      ...historyRow,
    ];
    return {
      label: `${review.label} · ${request.action}`,
      icon,
      tone,
      title: review.judge ? `${review.label} · ${request.action} (${review.judge})` : `${review.label} · ${request.action}`,
      rows,
    };
  }

  const tone = strongestTone(reviewed.map((entry) => entry.review.tone));
  const label =
    reviewed.length === pending.length
      ? `${reviewed.length} pending reviews`
      : `${reviewed.length} of ${pending.length} pending reviewed`;
  const rows: ComposerPillRow[] = [
    ...reviewed.map(({ request, review }) => ({
      id: `request-${request.id}`,
      label: `${request.action} · ${review.label}`,
      icon: toneIcon(review.tone),
      tone: pillTone(review.tone),
      ...(request.sessionID !== session.id ? { detail: "subagent" } : review.judge ? { detail: review.judge } : {}),
    })),
    ...historyRow,
  ];
  return {
    label,
    icon: toneIcon(tone),
    tone: pillTone(tone),
    title: "Multiple pending permission requests; check the active prompt",
    rows,
  };
}

function loadHostModules(): GuiHostModules {
  if (typeof require !== "function") return {};
  const load = <T>(fn: () => unknown): T | undefined => {
    try {
      return fn() as T;
    } catch {
      return undefined;
    }
  };
  // String literals keep `bun build --external` rewriting exact CJS requires.
  return {
    gui: load<GuiHostModule>(() => require("@opencode/plugin/gui")),
    solid: load<SolidModule>(() => require("solid-js")),
    solidWeb: load<SolidWebModule>(() => require("solid-js/web")),
  };
}

function createHistoryPanelView(
  solid: SolidModule,
  solidWeb: SolidWebModule,
) {
  const el = (component: string, props: Record<string, unknown> = {}) =>
    solid.createComponent(
      solidWeb.Dynamic,
      Object.defineProperties({ component }, Object.getOwnPropertyDescriptors(props)),
    );

  return function ReviewHistoryPanel(props: { readonly session: GuiSession }) {
    const [state, setState] = solid.createSignal<
      | { readonly status: "loading" }
      | { readonly status: "ready"; readonly reviews: readonly ReviewStatus[]; readonly summary?: ReviewSummary }
      | { readonly status: "error"; readonly code: string }
    >({ status: "loading" });
    const [tick, setTick] = solid.createSignal(0);

    solid.createEffect(() => {
      const session = props.session;
      tick();
      if (!session.server.connected || !session.location) {
        setState({ status: "error", code: "unavailable" });
        return;
      }
      const controller = new AbortController();
      let active = true;
      setState({ status: "loading" });
      void readReviewSnapshot(session.server.client, session.id, session.location, controller).then((result) => {
        if (!active || (!result.ok && result.code === "cancelled")) return;
        if (result.ok) setState({ status: "ready", reviews: result.reviews, summary: result.summary });
        else setState({ status: "error", code: result.code });
      });
      solid.onCleanup(() => {
        active = false;
        controller.abort();
      });
    });

    const renderSummary = (summary: ReviewSummary, latest?: ReviewStatus) => {
      const positive = formatPercent(positiveThreshold(summary.threshold, latest?.explains));
      const negative = formatPercent(negativeThreshold(summary.threshold));
      const approvedLabel = summary.mode === "auto" ? "approved" : "would approve";
      const outcomes = [
        summary.approved > 0 ? `${summary.approved} ${approvedLabel}` : undefined,
        summary.manual > 0 ? `${summary.manual} manual` : undefined,
        summary.skipped > 0 ? `${summary.skipped} skipped` : undefined,
        summary.failed > 0 ? `${summary.failed} failed` : undefined,
      ].filter((part): part is string => Boolean(part));

      return el("div", {
        "data-slot": "card",
        children: [
          el("div", {
            "data-slot": "row",
            children: [
              el("span", { "data-slot": "title", children: "Session summary" }),
              el("span", {
                "data-slot": "muted",
                children: `${summary.reviews} ${summary.reviews === 1 ? "review" : "reviews"} · ${summary.mode}`,
              }),
            ],
          }),
          el("div", { "data-slot": "muted", children: `Limits ≥${positive} / ≤${negative}` }),
          ...(outcomes.length ? [el("div", { "data-slot": "muted", children: outcomes.join(" · ") })] : []),
          ...(summary.scored > 0
            ? SCORE_CATEGORIES.map(({ key, label }) =>
                el("div", {
                  "data-slot": "row",
                  children: [
                    el("span", { "data-slot": "muted", children: label }),
                    el("span", {
                      "data-slot": "faint",
                      children: `${summary.passed[key]}/${summary.scored} passed`,
                    }),
                  ],
                }),
              )
            : []),
        ],
      });
    };

    const renderReview = (status: ReviewStatus) => {
      if (status.phase !== "completed") {
        return el("div", {
          "data-slot": "card",
          children: [
            el("div", {
              "data-slot": "row",
              children: [
                el("span", { "data-slot": "badge", "data-tone": "info", children: `In progress (${status.phase})` }),
                el("span", {
                  "data-slot": "action",
                  children: status.rootSessionID ? `${status.action} · subagent` : status.action,
                }),
              ],
            }),
          ],
        });
      }
      const prompt = reviewPrompt(status);
      const explanation = historyExplanation(status);
      return el("div", {
        "data-slot": "card",
        children: [
          el("div", {
            "data-slot": "row",
            children: [
              el("span", { "data-slot": "badge", "data-tone": prompt.tone, children: prompt.label }),
              el("span", {
                "data-slot": "action",
                children: status.rootSessionID ? `${status.action} · subagent` : status.action,
              }),
            ],
          }),
          ...(prompt.judge ? [el("div", { "data-slot": "muted", children: `Judge: ${prompt.judge}` })] : []),
          el("ul", {
            "data-slot": "lines",
            children: prompt.lines.map((line) => el("li", { children: line })),
          }),
          ...(explanation ? [el("div", { "data-slot": "muted", children: explanation })] : []),
        ],
      });
    };

    return el("div", {
      "data-secret-guard-panel": "",
      get children() {
        const current = state();
        const header = el("div", {
          "data-slot": "header",
          children: [
            el("span", { "data-slot": "title", children: PANEL_TITLE }),
            el("button", {
              type: "button",
              "data-slot": "refresh",
              onClick: () => setTick((value) => value + 1),
              children: "Refresh",
            }),
          ],
        });
        if (current.status === "loading") {
          return [header, el("div", { "data-slot": "muted", children: "Loading review history…" })];
        }
        if (current.status === "error") {
          const message =
            current.code === "rpc.unavailable"
              ? "Permission review is not active on this server."
              : `Review history unavailable (${current.code}).`;
          return [header, el("div", { "data-slot": "muted", children: message })];
        }
        const { reviews, summary } = current;
        if (!summary && reviews.length === 0) {
          return [header, el("div", { "data-slot": "muted", children: "No reviews recorded for this session." })];
        }
        return [
          header,
          ...(summary ? [renderSummary(summary, reviews[0])] : []),
          ...reviews.map(renderReview),
        ];
      },
    });
  };
}

export function setupGui(ctx: GuiContext, hostModules?: GuiHostModules): () => void {
  const modules = hostModules ?? loadHostModules();
  const gui = modules.gui;
  const disposers: (() => void)[] = [];
  const add = <T>(registry: unknown, item: T | (() => T | undefined)) => {
    if (!registry) return;
    disposers.push(ctx.add(registry, item));
  };

  const panelKey = `${ctx.id}:${PANEL_TAB_ID}`;
  const canRenderPanel = Boolean(gui?.Panel && modules.solid && modules.solidWeb);
  const openHistory =
    canRenderPanel && ctx.layout?.open
      ? (session: GuiSession) => ctx.layout!.open(panelKey, session, { tab: "select" })
      : undefined;

  if (gui?.ComposerPill) {
    add(gui.ComposerPill, {
      id: "permission-review",
      show: (input: { readonly session: GuiSession }) => composerPillView(input.session, openHistory),
    });
  }

  if (canRenderPanel && modules.solid && modules.solidWeb) {
    if (gui?.Style) add(gui.Style, PANEL_CSS);

    const tab: GuiPanelTab = {
      id: PANEL_TAB_ID,
      title: PANEL_TITLE,
      closable: "compact",
    };
    const HistoryView = createHistoryPanelView(modules.solid, modules.solidWeb);

    add(gui!.Panel, {
      id: PANEL_TAB_ID,
      region: "side",
      mobile: { kind: "drawer", order: 100, title: PANEL_TITLE, icon: "shield" },
      width: "narrow",
      list: (input: { readonly open: readonly string[] }) => (input.open.includes(PANEL_TAB_ID) ? [tab] : []),
      render: (props: { readonly session: GuiSession }) => modules.solid!.createComponent(HistoryView, props),
    });

    if (gui?.MenuItem && ctx.layout?.open) {
      add(gui.MenuItem, () => {
        const session = ctx.sessions?.current();
        return {
          menu: "session.panel" as const,
          id: PANEL_TAB_ID,
          title: PANEL_TITLE,
          icon: "shield",
          opened: Boolean(session && ctx.layout?.state && ctx.layout.state(panelKey, session) !== "closed"),
          run: () => {
            const active = ctx.sessions?.current();
            if (active) ctx.layout?.open(panelKey, active, { tab: "select" });
          },
        };
      });
    }

    if (gui?.Command && openHistory) {
      add(gui.Command, () => {
        const session = ctx.sessions?.current();
        return {
          id: PANEL_TAB_ID,
          title: "Open Guard Review History",
          section: "session" as const,
          enabled: Boolean(session),
          run: () => {
            const active = ctx.sessions?.current();
            if (active) openHistory(active);
          },
        };
      });
    }
  }

  return () => {
    for (let i = disposers.length - 1; i >= 0; i--) {
      try {
        disposers[i]!();
      } catch {
        // Cleanup must continue for remaining contributions.
      }
    }
    disposers.length = 0;
  };
}

export default {
  setup: setupGui,
};
