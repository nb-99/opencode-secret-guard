import type { ColorInput } from "@opentui/core";
import { createComponent, createEffect, createMemo, createSignal, onCleanup, Show } from "solid-js";
import { Dynamic } from "@opentui/solid";
import { mixHue, tint, type ThemeColor } from "./review-colors.ts";
import type { ReviewAvailability, ReviewExplanation, ReviewStatus } from "./review-status.ts";
import { panelSection, reviewIndicator, type PanelLine, type PanelSection, type ReviewSummary, type Segment } from "./review-summary.ts";
import type { ReviewDisplay, ReviewDisplayContext } from "./review-display.ts";
import {
  matchesReview, permissionReview, pinnedRequest, requestExplanation, type PendingPermission, type PromptReview,
} from "./review-prompt.ts";
import { requestNextStep } from "./review-notes.ts";
import { CHECKS, failureSentence, INDICATORS, MARKS, nextText, strongest, type Severity, type Tone } from "./review-vocabulary.ts";

/** Colors are opaque to the plugin and passed straight to OpenTUI, except where it mixes them. */
type Color = ColorInput & ThemeColor;
type Slot = "sidebar.content" | "session.composer.top" | "prompt.footer.status";
export interface ReviewPanelContext {
  readonly data?: ReviewDisplayContext["data"];
  readonly ui: {
    slot(claim: { append: Slot; render(props: { readonly sessionID?: string }): unknown }): () => void;
  };
  readonly storage?: {
    store<Value extends object>(
      key: string,
      options: { readonly initial: Value },
    ): readonly [Readonly<Value>, (mutation: (draft: Value) => void) => Promise<void>];
  };
  readonly theme?: {
    readonly text: {
      readonly base: Color;
      readonly muted: Color;
      readonly faint: Color;
      readonly feedback: Readonly<Record<"success" | "warning" | "error" | "info", { readonly base: Color }>>;
    };
    readonly background?: { readonly base: Color; readonly raised?: { readonly base: Color } };
  };
}

/** `TextAttributes.BOLD` in `@opentui/core`, which the plugin does not load at runtime. */
const BOLD = 1;
const MAX_CALLOUT_CHECKS = 3;
const SENTENCE_WIDTH = 42;
const NO_BORDER = {
  topLeft: "", topRight: "", bottomLeft: "", bottomRight: "", horizontal: " ", vertical: " ",
  topT: "", bottomT: "", leftT: "", rightT: "", cross: "",
};

type View = { open: boolean; checks: boolean };
function viewState(ctx: ReviewPanelContext): { get(key: keyof View): boolean; toggle(key: keyof View): void } {
  const initial: View = { open: true, checks: false };
  if (ctx.storage?.store) {
    try {
      const [view, update] = ctx.storage.store<View>("view", { initial });
      const get = (key: keyof View) => view[key] ?? initial[key];
      return { get, toggle: (key) => { void update((draft) => { draft[key] = !get(key); }).catch(() => {}); } };
    } catch { /* Fall back to in-memory toggles. */ }
  }
  const [open, setOpen] = createSignal(initial.open);
  const [checks, setChecks] = createSignal(initial.checks);
  return {
    get: (key) => (key === "open" ? open() : checks()),
    toggle: (key) => { if (key === "open") setOpen((value) => !value); else setChecks((value) => !value); },
  };
}

/** Uses the host's shared Solid/OpenTUI runtime, without a JSX build step. */
export function registerReviewPanel(ctx: ReviewPanelContext, display: ReviewDisplay): () => void {
  // Keep getters: the host reads them, so the theme and data stay reactive.
  const h = (component: string, props: Record<string, unknown> = {}) =>
    createComponent(Dynamic, Object.defineProperties({ component }, Object.getOwnPropertyDescriptors(props)));
  // The desktop app's TOKENS_CSS maps the same indicators to its theme.
  const color = (tone: Tone): Color | undefined => {
    const text = ctx.theme?.text;
    if (!text) return undefined;
    switch (tone) {
      case "base": case "muted": case "faint": return text[tone];
      case "unavailable": return text.muted;
      case "high": return text.feedback.error?.base;
      case "warning": return (mixHue(text.feedback.error?.base, text.feedback.warning?.base) as Color | undefined) ?? text.feedback.warning?.base;
      case "confirm": return text.feedback.warning?.base;
      case "pass": return text.feedback.success?.base;
      case "reviewing": return text.feedback.info?.base;
    }
  };
  const sidebarSurface = () => ctx.theme?.background?.raised?.base;
  const composerSurface = () => ctx.theme?.background?.base;
  const span = (segment: Segment, surface: () => Color | undefined) => h("span", {
    get style() {
      const fg = color(segment.tone);
      if (segment.style === "badge") return { fg: surface(), bg: fg, attributes: BOLD };
      if (segment.style === "soft") return { fg, bg: tint(surface(), fg, 0.22), attributes: BOLD };
      return { fg, ...(segment.style === "bold" ? { attributes: BOLD } : {}) };
    },
    children: segment.text,
  });
  // One text per line, so long lines wrap.
  const line = (segments: PanelLine, surface = sidebarSurface) =>
    h("text", { children: segments.length ? segments.map((segment) => span(segment, surface)) : " " });

  /** Every pending request in the session and its subagents. */
  const session = ctx.data?.session;
  const family = (id: string) => session?.get(id)?.parentID ? [id] : [id, ...(session?.family(id) ?? []).filter((child) => child !== id)];

  function Summary(props: { readonly sessionID: string }) {
    const view = viewState(ctx);
    const [summary, setSummary] = createSignal<ReviewSummary>();
    const [latest, setLatest] = createSignal<ReviewStatus>();
    const [available, setAvailable] = createSignal<ReviewAvailability>();
    createEffect(() => {
      const sessionID = props.sessionID;
      let active = true;
      let receivedUpdates = 0;
      const load = () => {
        const current = display.summary(sessionID);
        const newest = display.snapshot(sessionID)[0];
        setSummary(current);
        setLatest(newest);
        return Boolean(current || newest);
      };
      setAvailable(undefined);
      load();
      const stop = display.subscribe((changedSession) => {
        if (!active || (changedSession !== undefined && changedSession !== sessionID)) return;
        if (load()) { receivedUpdates++; setAvailable({ ok: true }); }
      });
      const refresh = async () => {
        const before = receivedUpdates;
        const result = await display.refresh(sessionID);
        if (!result.ok && result.code === "cancelled") return;
        if (active && (result.ok || receivedUpdates === before)) setAvailable(result);
      };
      void refresh();
      const stopReconnect = display.onReconnect(() => { void refresh(); });
      onCleanup(() => { active = false; stop(); stopReconnect(); });
    });
    const awaiting = createMemo(() => {
      const status = latest();
      if (!session || status?.applied !== "ask") return false;
      return family(props.sessionID).some((id) => (session.permission.list(id) ?? []).some((request) => matchesReview(request, status)));
    });
    const section = createMemo(() => panelSection(summary(), latest(), available(), awaiting()));
    const toggle = (key: keyof View, segments: () => PanelLine) => h("box", {
      flexDirection: "row",
      onMouseDown: () => view.toggle(key),
      get children() { return line([{ text: view.get(key) ? "▼ " : "▶ ", tone: "base" }, ...segments()]); },
    });
    return Show({
      get when() { return section(); },
      children: (current: () => PanelSection) => h("box", {
        flexDirection: "column",
        children: [
          toggle("open", () => view.get("open") ? current().header : [...current().header, { text: "  ", tone: "base" }, ...current().collapsed]),
          Show({
            get when() { return view.get("open"); },
            get children() {
              return h("box", {
                flexDirection: "column",
                get children() {
                  const { notices, latest, totals, checks } = current();
                  const groups = [
                    notices.map((segments) => line(segments)),
                    latest ? [line(latest.head), h("box", { flexDirection: "column", paddingLeft: 2, children: latest.details.map((segments) => line(segments)) })] : [],
                    totals.map((segments) => line(segments)),
                    checks ? [toggle("checks", () => checks.title), ...(view.get("checks") ? checks.rows.map((segments) => line(segments)) : [])] : [],
                  ].filter((group) => group.length);
                  return groups.flatMap((group, index) => (index ? [line([]), ...group] : group));
                },
              });
            },
          }),
        ],
      }),
    });
  }

  /** The severity's color down the left edge, on a tint of it, so the request stands out above the prompt. */
  const callout = (severity: Severity, children: unknown[]) => h("box", {
    border: ["left"],
    get borderColor() { return color(severity); },
    customBorderChars: { ...NO_BORDER, vertical: "▌" },
    get backgroundColor() { return tint(composerSurface(), color(severity), 0.12); },
    flexDirection: "column", flexShrink: 0, paddingLeft: 1, paddingRight: 1,
    children,
  });

  function Warning(review: PromptReview, request: PendingPermission, subagent: boolean, explanation: () => ReviewExplanation | undefined) {
    const tone = review.severity;
    const at = (segments: PanelLine) => line(segments, composerSurface);
    const shown = review.checks.slice(0, MAX_CALLOUT_CHECKS);
    const rest = review.checks.slice(MAX_CALLOUT_CHECKS);
    const remedy = requestNextStep(request.message);
    return callout(review.severity, [
      h("box", {
        flexDirection: "row", justifyContent: "space-between",
        children: [
          at([
            { text: ` ${INDICATORS[review.severity].glyph} ${review.label.toUpperCase()} `, tone, style: "badge" },
            { text: `  ${request.action}`, tone: "base", style: "bold" },
            ...(subagent ? [{ text: " · subagent", tone: "muted" as const }] : []),
          ]),
          at([{ text: `${MARKS.guard} ${review.judge ?? "Guard"}`, tone: "faint" }]),
        ],
      }),
      h("box", {
        flexDirection: "column", paddingLeft: 2,
        children: [
          ...(review.effect ? [at([{ text: review.effect, tone, style: "bold" }])] : []),
          ...review.notes.map((note) => at([{ text: note, tone: "base" }])),
          Show({
            get when() { return explanation(); },
            keyed: true,
            children: (value: ReviewExplanation) => at([{ text: `${value.summary} `, tone: "base" }, { text: value.rationale, tone: "muted" }]),
          }),
          ...shown.map((check) => at([
            { text: `${MARKS.failed} `, tone },
            { text: failureSentence(check).padEnd(SENTENCE_WIDTH), tone: "base" },
            ...(check.score === undefined ? [{ text: check.limit, tone: "muted" as const }] : [
              { text: check.score.padStart(5), tone, style: "bold" as const },
              { text: `  ${check.limit}`, tone: "muted" as const },
            ]),
          ])),
          ...(rest.length ? [at([{ text: `+ ${rest.length} more: ${rest.map((check) => CHECKS[check.key].name.toLowerCase()).join(" · ")}`, tone: "muted" }])] : []),
          ...(remedy ? [at([{ text: `${MARKS.next} ${nextText(remedy)}`, tone: "confirm" }])] : []),
        ],
      }),
    ]);
  }

  /** Several requests and no way to tell which one the prompt shows: name none of them. */
  function Pending(severities: Severity[], count: number) {
    const top = strongest(severities)!;
    return callout(top, [
      line([
        { text: ` ${INDICATORS[top].glyph} ${count} REQUESTS PENDING `, tone: top, style: "badge" },
        { text: "  strongest: ", tone: "muted" },
        { text: INDICATORS[top].label, tone: top, style: "bold" },
      ], composerSurface),
      line([{ text: "  Details appear when one request is active.", tone: "muted" }], composerSurface),
    ]);
  }

  function Prompt(props: { readonly sessionID: string }) {
    if (!session) return null;
    // The session route syncs these same lists on mount, family changes and reconnect.
    // Follow its pin across new child sessions, but never carry a pin across routes or connections.
    const [refreshing, setRefreshing] = createSignal(false);
    createEffect(() => {
      const id = props.sessionID;
      let generation = 0;
      setRefreshing(false);
      const stop = display.onReconnect(() => {
        const current = ++generation;
        setRefreshing(true);
        // The host coalesces sync calls. Wait for them to settle so a transient error never wedges the prompt.
        void Promise.allSettled(family(id).map(async (child) => session.permission.sync(child))).then(() => {
          if (current === generation && id === props.sessionID) setRefreshing(false);
        });
      });
      onCleanup(() => { generation++; stop(); });
    });
    const selected = createMemo((previous?: { id: string; requests: PendingPermission[]; request?: PendingPermission }) => {
      const id = props.sessionID;
      const requests = refreshing() ? [] : family(id).flatMap((child) => session.permission.list(child) ?? []);
      return { id, requests, request: pinnedRequest(requests, previous?.id === id ? previous.request : undefined) };
    });
    const renderWarning = (request: PendingPermission) => {
      const review = permissionReview(request);
      if (!review) return null;
      onCleanup(display.showing(request));
      // The record with the judge's explanation can arrive after the request. OpenCode hides the footer that would
      // load it while it asks, so a missing record is loaded here; the display shares a running request.
      const sessionID = props.sessionID;
      const find = () => requestExplanation(request, display.snapshot(sessionID));
      const [explanation, setExplanation] = createSignal(find(), {
        equals: (a, b) => a?.summary === b?.summary && a?.rationale === b?.rationale,
      });
      onCleanup(display.subscribe((changed) => {
        if (changed === undefined || changed === sessionID) setExplanation(find());
      }));
      if (!display.snapshot(sessionID).some((status) => matchesReview(request, status))) void display.refresh(sessionID);
      return Warning(review, request, request.sessionID !== props.sessionID, explanation);
    };
    const ambiguous = createMemo(() => {
      const { request, requests } = selected();
      if (request || requests.length < 2) return undefined;
      const severities = requests.flatMap((item) => permissionReview(item)?.severity ?? []);
      return severities.length ? { severities, count: requests.length } : undefined;
    });
    return Show({
      get when() { return selected().request; },
      keyed: true,
      children: renderWarning,
      get fallback() {
        return Show({ get when() { return ambiguous(); }, keyed: true, children: (value: { severities: Severity[]; count: number }) => Pending(value.severities, value.count) });
      },
    });
  }

  /** The newest review beside the prompt. OpenCode hides the prompt, and this, while it asks for permission. */
  function Footer(props: { readonly sessionID?: string }) {
    const [latest, setLatest] = createSignal<ReviewStatus>();
    createEffect(() => {
      const sessionID = props.sessionID;
      if (!sessionID) { setLatest(undefined); return; }
      setLatest(display.snapshot(sessionID)[0]);
      const stop = display.subscribe((changed) => {
        if (changed === undefined || changed === sessionID) setLatest(display.snapshot(sessionID)[0]);
      });
      // The sidebar may be hidden, so the footer loads the session itself; the display shares the request.
      void display.refresh(sessionID);
      const stopReconnect = display.onReconnect(() => { void display.refresh(sessionID); });
      onCleanup(() => { stop(); stopReconnect(); });
    });
    const surface = composerSurface;
    return Show({
      get when() { return latest(); },
      children: (status: () => ReviewStatus) => h("box", {
        flexShrink: 0,
        get children() {
          const current = status();
          const { indicator, label } = reviewIndicator(current);
          if (indicator === "reviewing") {
            return line([{ text: ` ${INDICATORS.reviewing.glyph} ${INDICATORS.reviewing.label} ${current.action} `, tone: "reviewing", style: "soft" }], surface);
          }
          return line([
            { text: `${MARKS.guard} ${current.mode} · `, tone: "faint" },
            { text: `${INDICATORS[indicator].glyph} ${label}`, tone: indicator },
            { text: ` · ${current.action}`, tone: "muted" },
          ], surface);
        },
      }),
    });
  }

  const unregister = [ctx.ui.slot({ append: "sidebar.content", render: (props) => createComponent(Summary, props as { sessionID: string }) })];
  const optional = (append: Slot, render: (props: { readonly sessionID?: string }) => unknown) => {
    try { unregister.push(ctx.ui.slot({ append, render })); } catch { /* Display only: the sidebar section works without it. */ }
  };
  if (session?.permission) optional("session.composer.top", (props) => createComponent(Prompt, props as { sessionID: string }));
  optional("prompt.footer.status", (props) => createComponent(Footer, props));
  return () => { for (const stop of unregister.reverse()) stop(); };
}
