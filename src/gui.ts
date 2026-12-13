/**
 * Experimental OpenCode 2.5.1 desktop GUI plugin (`./gui-experimental`).
 * Uses local host `require` inside `setup` so the prebuilt CJS bundle has no
 * top-level external requires and evaluates safely in both main and window
 * processes, as well as in hermetic unit tests without Solid installed.
 */
import { createReviewDisplay } from "./review-display.ts";
import { requestNextStep } from "./review-notes.ts";
import {
  currentJudgment, matchesReview, permissionReview, requestExplanation, type PendingPermission, type PromptReview,
} from "./review-prompt.ts";
import type { ReviewClient } from "./review-snapshot.ts";
import {
  formatPercent, negativeThreshold, positiveThreshold, scoreRows, type ReviewExplanation, type ReviewStatus,
} from "./review-status.ts";
import { checkRates, outcomeShares, reviewContext, reviewIndicator, reviewNextStep, type ReviewSummary } from "./review-summary.ts";
import {
  CHECKS, failureSentence, INDICATORS, MARKS, nextText, PILL_TONES, REVIEWING_PHASES, strongest,
  type FailedCheck, type Indicator, type Severity, type Tone,
} from "./review-vocabulary.ts";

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

type Location = { directory: string; workspaceID?: string };
type ServerEvent = { details: { type: string; location?: { directory: string }; data?: unknown } };

export interface GuiSession {
  readonly id: string;
  readonly location?: Location;
  readonly server: {
    readonly connected: boolean;
    readonly client: ReviewClient;
    readonly data: {
      /** The server's reconnecting event bus. */
      listen?(handler: (event: ServerEvent) => void): () => void;
      session: {
        family(id: string): string[];
        permission: { list(id: string): PendingPermission[] | undefined };
      };
    };
  };
}

export interface GuiPanelTab {
  readonly id: string;
  readonly title: string;
  readonly closable?: "compact" | "hover" | false;
}

type Size = "small" | "normal" | "large";
/** The host's own components (`ctx.ui`), so the panel matches the app. */
export interface GuiUi {
  Icon(props: { name: string; size?: Size; class?: string }): unknown;
  IconButton(props: { icon: string; label: string; onClick?: () => void; variant?: "neutral" | "ghost" | "ghost-muted"; size?: Size; busy?: boolean }): unknown;
  Tooltip(props: { value: unknown; placement?: "top" | "bottom" | "left" | "right"; children: unknown }): unknown;
  Loader(props: { size?: Size; class?: string }): unknown;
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
  /** The app-wide names of the icons this plugin declares. */
  readonly icons?: Readonly<Partial<Record<IconKey, string>>>;
  readonly ui?: Partial<GuiUi>;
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
  createRoot?<T>(fn: (dispose: () => void) => T): T;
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
const PANEL_TITLE = "Guard";
/** The capsule's accessible name starts with this, so the plugin's style can find its own pill. */
const PILL_TITLE = "Guard · ";

// ---- Icons ------------------------------------------------------------------------------------------------------
// Each draws in its severity's color from the plugin's style, and falls back to the place's color without it.

const paint = (indicator: Indicator) => `var(--sg-${indicator}, currentColor)`;
const SHIELD = "M8 1.6 13.2 3.4v4.1c0 3.3-2.2 5.6-5.2 6.9-3-1.3-5.2-3.6-5.2-6.9V3.4Z";
const GLYPHS: Readonly<Record<Indicator, string>> = {
  high: `<path d="m6 6 4 4m0-4-4 4" stroke-width="1.6" stroke-linecap="round"/>`,
  warning: `<path d="M8 4.9v3.4" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="10.6" r=".95" stroke="none" style="fill:${paint("warning")}"/>`,
  confirm: `<path d="M6.5 6.2a1.6 1.6 0 1 1 2.2 1.5c-.5.2-.7.6-.7 1.1v.2" stroke-width="1.4" stroke-linecap="round"/><circle cx="8" cy="10.9" r=".85" stroke="none" style="fill:${paint("confirm")}"/>`,
  unavailable: `<path d="M5.8 8h4.4" stroke-width="1.5" stroke-linecap="round"/>`,
  pass: `<path d="m5.7 8.1 1.6 1.6 3-3.2" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>`,
  reviewing: `<g><path d="M8 5.2a2.8 2.8 0 1 1-2.8 2.8" stroke-width="1.5" stroke-linecap="round"/><animateTransform attributeName="transform" type="rotate" from="0 8 8" to="360 8 8" dur="1.6s" repeatCount="indefinite"/></g>`,
};
const svg = (body: string) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none">${body}</svg>`;

function shieldIcon(indicator: Indicator): string {
  const dash = indicator === "unavailable" ? ` stroke-dasharray="2 1.6"` : "";
  return svg(
    `<path d="${SHIELD}" stroke-width="1.3" stroke-linejoin="round"${dash} style="stroke:${paint(indicator)};fill:color-mix(in oklch, ${paint(indicator)} 22%, transparent)"/>` +
    `<g style="stroke:${paint(indicator)}">${GLYPHS[indicator]}</g>`,
  );
}

const failIcon = (severity: Severity) => svg(`<path d="m5 5 6 6m0-6-6 6" stroke-width="1.6" stroke-linecap="round" style="stroke:${paint(severity)}"/>`);

const ICONS = {
  guard: svg(`<path d="${SHIELD}" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/>`),
  "severity-high": shieldIcon("high"),
  "severity-warning": shieldIcon("warning"),
  "severity-confirm": shieldIcon("confirm"),
  "severity-unavailable": shieldIcon("unavailable"),
  "severity-pass": shieldIcon("pass"),
  "severity-reviewing": shieldIcon("reviewing"),
  "fail-high": failIcon("high"),
  "fail-warning": failIcon("warning"),
  "fail-confirm": failIcon("confirm"),
  "fail-unavailable": failIcon("unavailable"),
  "fail-pass": failIcon("pass"),
  next: svg(`<path d="M3 8h9m-3.5-3.5L12 8l-3.5 3.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>`),
} as const;
export type IconKey = keyof typeof ICONS;

/** The plugin's icon, else an app icon for hosts that did not register it. */
type IconName = (key: IconKey) => string;
const iconNames = (icons: GuiContext["icons"]): IconName => (key) => icons?.[key] ?? "shield-lock";

// ---- Styles -----------------------------------------------------------------------------------------------------

const toneVar = (tone: Tone) =>
  tone === "base" || tone === "muted" || tone === "faint" ? `var(--v2-text-text-${tone})` : `var(--sg-${tone})`;

/**
 * Indicator colors from the theme, as the terminal maps them; warning is the orange between the theme's danger and
 * warning colors.
 */
const TOKENS_CSS = `
:root {
  --sg-high: var(--v2-state-fg-danger);
  --sg-warning: color-mix(in oklch, var(--v2-state-fg-danger), var(--v2-state-fg-warning));
  --sg-confirm: var(--v2-state-fg-warning);
  --sg-unavailable: var(--v2-text-text-muted);
  --sg-pass: var(--v2-state-fg-success);
  --sg-reviewing: var(--v2-state-fg-info);
}
[data-sg-severity="high"] { --sg: var(--sg-high); }
[data-sg-severity="warning"] { --sg: var(--sg-warning); }
[data-sg-severity="confirm"] { --sg: var(--sg-confirm); }
[data-sg-severity="unavailable"] { --sg: var(--sg-unavailable); }
[data-sg-severity="pass"] { --sg: var(--sg-pass); }
[data-sg-severity="reviewing"] { --sg: var(--sg-reviewing); }
`.trim();

const PANEL_CSS = `
[data-secret-guard-panel] {
  display: flex; flex-direction: column; gap: 14px; height: 100%; overflow-y: auto; padding: 14px;
  color: var(--v2-text-text-base); font-size: 13px; line-height: 1.45;
}
[data-secret-guard-panel] [data-sg="head"] { display: flex; align-items: center; gap: 8px; }
[data-secret-guard-panel] [data-sg="title"] { margin: 0; font-size: 13px; font-weight: 600; }
[data-secret-guard-panel] [data-sg="mode"] {
  font-size: 10.5px; font-weight: 650; letter-spacing: .05em; padding: 1px 6px; border-radius: 5px; text-transform: uppercase;
  color: var(--v2-text-text-accent); background: color-mix(in oklch, var(--v2-text-text-accent) 18%, transparent);
}
[data-secret-guard-panel] [data-sg="mode"][data-mode="observe"] {
  color: var(--sg-confirm); background: color-mix(in oklch, var(--sg-confirm) 18%, transparent);
}
[data-secret-guard-panel] [data-sg="limits"] { color: var(--v2-text-text-faint); font-size: 12px; }
[data-secret-guard-panel] [data-sg="refresh"] { margin-left: auto; }
[data-secret-guard-panel] [data-sg="section"] {
  color: var(--v2-text-text-faint); font-size: 11px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase;
  margin-bottom: -8px;
}
[data-secret-guard-panel] [data-sg="notice"] { color: var(--v2-text-text-muted); font-size: 12px; }
[data-secret-guard-panel] [data-sg="card"] {
  display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: 10px; background: var(--v2-background-bg-layer-01);
}
[data-secret-guard-panel] [data-sg="now"] {
  display: flex; flex-direction: column; gap: 6px; padding: 10px 12px; border-radius: 10px;
  background: color-mix(in oklch, var(--sg) 12%, var(--v2-background-bg-layer-01));
  box-shadow: inset 0 0 0 1px color-mix(in oklch, var(--sg) 45%, transparent);
}
[data-secret-guard-panel] [data-sg="top"] { display: flex; align-items: center; gap: 8px; min-width: 0; }
[data-secret-guard-panel] [data-sg="label"] { font-weight: 600; color: var(--sg); }
[data-secret-guard-panel] [data-sg="action"] { font-family: var(--v2-font-family-code); font-size: 12px; }
[data-secret-guard-panel] [data-sg="when"] { margin-left: auto; color: var(--v2-text-text-faint); font-size: 12px; white-space: nowrap; }
[data-secret-guard-panel] [data-sg="awaiting"] {
  font-size: 10.5px; font-weight: 650; letter-spacing: .04em; padding: 1px 6px; border-radius: 5px; text-transform: uppercase;
  background: var(--sg); color: var(--v2-background-bg-base);
}
[data-secret-guard-panel] [data-sg="effect"] { color: var(--sg); font-weight: 560; }
[data-secret-guard-panel] [data-sg="checks"] { display: flex; flex-direction: column; gap: 6px; }
[data-secret-guard-panel] [data-sg="check"] { display: grid; grid-template-columns: 14px 1fr auto; gap: 6px; align-items: center; }
[data-secret-guard-panel] [data-sg="score"] { font-variant-numeric: tabular-nums; font-weight: 600; color: var(--sg); }
[data-secret-guard-panel] [data-sg="limit"] {
  grid-column: 2 / 4; display: flex; align-items: center; gap: 8px; color: var(--v2-text-text-faint); font-size: 11px;
}
[data-secret-guard-panel] [data-sg="meter"] {
  position: relative; flex: 1; height: 4px; border-radius: 2px; background: var(--v2-border-border-base);
}
[data-secret-guard-panel] [data-sg="meter"] > i { position: absolute; inset: 0 auto 0 0; border-radius: 2px; background: var(--sg); }
[data-secret-guard-panel] [data-sg="meter"] > b {
  position: absolute; top: -3px; width: 2px; height: 10px; border-radius: 1px; background: var(--v2-text-text-base); opacity: .7;
}
[data-secret-guard-panel] [data-sg="muted"] { color: var(--v2-text-text-muted); font-size: 12px; }
[data-secret-guard-panel] [data-sg="next"] { display: flex; gap: 6px; align-items: baseline; color: var(--sg-confirm); font-size: 12px; }
[data-secret-guard-panel] [data-sg="reviewing"] { display: flex; align-items: center; gap: 8px; color: var(--sg-reviewing); font-weight: 560; }
[data-secret-guard-panel] [data-sg="big"] { display: flex; align-items: baseline; gap: 6px; }
[data-secret-guard-panel] [data-sg="big"] b { font-size: 20px; font-weight: 650; }
[data-secret-guard-panel] [data-sg="big"] span { color: var(--v2-text-text-muted); }
[data-secret-guard-panel] [data-sg="bar"] { display: flex; height: 8px; gap: 2px; border-radius: 4px; overflow: hidden; }
[data-secret-guard-panel] [data-sg="legend"] { display: flex; flex-wrap: wrap; gap: 4px 12px; font-size: 12px; color: var(--v2-text-text-muted); }
[data-secret-guard-panel] [data-sg="legend"] > span::before {
  content: ""; display: inline-block; width: 8px; height: 8px; margin-right: 5px; border-radius: 2px; background: var(--c);
}
[data-secret-guard-panel] details > summary { cursor: pointer; list-style: none; color: var(--v2-text-text-muted); font-size: 12px; }
[data-secret-guard-panel] details > summary::-webkit-details-marker { display: none; }
[data-secret-guard-panel] details > summary::before { content: "▸ "; }
[data-secret-guard-panel] details[open] > summary::before { content: "▾ "; }
[data-secret-guard-panel] [data-sg="rate"] {
  display: grid; grid-template-columns: 92px 1fr 34px 34px; gap: 8px; align-items: center; margin-top: 6px; font-size: 12px;
}
[data-secret-guard-panel] [data-sg="rate"] [data-sg="track"] { position: relative; height: 5px; border-radius: 3px; background: var(--v2-border-border-base); }
[data-secret-guard-panel] [data-sg="rate"] [data-sg="track"] > i { position: absolute; inset: 0 auto 0 0; border-radius: 3px; background: var(--c); }
[data-secret-guard-panel] [data-sg="count"] { color: var(--c); font-variant-numeric: tabular-nums; }
[data-secret-guard-panel] [data-sg="average"] { color: var(--v2-text-text-faint); font-variant-numeric: tabular-nums; }
[data-secret-guard-panel] [data-sg="item"] {
  position: relative; display: flex; flex-direction: column; gap: 6px; padding: 10px 12px 10px 15px; overflow: hidden;
  border-radius: 10px; background: var(--v2-background-bg-layer-01);
}
[data-secret-guard-panel] [data-sg="item"]::before {
  content: ""; position: absolute; top: 0; bottom: 0; left: 0; width: 3px; background: var(--sg);
}
[data-secret-guard-panel] [data-sg="tags"] { display: flex; flex-wrap: wrap; gap: 4px; }
[data-secret-guard-panel] [data-sg="tag"] {
  padding: 1px 6px; border-radius: 5px; font-size: 11.5px; font-variant-numeric: tabular-nums;
  color: var(--sg); background: color-mix(in oklch, var(--sg) 14%, transparent);
}
[data-secret-guard-panel] [data-sg="tag"][data-neutral] { color: var(--v2-text-text-muted); background: var(--v2-background-bg-base); }
[data-secret-guard-panel] [data-sg="quote"] {
  margin-top: 6px; padding-left: 8px; border-left: 2px solid var(--v2-border-border-base); color: var(--v2-text-text-muted); font-size: 12px;
}
[data-secret-guard-panel] [data-sg="quote"] small {
  display: block; color: var(--v2-text-text-faint); font-size: 10.5px; letter-spacing: .05em; text-transform: uppercase;
}
[data-secret-guard-panel] table { width: 100%; margin-top: 6px; border-collapse: collapse; font-size: 11.5px; }
[data-secret-guard-panel] td { padding: 2px 4px 2px 0; vertical-align: top; color: var(--v2-text-text-muted); }
[data-secret-guard-panel] td:first-child { color: var(--v2-text-text-base); white-space: nowrap; }
[data-secret-guard-panel] td[data-pass="false"] { color: var(--sg); }
[data-secret-guard-panel] [data-sg="empty"] {
  display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 32px 12px; text-align: center; color: var(--v2-text-text-muted);
}
[data-secret-guard-panel] [data-sg="empty"] b { color: var(--v2-text-text-base); }
`.trim();

const attention = (severity: Severity | undefined) => (severity && severity !== "pass" ? `var(--sg-${severity})` : undefined);

/**
 * Draws the native permission dock and the plugin's pill in a severity color while a request that needs the user
 * is pending, so the eye finds it even in an immersive layout. The pill sums up every pending request; the dock
 * shows one, so it takes a color only when that request is known.
 */
export function attentionCss(pill: Severity | undefined, dock: Severity | undefined): string | undefined {
  const pillColor = attention(pill);
  const dockColor = attention(dock);
  const rules = [
    ...(dockColor ? [`[data-component="dock-prompt"][data-kind="permission"] {
  box-shadow: 0 0 0 1.5px ${dockColor}, 0 0 0 5px color-mix(in oklch, ${dockColor} 18%, transparent),
    0 10px 40px color-mix(in oklch, ${dockColor} 22%, transparent) !important;
}`] : []),
    ...(pillColor ? [`[data-slot="session-plugin-pill"][aria-label^="${PILL_TITLE}"] {
  background: color-mix(in oklch, ${pillColor} 14%, var(--v2-background-bg-layer-01)) !important;
  box-shadow: 0 0 0 1px color-mix(in oklch, ${pillColor} 55%, transparent), 0 0 18px color-mix(in oklch, ${pillColor} 25%, transparent) !important;
  color: ${pillColor};
  font-weight: 600;
}`] : []),
  ];
  return rules.length ? rules.join("\n") : undefined;
}

// ---- Composer pill ----------------------------------------------------------------------------------------------

/** The host mounts pills on the root composer and indexes the session family reactively. */
export function pendingPermissions(session: GuiSession | undefined): PendingPermission[] {
  if (!session?.server.connected) return [];
  const data = session.server.data.session;
  const ids = new Set([session.id, ...data.family(session.id)]);
  return [...ids].flatMap((id) => data.permission.list(id) ?? []);
}

/** `98% · max 10%` for a row's detail; the sentence goes in its label. */
const checkDetail = (check: FailedCheck) => (check.score === undefined ? check.limit : `${check.score} · ${check.limit}`);

export type PillOptions = {
  openHistory?: (session: GuiSession) => void;
  icon?: IconName;
  /** The newest review of the session, so the pill can say that one is running. */
  latest?: (session: GuiSession) => ReviewStatus | undefined;
};

/**
 * Builds the ComposerPill view for pending permission reviews in `session`.
 * When more than one permission is pending, avoids guessing which prompt is
 * active and omits per-request scores from the top-level pill and rows.
 */
export function composerPillView(session: GuiSession | undefined, options: PillOptions = {}): ComposerPillView | undefined {
  if (!session) return undefined;
  const icon = options.icon ?? iconNames(undefined);
  const pending = pendingPermissions(session);
  const reviewed: { request: PendingPermission; review: PromptReview }[] = [];
  for (const request of pending) {
    const review = permissionReview(request);
    if (review) reviewed.push({ request, review });
  }
  const historyRow: ComposerPillRow[] = options.openHistory
    ? [{ id: "open-history", label: "Open review history", icon: icon("guard"), run: () => options.openHistory!(session) }]
    : [];

  if (reviewed.length === 0) {
    const latest = pending.length ? undefined : options.latest?.(session);
    if (!latest || latest.phase === "completed") return undefined;
    const reviewing = `${INDICATORS.reviewing.label} ${latest.action}`;
    return {
      label: `${reviewing}…`,
      icon: icon("severity-reviewing"),
      title: `${PILL_TITLE}${reviewing}`,
      rows: [{ id: "reviewing", label: REVIEWING_PHASES[latest.phase], icon: icon("severity-reviewing") }, ...historyRow],
    };
  }

  if (pending.length === 1 && reviewed.length === 1) {
    const { request, review } = reviewed[0]!;
    const tone = PILL_TONES[review.severity];
    const next = requestNextStep(request.message);
    const rows: ComposerPillRow[] = [
      ...(review.effect ? [{ id: "effect", label: review.effect, icon: icon(`severity-${review.severity}`), tone }] : []),
      ...review.notes.map((note, index) => ({ id: `note-${index}`, label: note, icon: icon(`severity-${review.severity}`), tone })),
      ...review.checks.map((check) => ({
        id: `check-${check.key}`, label: failureSentence(check), icon: icon(`fail-${review.severity}`), tone, detail: checkDetail(check),
      })),
      ...(next ? [{ id: "next", label: nextText(next), icon: icon("next") }] : []),
      ...(review.judge ? [{ id: "judge", label: "Judge", detail: review.judge }] : []),
      ...(request.sessionID !== session.id ? [{ id: "source", label: "Source", detail: "subagent" }] : []),
      ...historyRow,
    ];
    return {
      label: `${review.label} · ${request.action}`,
      icon: icon(`severity-${review.severity}`),
      tone,
      title: `${PILL_TITLE}${review.label} · ${request.action}`,
      rows,
    };
  }

  const top = strongest(reviewed.map((entry) => entry.review.severity))!;
  const count = reviewed.length === pending.length ? `${pending.length} pending` : `${reviewed.length} of ${pending.length} pending reviewed`;
  const rows: ComposerPillRow[] = [
    ...reviewed.map(({ request, review }) => ({
      id: `request-${request.id}`,
      label: `${request.action} · ${review.label}`,
      icon: icon(`severity-${review.severity}`),
      tone: PILL_TONES[review.severity],
      ...(request.sessionID !== session.id ? { detail: "subagent" } : {}),
    })),
    ...historyRow,
  ];
  return {
    label: `${count} · strongest ${INDICATORS[top].label}`,
    icon: icon(`severity-${top}`),
    tone: PILL_TONES[top],
    title: `${PILL_TITLE}${pending.length} requests pending; details appear when one request is active`,
    rows,
  };
}

// ---- Live reviews -----------------------------------------------------------------------------------------------

type Live = { display: ReturnType<typeof createReviewDisplay>; version(sessionID: string): number; dispose(): void };

/** One live review store per server and location, shared by the pill and the panel. */
function createLiveReviews(solid: SolidModule | undefined) {
  const servers = new WeakMap<object, Map<string, Live>>();
  const all = new Set<Live>();
  return {
    get(session: GuiSession): Live | undefined {
      const location = session.location;
      if (!location) return undefined;
      const key = `${location.directory}\n${location.workspaceID ?? ""}`;
      let byLocation = servers.get(session.server.data);
      if (!byLocation) servers.set(session.server.data, byLocation = new Map());
      const existing = byLocation.get(key);
      if (existing) return existing;
      const data = session.server.data;
      // The host's bus drops a listener with the owner that added it, so the store gets an owner of its own.
      const create = (dispose: () => void): Live => {
        const display = createReviewDisplay({
          location,
          data: { listen: (handler) => data.listen?.(handler) ?? (() => {}) },
          client: session.server.client,
          // The desktop app shows reviews in the pill and the panel; it has no toasts for them.
          ui: { toast: { show() {} } },
        });
        // One counter per session, so an update in another session of this location renders nothing.
        type Counter = [() => number, (next: number) => number];
        const versions = new Map<string, Counter>();
        const counter = (sessionID: string): Counter => {
          let signal = versions.get(sessionID);
          if (!signal) {
            let count = 0;
            signal = solid?.createSignal(0) ?? [() => count, (next: number) => (count = next)];
            versions.set(sessionID, signal);
            // The first reader loads the session, so the pill shows a review that started before it attached.
            void display.refresh(sessionID);
          }
          return signal;
        };
        display.onReconnect(() => { for (const id of versions.keys()) void display.refresh(id); });
        display.subscribe((sessionID) => {
          for (const [id, [get, set]] of versions) {
            if (sessionID === undefined || id === sessionID) set(get() + 1);
          }
        });
        return { display, version: (sessionID) => counter(sessionID)[0](), dispose: () => { display.dispose(); dispose(); } };
      };
      const live = solid?.createRoot ? solid.createRoot(create) : create(() => {});
      byLocation.set(key, live);
      all.add(live);
      return live;
    },
    dispose() {
      for (const live of all) live.dispose();
      all.clear();
    },
  };
}

// ---- History panel ----------------------------------------------------------------------------------------------

function relativeTime(ms: number, now = Date.now()): string {
  const seconds = Math.round((now - ms) / 1000);
  if (seconds < 45) return "just now";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  return hours < 24 ? `${hours} h ago` : `${Math.round(hours / 24)} d ago`;
}

const number = (text: string) => Number.parseFloat(text.replace(/[^\d.]/g, "")) || 0;

function createHistoryPanelView(
  solid: SolidModule,
  solidWeb: SolidWebModule,
  live: ReturnType<typeof createLiveReviews>,
  ui: Partial<GuiUi>,
  icon: IconName,
) {
  const el = (component: string, props: Record<string, unknown> = {}) =>
    solid.createComponent(
      solidWeb.Dynamic,
      Object.defineProperties({ component }, Object.getOwnPropertyDescriptors(props)),
    );
  const host = <P extends Record<string, unknown>>(component: ((props: P) => unknown) | undefined, props: P, fallback: () => unknown) =>
    component ? solid.createComponent(component, props) : fallback();
  const glyph = (key: IconKey, size: Size = "normal") =>
    host(ui.Icon, { name: icon(key), size }, () => el("span", { "data-icon": key }));
  const text = (slot: string, children: unknown, extra: Record<string, unknown> = {}) => el("div", { "data-sg": slot, ...extra, children });
  // Live updates render the panel again; keep the disclosures the user opened.
  const opened = new Set<string>();
  const details = (key: string, children: unknown[]) => el("details", {
    open: opened.has(key),
    onToggle: (event: { currentTarget: { open: boolean } }) => {
      if (event.currentTarget.open) opened.add(key);
      else opened.delete(key);
    },
    children,
  });

  function checkList(severity: Severity, checks: readonly FailedCheck[]) {
    return text("checks", checks.map((check) => el("div", {
      "data-sg": "check",
      children: [
        glyph(`fail-${severity}`, "small"),
        el("span", { children: failureSentence(check) }),
        el("span", { "data-sg": "score", children: check.score ?? "" }),
        el("div", {
          "data-sg": "limit",
          children: [
            ...(check.score === undefined ? [] : [el("span", {
              "data-sg": "meter",
              children: [
                el("i", { style: { width: `${Math.min(100, number(check.score))}%` } }),
                el("b", { style: { left: `${Math.min(100, number(check.limit))}%` } }),
              ],
            })]),
            el("span", { children: check.limit }),
          ],
        }),
      ],
    })));
  }

  const explanationQuote = (explanation: ReviewExplanation, judge: string | undefined) => text("quote", [
    el("small", { children: `Judge's explanation${judge ? ` · ${judge}` : ""}` }),
    `${explanation.summary} ${explanation.rationale}`,
  ]);

  function awaiting(session: GuiSession, pending: PendingPermission[], reviews: readonly ReviewStatus[]) {
    const reviewed = pending.flatMap((request) => {
      const review = permissionReview(request);
      return review ? [{ request, review }] : [];
    });
    if (!reviewed.length) return [];
    if (pending.length > 1) {
      const top = strongest(reviewed.map((entry) => entry.review.severity))!;
      return [
        text("section", "Awaiting you"),
        el("div", {
          "data-sg": "now", "data-sg-severity": top,
          children: [
            el("div", { "data-sg": "top", children: [glyph(`severity-${top}`), el("b", { children: `${pending.length} requests pending` })] }),
            text("muted", "Answer them in order. Details appear when one request is active."),
          ],
        }),
      ];
    }
    const { request, review } = reviewed[0]!;
    const next = requestNextStep(request.message);
    const explanation = requestExplanation(request, reviews);
    return [
      text("section", "Awaiting you"),
      el("div", {
        "data-sg": "now", "data-sg-severity": review.severity,
        children: [
          el("div", {
            "data-sg": "top",
            children: [
              glyph(`severity-${review.severity}`),
              el("span", { "data-sg": "label", children: review.label }),
              el("span", { "data-sg": "action", children: request.action }),
              el("span", { "data-sg": "when", children: request.sessionID === session.id ? "" : "subagent" }),
            ],
          }),
          ...(review.effect ? [text("effect", review.effect)] : []),
          ...review.notes.map((note) => el("div", { children: note })),
          ...(explanation ? [explanationQuote(explanation, review.judge)] : []),
          ...(review.checks.length ? [checkList(review.severity, review.checks)] : []),
          ...(next ? [text("next", [glyph("next", "small"), el("span", { children: next })])] : []),
          ...(review.judge && !explanation ? [text("muted", `Judge ${review.judge}`)] : []),
        ],
      }),
    ];
  }

  function totals(summary: ReviewSummary) {
    const shares = outcomeShares(summary);
    const rates = checkRates(summary);
    return [
      text("section", "This session"),
      el("div", {
        "data-sg": "card",
        children: [
          el("div", { "data-sg": "big", children: [el("b", { children: String(summary.reviews) }), el("span", { children: summary.reviews === 1 ? "review" : "reviews" })] }),
          ...(shares.length ? [
            text("bar", shares.map((share) => el("i", { title: `${share.count} ${share.label}`, style: { flex: String(share.count), background: toneVar(share.tone) } }))),
            text("legend", shares.map((share) => el("span", { style: { "--c": toneVar(share.tone) }, children: `${share.count} ${share.label}` }))),
          ] : []),
          rates.length ? details("checks", [
              el("summary", { children: `Checks · pass rate over ${summary.scored} scored` }),
              ...rates.map((rate) => el("div", {
                "data-sg": "rate",
                style: { "--c": toneVar(rate.passed === rate.scored ? "pass" : "warning") },
                children: [
                  el("span", { children: CHECKS[rate.key].name }),
                  el("span", { "data-sg": "track", children: el("i", { style: { width: `${(rate.passed / rate.scored) * 100}%` } }) }),
                  el("span", { "data-sg": "count", children: `${rate.passed}/${rate.scored}` }),
                  el("span", { "data-sg": "average", children: formatPercent(rate.average) }),
                ],
              })),
            ]) : text("muted", "No scored reviews yet."),
        ],
      }),
    ];
  }

  function item(status: ReviewStatus, isAwaiting: boolean) {
    const { indicator, label, review } = reviewIndicator(status);
    const action = el("span", { "data-sg": "action", children: status.rootSessionID ? `${status.action} · subagent` : status.action });
    if (!review) {
      return el("div", {
        "data-sg": "item", "data-sg-severity": "reviewing",
        children: el("div", {
          "data-sg": "top",
          children: [host(ui.Loader, { size: "small" }, () => glyph("severity-reviewing")), el("span", { "data-sg": "label", children: label }), action],
        }),
      });
    }
    const scores = currentJudgment(status);
    const rows = scores ? scoreRows(scores, status.threshold, status.explicitOnly, status.explains, status.consentUnverified) : [];
    const { facts, warnings } = reviewContext(status);
    const context = [...warnings, ...facts];
    const next = reviewNextStep(status);
    const explanation = scores ? status.explanation : undefined;
    return el("div", {
      "data-sg": "item", "data-sg-severity": indicator,
      children: [
        el("div", {
          "data-sg": "top",
          children: [
            glyph(`severity-${indicator}`),
            el("span", { "data-sg": "label", children: label }),
            action,
            isAwaiting ? el("span", { "data-sg": "awaiting", children: "Awaiting you" }) : el("span", { "data-sg": "when", children: relativeTime(status.startedAt) }),
          ],
        }),
        ...(review.effect ? [text("effect", review.effect)] : []),
        ...(review.checks.length ? [text("tags", review.checks.map((check) => el("span", {
          "data-sg": "tag", children: `${MARKS.failed} ${CHECKS[check.key].name} ${check.score ?? check.limit}`,
        })))] : []),
        ...review.notes.map((note) => text("muted", note)),
        ...(context.length ? [text("tags", context.map((fact) => el("span", { "data-sg": "tag", "data-neutral": "", children: fact })))] : []),
        ...(next ? [text("next", [glyph("next", "small"), el("span", { children: next })])] : []),
        ...(rows.length || explanation ? [details(`review-${status.reviewID}`, [
            el("summary", { children: "Details" }),
            ...(explanation ? [explanationQuote(explanation, status.judge)] : []),
            ...(rows.length ? [el("table", {
              children: el("tbody", {
                children: rows.map((row) => el("tr", {
                  children: [
                    el("td", { children: row.label }),
                    el("td", { "data-pass": String(row.pass), children: row.score }),
                    el("td", { children: row.required }),
                  ],
                })),
              }),
            })] : []),
          ])] : []),
      ],
    });
  }

  return function ReviewHistoryPanel(props: { readonly session: GuiSession }) {
    const [state, setState] = solid.createSignal<{ readonly status: "loading" | "ready" } | { readonly status: "error"; readonly code: string }>({ status: "loading" });
    const [tick, setTick] = solid.createSignal(0);

    solid.createEffect(() => {
      const session = props.session;
      tick();
      const current = live.get(session);
      if (!session.server.connected || !current) {
        setState({ status: "error", code: "unavailable" });
        return;
      }
      let active = true;
      setState((previous) => (previous.status === "ready" ? previous : { status: "loading" }));
      void current.display.refresh(session.id).then((result) => {
        if (!active || (!result.ok && result.code === "cancelled")) return;
        setState(result.ok ? { status: "ready" } : { status: "error", code: result.code });
      });
      const stop = current.display.onReconnect(() => setTick((value) => value + 1));
      solid.onCleanup(() => {
        active = false;
        stop();
      });
    });

    const header = (summary: ReviewSummary | undefined, latest: ReviewStatus | undefined) => {
      const source = summary ?? latest;
      return el("div", {
        "data-sg": "head",
        children: [
          glyph("guard"),
          el("h3", { "data-sg": "title", children: PANEL_TITLE }),
          ...(source ? [
            el("span", { "data-sg": "mode", "data-mode": source.mode, children: source.mode }),
            el("span", {
              "data-sg": "limits",
              children: `≥${formatPercent(positiveThreshold(source.threshold, latest?.explains))} · ≤${formatPercent(negativeThreshold(source.threshold))}`,
            }),
          ] : []),
          el("span", {
            "data-sg": "refresh",
            get children() {
              const refresh = () => setTick((value) => value + 1);
              const button = host(ui.IconButton, {
                icon: "outline-rotate-clockwise", label: "Refresh review history", onClick: refresh,
                get busy() { return state().status === "loading"; },
              }, () => el("button", { type: "button", onClick: refresh, children: "Refresh" }));
              return ui.Tooltip ? solid.createComponent(ui.Tooltip, { value: "Refresh", placement: "bottom", children: button }) : button;
            },
          }),
        ],
      });
    };

    return el("div", {
      "data-secret-guard-panel": "",
      get children() {
        const session = props.session;
        const current = state();
        const entry = live.get(session);
        entry?.version(session.id);
        const reviews = entry?.display.snapshot(session.id) ?? [];
        const summary = entry?.display.summary(session.id);
        const latest = reviews[0];
        const pending = pendingPermissions(session);
        const head = header(summary, latest);
        if (current.status === "loading" && !reviews.length && !summary) {
          return [head, host(ui.Loader, { size: "large" }, () => text("notice", "Loading review history…"))];
        }
        const notice = current.status === "error"
          ? [text("notice", current.code === "rpc.unavailable" ? "Permission review is not active on this server." :
            `Review history unavailable (${current.code})${reviews.length || summary ? "; showing cached data" : ""}.`)]
          : [];
        if (!summary && !reviews.length && !pending.length) {
          return [head, ...notice, ...(current.status === "error" ? [] : [el("div", {
            "data-sg": "empty",
            children: [
              glyph("guard", "large"),
              el("b", { children: "No reviews yet" }),
              el("span", { children: "When the agent asks for permission, Guard checks the request and shows its verdict here and above the prompt." }),
            ],
          })])];
        }
        const now = awaiting(session, pending, reviews);
        const isAwaiting = (status: ReviewStatus) => status.applied === "ask" && pending.some((request) => matchesReview(request, status));
        // A review awaiting you stays in Recent, which also has its score table.
        return [
          head,
          ...notice,
          ...now,
          ...(summary ? totals(summary) : []),
          ...(reviews.length ? [text("section", "Recent"), ...reviews.map((status) => item(status, isAwaiting(status)))] : []),
        ];
      },
    });
  };
}

// ---- Setup ------------------------------------------------------------------------------------------------------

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

export function setupGui(ctx: GuiContext, hostModules?: GuiHostModules): () => void {
  const modules = hostModules ?? loadHostModules();
  const gui = modules.gui;
  const disposers: (() => void)[] = [];
  const add = <T>(registry: unknown, item: T | (() => T | undefined)) => {
    if (!registry) return;
    disposers.push(ctx.add(registry, item));
  };
  const icon = iconNames(ctx.icons);
  const live = createLiveReviews(modules.solid);
  disposers.push(() => live.dispose());

  const panelKey = `${ctx.id}:${PANEL_TAB_ID}`;
  const canRenderPanel = Boolean(gui?.Panel && modules.solid && modules.solidWeb);
  const openHistory =
    canRenderPanel && ctx.layout?.open
      ? (session: GuiSession) => ctx.layout!.open(panelKey, session, { tab: "open" })
      : undefined;
  const latest = (session: GuiSession) => {
    const entry = live.get(session);
    entry?.version(session.id);
    return entry?.display.snapshot(session.id)[0];
  };

  if (gui?.Style) {
    add(gui.Style, TOKENS_CSS);
    add(gui.Style, () => {
      const pending = pendingPermissions(ctx.sessions?.current());
      const severities = pending.flatMap((request) => permissionReview(request)?.severity ?? []);
      return attentionCss(strongest(severities), pending.length === 1 ? severities[0] : undefined);
    });
  }

  if (gui?.ComposerPill) {
    add(gui.ComposerPill, {
      id: "permission-review",
      show: (input: { readonly session: GuiSession }) => composerPillView(input.session, { openHistory, icon, latest }),
    });
  }

  if (canRenderPanel && modules.solid && modules.solidWeb) {
    if (gui?.Style) add(gui.Style, PANEL_CSS);

    const tab: GuiPanelTab = {
      id: PANEL_TAB_ID,
      title: PANEL_TITLE,
      closable: "compact",
    };
    const HistoryView = createHistoryPanelView(modules.solid, modules.solidWeb, live, ctx.ui ?? {}, icon);

    add(gui!.Panel, {
      id: PANEL_TAB_ID,
      region: "side",
      mobile: { kind: "drawer", order: 100, title: PANEL_TITLE, icon: icon("guard") },
      width: "narrow",
      list: (input: { readonly open: readonly string[] }) => (input.open.includes(PANEL_TAB_ID) ? [tab] : []),
      render: (props: { readonly session: GuiSession }) => modules.solid!.createComponent(HistoryView, props),
    });

    if (gui?.MenuItem && openHistory) {
      add(gui.MenuItem, () => {
        const session = ctx.sessions?.current();
        return {
          menu: "session.panel" as const,
          id: PANEL_TAB_ID,
          title: "Guard review history",
          icon: icon("guard"),
          opened: Boolean(session && ctx.layout?.state && ctx.layout.state(panelKey, session) !== "closed"),
          run: () => {
            const active = ctx.sessions?.current();
            if (active) openHistory(active);
          },
        };
      });
    }

    if (gui?.Command && openHistory) {
      add(gui.Command, () => {
        const session = ctx.sessions?.current();
        return {
          id: PANEL_TAB_ID,
          title: "Open Guard review history",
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
  icons: ICONS,
  setup: setupGui,
};
