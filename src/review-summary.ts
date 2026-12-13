/** Per-session review totals and the sidebar layout built from them. */
import { nextStep } from "./review-notes.ts";
import { historyExplanation, reviewPrompt } from "./review-prompt.ts";
import {
  authorizationScore, changeText, CHECK_KEYS, formatPercent, MAX_REVIEW_STATUSES, negativeThreshold, parseReviewStatus,
  parseScores, positiveThreshold, SCORE_KEYS, scorePasses,
  type CheckKey, type ReviewAvailability, type ReviewScores, type ReviewStatus,
} from "./review-status.ts";
import { CHECKS, INDICATORS, TONES, type Indicator, type Tone } from "./review-vocabulary.ts";

export type ReviewOutcome = "approved" | "manual" | "skipped" | "failed";

export type SkipCount = { reason: string; count: number };

export type ReviewSummary = {
  sessionID: string;
  workspaceID: string | null;
  mode: "observe" | "auto";
  threshold: number;
  reviews: number;
  approved: number;
  manual: number;
  skipped: number;
  failed: number;
  scored: number;
  /** Asks that passed the action and call checks. */
  eligible: number;
  /** Passing judgments that code cancelled, such as `context-changed`; counted in `manual`. */
  invalidated: number;
  /** Reviews that ran the restriction screen. */
  screens: number;
  /** Skipped reviews by reason, most frequent first; at most MAX_SKIP_REASONS, the rest under `other`. */
  skips: SkipCount[];
  /** Present only when `scored` is above zero. */
  average?: ReviewScores;
  /** Average of the authorization score that each review compared; present with `average`. */
  authorization?: number;
  passed: Record<CheckKey, number>;
};

export const MAX_SKIP_REASONS = 12;
const OTHER_REASON = "other";

const OUTCOMES: readonly ReviewOutcome[] = ["approved", "manual", "skipped", "failed"];
const COUNTS = ["eligible", "invalidated", "screens"] as const;
const reasonPattern = /^[a-z0-9-]{1,60}$/;

const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const probability = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
const checkMap = <T>(make: (key: CheckKey) => T) =>
  Object.fromEntries(CHECK_KEYS.map((key) => [key, make(key)])) as Record<CheckKey, T>;
const scoreMap = <T>(make: (key: keyof ReviewScores) => T) =>
  Object.fromEntries(SCORE_KEYS.map((key) => [key, make(key)])) as Record<keyof ReviewScores, T>;

/** Undefined until the review completes. */
export function reviewOutcome(status: ReviewStatus): ReviewOutcome | undefined {
  if (status.phase !== "completed") return undefined;
  if (!status.modelCalled) return "skipped";
  if (!status.scores) return "failed";
  return status.reason === "model-approved" ? "approved" : "manual";
}

/** Running totals that outlive the bounded status store. Memory only, like the statuses. */
export function createReviewSummaryStore() {
  type Totals = Omit<ReviewSummary, "average" | "authorization" | "skips"> &
    { sums: ReviewScores; authorizationSum: number; skipCounts: Map<string, number> };
  const sessions = new Map<string, Totals>();
  const view = (totals: Totals): ReviewSummary => {
    const { sums, authorizationSum, skipCounts, ...rest } = totals;
    const skips = [...skipCounts].map(([reason, value]) => ({ reason, count: value }))
      .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason));
    return structuredClone({
      ...rest,
      skips,
      ...(totals.scored ? {
        average: scoreMap((key) => Math.min(1, sums[key] / totals.scored)),
        authorization: Math.min(1, authorizationSum / totals.scored),
      } : {}),
    });
  };
  return {
    /** Counts each completed status once; the caller passes only new completions. */
    add(status: ReviewStatus, sessionID = status.sessionID): ReviewSummary | undefined {
      const outcome = reviewOutcome(status);
      if (!outcome) return undefined;
      let totals = sessions.get(sessionID);
      if (totals && totals.workspaceID !== status.workspaceID) return undefined;
      sessions.delete(sessionID);
      totals ??= {
        sessionID, workspaceID: status.workspaceID, mode: status.mode, threshold: status.threshold,
        reviews: 0, approved: 0, manual: 0, skipped: 0, failed: 0, scored: 0, eligible: 0, invalidated: 0, screens: 0,
        sums: scoreMap(() => 0), authorizationSum: 0, passed: checkMap(() => 0), skipCounts: new Map(),
      };
      totals.mode = status.mode;
      totals.threshold = status.threshold;
      totals.reviews++;
      totals[outcome]++;
      if (status.eligible) totals.eligible++;
      if (status.screened) totals.screens++;
      if (outcome === "manual" && status.proposed === "allow") totals.invalidated++;
      if (outcome === "skipped") {
        const known = totals.skipCounts.has(status.reason!) || totals.skipCounts.size < MAX_SKIP_REASONS - 1;
        const reason = known ? status.reason! : OTHER_REASON;
        totals.skipCounts.set(reason, (totals.skipCounts.get(reason) ?? 0) + 1);
      }
      if (status.scores) {
        totals.scored++;
        const passes = scorePasses(status.scores, status.threshold, status.explicitOnly, status.explains, status.consentUnverified);
        for (const key of SCORE_KEYS) totals.sums[key] += status.scores[key];
        totals.authorizationSum += authorizationScore(status.scores, status.threshold, status.explicitOnly);
        for (const key of CHECK_KEYS) if (passes[key]) totals.passed[key]++;
      }
      // Reinsertion keeps the most recently active session last.
      sessions.set(sessionID, totals);
      if (sessions.size > MAX_REVIEW_STATUSES) sessions.delete(sessions.keys().next().value!);
      return view(totals);
    },
    get(sessionID: string): ReviewSummary | undefined {
      const totals = sessions.get(sessionID);
      return totals && view(totals);
    },
    clear() { sessions.clear(); },
  };
}

function parseSkips(value: unknown, skipped: number): SkipCount[] | undefined {
  if (!Array.isArray(value) || value.length > MAX_SKIP_REASONS) return undefined;
  const skips: SkipCount[] = [];
  for (const entry of value) {
    if (!record(entry) || typeof entry.reason !== "string" || !reasonPattern.test(entry.reason) ||
      !count(entry.count) || entry.count === 0 || skips.some((skip) => skip.reason === entry.reason)) return undefined;
    skips.push({ reason: entry.reason, count: entry.count });
  }
  return skips.reduce((total, skip) => total + skip.count, 0) === skipped ? skips : undefined;
}

/** Strips unknown fields and rejects totals that do not add up. */
export function parseReviewSummary(value: unknown): ReviewSummary | undefined {
  if (!record(value) || !record(value.passed)) return undefined;
  // Reuse the status rules for identifiers, mode and threshold.
  const identity = parseReviewStatus({
    reviewID: "summary", sessionID: value.sessionID, workspaceID: value.workspaceID, messageID: null, callID: null,
    action: "summary", mode: value.mode, phase: "checking", modelCalled: false, startedAt: 0, elapsedMs: 0,
    threshold: value.threshold,
  });
  if (!identity) return undefined;
  const average = value.average === undefined ? undefined : parseScores(value.average);
  const authorization = value.authorization;
  const { reviews, scored, passed } = value;
  if (!count(reviews) || !count(scored) || scored > reviews || !OUTCOMES.every((outcome) => count(value[outcome])) ||
    OUTCOMES.reduce((total, outcome) => total + (value[outcome] as number), 0) !== reviews ||
    !CHECK_KEYS.every((key) => count(passed[key]) && passed[key] <= scored) ||
    !COUNTS.every((key) => count(value[key]) && value[key] <= reviews) ||
    (value.invalidated as number) > (value.manual as number) ||
    (value.average !== undefined && !average) || (scored > 0) !== (average !== undefined) ||
    (average ? !probability(authorization) : authorization !== undefined)) return undefined;
  const skips = parseSkips(value.skips, value.skipped as number);
  if (!skips) return undefined;
  return {
    sessionID: identity.sessionID, workspaceID: identity.workspaceID, mode: identity.mode, threshold: identity.threshold,
    reviews, approved: value.approved as number, manual: value.manual as number,
    skipped: value.skipped as number, failed: value.failed as number, scored,
    eligible: value.eligible as number, invalidated: value.invalidated as number, screens: value.screens as number,
    skips,
    ...(average ? { average, authorization: authorization as number } : {}),
    passed: checkMap((key) => passed[key] as number),
  };
}

/**
 * One run of text. `badge` inverts it onto its tone's color, for what needs the user now;
 * `soft` puts it on a tint of its tone, for a quieter label.
 */
export type Segment = { text: string; tone: Tone; style?: "bold" | "badge" | "soft" };
/** One terminal line; a blank line has no segments. */
export type PanelLine = Segment[];
export type PanelSection = {
  /** Title, mode and limits. */
  header: PanelLine;
  /** The current state, shown beside the header while the section is collapsed. */
  collapsed: PanelLine;
  /** About the section itself: no reviews yet, or status that could not load. */
  notices: PanelLine[];
  /** The review in progress, else the newest one; its details are indented. */
  latest?: { head: PanelLine; details: PanelLine[] };
  /** Outcomes this session. */
  totals: PanelLine[];
  /** Pass rates by check, behind their own toggle. */
  checks?: { title: PanelLine; rows: PanelLine[] };
};

/** The sidebar is 42 columns wide; its padding leaves 37. */
const OUTCOME_CELLS = 32;
const CHECK_CELLS = 10;
const NAME_WIDTH = 13;
const percent = (value: number) => `${Math.round(value * 100)}%`;
const reviewCount = (reviews: number) => `${reviews} ${reviews === 1 ? "review" : "reviews"}`;

function clockTime(ms: number): string {
  const date = new Date(ms);
  return `${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}`;
}

/** The glyph, label and tone that sum up one review. */
export function reviewIndicator(status: ReviewStatus): { indicator: Indicator; label: string } {
  if (status.phase !== "completed") return { indicator: "reviewing", label: INDICATORS.reviewing.label };
  const { severity, label } = reviewPrompt(status);
  return { indicator: severity, label };
}

function latestLines(status: ReviewStatus, awaiting: boolean, clock: (ms: number) => string): NonNullable<PanelSection["latest"]> {
  const { indicator, label } = reviewIndicator(status);
  const tone = TONES[indicator];
  const head: PanelLine = [
    { text: `${INDICATORS[indicator].glyph} ${label}`, tone, style: "bold" },
    { text: ` · ${status.action}${status.rootSessionID ? " · subagent" : ""} · ${clock(status.startedAt)}`, tone: "muted" },
  ];
  const details: PanelLine[] = [];
  const detail = (...segments: Segment[]) => details.push(segments);
  if (awaiting) detail({ text: " AWAITING YOU ", tone, style: "badge" });
  if (status.phase === "completed") {
    const review = reviewPrompt(status);
    if (review.effect) detail({ text: review.effect, tone });
    for (let index = 0; index < review.checks.length; index += 2) {
      detail(...review.checks.slice(index, index + 2).flatMap((check, column) => [
        { text: `${column ? "  " : ""}✗ `, tone },
        { text: `${CHECKS[check.key].name} ${check.score ?? check.limit}`, tone: "base" as const },
      ]));
    }
    for (const note of review.notes) detail({ text: note, tone: "base" });
  }
  const facts = [changeText(status), status.related ? "Related target" : undefined].filter(Boolean);
  if (facts.length) detail({ text: facts.join(" · "), tone: "muted" });
  const warnings = [
    ...(status.contextWarnings?.compacted ? ["compacted context"] : []),
    ...(status.contextWarnings?.outside_project ? ["outside-project access"] : []),
  ];
  if (warnings.length) detail({ text: `⚠ ${warnings.join(" · ")}`, tone: "warning" });
  const next = status.reason ? nextStep(status.reason) : undefined;
  if (next) detail({ text: `→ Next: ${next}`, tone: "warning" });
  if (status.judge && status.phase === "completed") detail({ text: `Judge ${status.judge}`, tone: "faint" });
  const explanation = historyExplanation(status);
  if (explanation) detail({ text: explanation, tone: "muted" });
  return { head, details };
}

/** Cells for each count, at least one for a count above zero, adding up to `cells`. */
function shares(counts: number[], cells: number): number[] {
  const sum = (values: number[]) => values.reduce((total, value) => total + value, 0);
  const total = sum(counts);
  const result = counts.map((value) => (value > 0 ? Math.max(1, Math.round((value / total) * cells)) : 0));
  // The largest share absorbs the rounding.
  result[result.indexOf(Math.max(...result))]! += cells - sum(result);
  return result;
}

/** The outcomes a session has, in display order, with their labels and tones. */
export function outcomeShares(summary: ReviewSummary): { outcome: ReviewOutcome; count: number; label: string; tone: Tone }[] {
  const outcomes: [ReviewOutcome, string, Tone][] = [
    ["approved", summary.mode === "auto" ? "approved" : "would approve", "success"],
    ["manual", "manual", "caution"], ["skipped", "skipped", "faint"], ["failed", "failed", "error"],
  ];
  return outcomes.filter(([outcome]) => summary[outcome] > 0)
    .map(([outcome, label, tone]) => ({ outcome, count: summary[outcome], label, tone }));
}

/** How often each check passed, and its average score; empty before the first scored review. */
export function checkRates(summary: ReviewSummary): { key: CheckKey; passed: number; scored: number; average: number }[] {
  const average = summary.average;
  if (!average || !summary.scored) return [];
  return CHECK_KEYS.map((key) => ({
    key, passed: summary.passed[key], scored: summary.scored,
    average: key === "explicitly_authorized" ? summary.authorization ?? average[key] : average[key],
  }));
}

function totalLines(summary: ReviewSummary): PanelLine[] {
  const shown = outcomeShares(summary);
  const cells = shares(shown.map((share) => share.count), OUTCOME_CELLS);
  return [
    [{ text: reviewCount(summary.reviews), tone: "base", style: "bold" }, { text: " this session", tone: "faint" }],
    ...(shown.length ? [
      shown.map(({ tone }, index) => ({ text: "█".repeat(cells[index]!), tone })),
      shown.flatMap(({ count, label, tone }, index) => [
        ...(index ? [{ text: "  ", tone: "faint" as const }] : []), { text: `${count} ${label}`, tone },
      ]),
    ] : []),
  ];
}

function checkRows(summary: ReviewSummary): PanelLine[] {
  return checkRates(summary).map(({ key, passed, scored, average }) => {
    const filled = Math.round((passed / scored) * CHECK_CELLS);
    const tone: Tone = passed === scored ? "success" : "caution";
    return [
      { text: `  ${CHECKS[key].name.padEnd(NAME_WIDTH)}`, tone: "base" },
      { text: "━".repeat(filled), tone },
      { text: "━".repeat(CHECK_CELLS - filled), tone: "faint" },
      { text: ` ${passed}/${scored}`, tone },
      { text: ` ${percent(average)}`, tone: "faint" },
    ];
  });
}

function collapsedState(summary: ReviewSummary | undefined, latest: ReviewStatus | undefined, failure: string | undefined): PanelLine {
  const count: Segment[] = summary ? [{ text: ` · ${reviewCount(summary.reviews)}`, tone: "muted" }] : [];
  if (latest?.phase !== "completed" && latest) {
    return [{ text: `${INDICATORS.reviewing.glyph} reviewing ${latest.action}`, tone: "info" }, ...count];
  }
  if (failure !== undefined) return [{ text: "unavailable", tone: "warning" }, ...count];
  if (!latest) return summary ? [{ text: reviewCount(summary.reviews), tone: "muted" }] : [{ text: "no reviews", tone: "muted" }];
  const { indicator, label } = reviewIndicator(latest);
  return [{ text: `${INDICATORS[indicator].glyph} ${label}`, tone: TONES[indicator] }, ...count];
}

/**
 * Collapsible sidebar section; undefined hides it. With nothing to show, pending
 * and `rpc.unavailable` stay hidden, because a reviewer that is off registers no RPC.
 * `latest` is the newest in-progress status, otherwise the newest completed one;
 * `awaiting` says that a pending request shows it.
 */
export function panelSection(
  summary: ReviewSummary | undefined,
  latest: ReviewStatus | undefined,
  availability: ReviewAvailability,
  awaiting = false,
  clock: (ms: number) => string = clockTime,
): PanelSection | undefined {
  const failure = availability?.ok === false ? availability.code : undefined;
  const empty = !summary && !latest;
  if (empty && (availability === undefined || failure === "rpc.unavailable")) return undefined;
  const source = summary ?? latest;
  const header: PanelLine = [{ text: "⛨ Guard", tone: "base", style: "bold" }];
  if (source) {
    // The text API relaxes the positive limit; the latest status says whether it applies.
    const limits = `≥${formatPercent(positiveThreshold(source.threshold, latest?.explains))} ≤${formatPercent(negativeThreshold(source.threshold))}`;
    header.push(
      { text: " ", tone: "base" },
      { text: ` ${source.mode.toUpperCase()} `, tone: source.mode === "auto" ? "info" : "warning", style: "soft" },
      { text: ` ${limits}`, tone: "faint" },
    );
  }
  const notices: PanelLine[] = [];
  if (failure !== undefined) {
    notices.push([{ text: `⚠ Status unavailable (${failure})`, tone: "warning" }, ...(empty ? [] : [{ text: "; showing cached data", tone: "muted" as const }])]);
  }
  if (empty && failure === undefined) notices.push([{ text: "No reviews in this session yet.", tone: "muted" }]);
  const totals = summary ? totalLines(summary) : [];
  if (summary && !summary.average) totals.push([{ text: "No scored reviews yet.", tone: "muted" }]);
  return {
    header, collapsed: collapsedState(summary, latest, failure), notices, totals,
    ...(latest ? { latest: latestLines(latest, awaiting, clock) } : {}),
    ...(summary?.average ? {
      checks: {
        title: [{ text: "Checks", tone: "base" }, { text: ` · pass rate over ${summary.scored} scored`, tone: "faint" }],
        rows: checkRows(summary),
      },
    } : {}),
  };
}

export const lineText = (line: PanelLine) => line.map((segment) => segment.text).join("");
