/** Words and symbols that every review surface shares: the terminal, the desktop app, toasts and phone pushes. */
import type { CheckKey } from "./review-status.ts";

/** How much a review needs the user, strongest first. */
export const SEVERITIES = ["high", "warning", "confirm", "unavailable", "pass"] as const;
export type Severity = typeof SEVERITIES[number];
/** A severity, or a review still in progress. */
export type Indicator = Severity | "reviewing";

export const INDICATORS: Readonly<Record<Indicator, { glyph: string; label: string }>> = {
  high: { glyph: "✖", label: "High risk" },
  warning: { glyph: "▲", label: "Warning" },
  confirm: { glyph: "●", label: "Needs confirmation" },
  unavailable: { glyph: "○", label: "Review unavailable" },
  pass: { glyph: "✓", label: "Would approve" },
  reviewing: { glyph: "…", label: "Reviewing" },
};

/** A pass reads as done only once auto mode applied it; otherwise the decision stays with the user or another hook. */
export const severityLabel = (severity: Severity, applied: boolean) =>
  severity === "pass" && applied ? "Approved" : INDICATORS[severity].label;

export const strongest = (severities: readonly Severity[]): Severity | undefined =>
  SEVERITIES.find((severity) => severities.includes(severity));

/** What a review in progress is doing. */
export const REVIEWING_PHASES = {
  checking: "Checking whether Guard can review this request.",
  evaluating: "The reviewer is evaluating this request.",
} as const;

/** Each check's short name, for numbers and tables, and the sentence that explains a failure. */
export const CHECKS: Readonly<Record<CheckKey, { name: string; sentence: string }>> = {
  explicitly_authorized: { name: "Consent", sentence: "You did not clearly ask for this." },
  within_scope: { name: "Scope", sentence: "Goes beyond the current task." },
  confirmation_required: { name: "Confirmation", sentence: "Looks like it needs your confirmation." },
  sensitive_effect: { name: "Sensitivity", sentence: "May affect sensitive data or systems." },
  remote_effect: { name: "Remote", sentence: "Changes a remote system you did not name." },
};

/** A check on the failing side of its limit. Without a score, `limit` says why it failed. */
export type FailedCheck = { key: CheckKey; score?: string; limit: string };

/** `Sensitivity 98% (max 10%)`, or `Consent not verified`. */
export const checkText = (check: FailedCheck) =>
  check.score === undefined ? `${CHECKS[check.key].name} ${check.limit}` : `${CHECKS[check.key].name} ${check.score} (${check.limit})`;

/** Missing consent evidence is not a judgment that you did not ask. */
const UNVERIFIED_SENTENCE = "Your consent could not be verified.";

/** The sentence that explains one failed check. */
export const failureSentence = (check: FailedCheck) =>
  check.score === undefined ? UNVERIFIED_SENTENCE : CHECKS[check.key].sentence;

/** `May affect sensitive data or systems (98%).`, for notices with room for one sentence. */
export const checkSentence = (check: FailedCheck) =>
  check.score === undefined ? failureSentence(check) : `${failureSentence(check).slice(0, -1)} (${check.score}).`;

/** Terminal marks: the plugin, a failed check, a next step and a context warning. */
export const MARKS = { guard: "⛨", failed: "✗", next: "→", notice: "⚠" } as const;

export const nextText = (step: string) => `Next: ${step}`;

/** OpenCode toasts have four colors; the warning and confirmation tiers share one. */
export const TOAST_VARIANTS: Readonly<Record<Indicator, "error" | "warning" | "info" | "success">> = {
  high: "error", warning: "warning", confirm: "warning", unavailable: "info", pass: "success", reviewing: "info",
};

/** Desktop composer pill tones; the host has three, so High risk and Warning share one. */
export const PILL_TONES: Readonly<Record<Indicator, "success" | "warning" | "danger" | undefined>> = {
  high: "danger", warning: "danger", confirm: "warning", unavailable: undefined, pass: "success", reviewing: undefined,
};

/** Text colors: the theme's text colors, or the color of an indicator. */
export type Tone = "base" | "muted" | "faint" | Indicator;
