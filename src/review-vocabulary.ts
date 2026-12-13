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

/** Auto mode applies a pass, so it reads as done; observe mode leaves the decision to the user. */
export const severityLabel = (severity: Severity, mode?: "observe" | "auto") =>
  severity === "pass" && mode === "auto" ? "Approved" : INDICATORS[severity].label;

export const strongest = (severities: readonly Severity[]): Severity | undefined =>
  SEVERITIES.find((severity) => severities.includes(severity));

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

/** OpenCode toasts have four colors; the warning and confirmation tiers share one. */
export const TOAST_VARIANTS: Readonly<Record<Indicator, "error" | "warning" | "info" | "success">> = {
  high: "error", warning: "warning", confirm: "warning", unavailable: "info", pass: "success", reviewing: "info",
};

/** Terminal colors: theme feedback colors, plus `caution`, an orange between error and warning. */
export type Tone = "base" | "muted" | "faint" | "error" | "caution" | "warning" | "success" | "info";
export const TONES: Readonly<Record<Indicator, Tone>> = {
  high: "error", warning: "caution", confirm: "warning", unavailable: "muted", pass: "success", reviewing: "info",
};
