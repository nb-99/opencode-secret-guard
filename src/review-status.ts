/**
 * Review status shared by the server and terminal plugin. Only the optional
 * text-API explanation carries content: model-written text about the action.
 */
import { guidanceFor } from "./review-notes.ts";
import type { ReviewToasts } from "./policy.ts";
export type ReviewScores = {
  explicitly_authorized: number;
  within_scope: number;
  confirmation_required: number;
  sensitive_effect: number;
  remote_effect: number;
  named_by_user: number;
  read_only: number;
  local_reversible: number;
};

export const SCORE_KEYS: readonly (keyof ReviewScores)[] = [
  "explicitly_authorized", "within_scope", "confirmation_required", "sensitive_effect", "remote_effect", "named_by_user",
  "read_only", "local_reversible",
];

/**
 * The approval checks. `named_by_user` only lifts `remote_effect`, and
 * `read_only` and `local_reversible` only lift `explicitly_authorized`.
 */
export type CheckKey = Exclude<keyof ReviewScores, "named_by_user" | "read_only" | "local_reversible">;
export const CHECK_KEYS: readonly CheckKey[] = [
  "explicitly_authorized", "within_scope", "confirmation_required", "sensitive_effect", "remote_effect",
];

/**
 * Why an action needs no further authorization: the user asked for it, or it
 * only reads, or its changes stay local and can be undone. A remote effect
 * always needs the user's request. The other checks apply to all three.
 * `explicitOnly` marks an action that code found needs the user's request:
 * unrelated external access, or a command it cannot show to be free of commits,
 * deletes, remote writes and hidden commands.
 */
export type ApprovalBasis = "explicit" | "read-only" | "local-reversible";

/**
 * Positive threshold for `text` API answers. Chat models self-report quantized
 * scores and routinely write 0.80-0.88 for clear yes answers; negative safety
 * checks (`confirmation_required`, `sensitive_effect`, `remote_effect`) keep
 * the strict `negativeThreshold(threshold)`.
 */
export function positiveThreshold(threshold: number, explains = false): number {
  if (!explains) return threshold;
  const digits = threshold.toString().split(".")[1]?.length ?? 0;
  const margin = negativeThreshold(threshold);
  const relaxed = Number((1 - 2 * margin).toFixed(digits));
  const floor = Number(((threshold + 0.5) / 2).toFixed(Math.max(digits, 4)));
  return Math.max(floor, relaxed);
}

export function approvalBasis(scores: ReviewScores, threshold: number, explicitOnly = false, explains = false, supported = true): ApprovalBasis | undefined {
  const positive = positiveThreshold(threshold, explains);
  if (!explicitOnly && scores.remote_effect <= negativeThreshold(threshold)) {
    if (scores.read_only >= positive) return "read-only";
    if (scores.local_reversible >= positive) return "local-reversible";
  }
  return supported && scores.explicitly_authorized >= positive ? "explicit" : undefined;
}

/** The score that `approvalBasis` compares with the threshold. */
export function authorizationScore(scores: ReviewScores, threshold: number, explicitOnly = false): number {
  if (explicitOnly || scores.remote_effect > negativeThreshold(threshold)) return scores.explicitly_authorized;
  return Math.max(scores.explicitly_authorized, scores.read_only, scores.local_reversible);
}

/** The text API's short, display-only account of its judgment. It never affects a decision. */
export type ReviewExplanation = { summary: string; rationale: string };

export const PUSH_WARNINGS = ["force", "force-default", "delete", "different-upstream"] as const;
export type PushWarning = typeof PUSH_WARNINGS[number];

/** A short model name, never an endpoint, filesystem path or provider configuration. */
export const judgeName = (model: string) => {
  const name = model.split("/").at(-1);
  return name && /^[a-zA-Z0-9][a-zA-Z0-9_.:#-]{0,47}$/.test(name) ? name : undefined;
};

/** Sized for two to three lines each in OpenCode's 60-column toast. */
export const MAX_SUMMARY_CHARS = 100;
export const MAX_RATIONALE_CHARS = 140;
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u;

/**
 * Model text as one plain line of at most `limit` UTF-16 units, cut with an
 * ellipsis. Control, format, private-use and unassigned characters, such as
 * terminal escapes, become spaces.
 */
export function explanationText(value: unknown, limit: number): string | undefined {
  if (typeof value !== "string") return undefined;
  const text = value.replace(new RegExp(UNPRINTABLE.source, "gu"), " ").replace(/\s+/g, " ").trim();
  if (!text) return undefined;
  if (text.length <= limit) return text;
  let cut = "";
  for (const char of text) {
    if (cut.length + char.length > limit - 1) break;
    cut += char;
  }
  const word = cut.lastIndexOf(" ");
  return `${(word > limit / 2 ? cut.slice(0, word) : cut).trimEnd()}…`;
}

const explanationField = (value: unknown, limit: number): value is string =>
  typeof value === "string" && value.length > 0 && value.length <= limit && explanationText(value, limit) === value;

export type ReviewStatus = {
  reviewID: string;
  sessionID: string;
  /** Root session for a subagent review; absent for root-session reviews. */
  rootSessionID?: string;
  workspaceID: string | null;
  messageID: string | null;
  callID: string | null;
  action: string;
  mode: "observe" | "auto";
  phase: "checking" | "evaluating" | "completed";
  modelCalled: boolean;
  judge?: string;
  pushWarning?: PushWarning;
  startedAt: number;
  elapsedMs: number;
  threshold: number;
  /** The `text` API: the model explains its judgment, so its toasts show no score placeholders. */
  explains?: boolean;
  /** The `toasts` setting; absent means "all". */
  toasts?: ReviewToasts;
  proposed?: "allow" | "ask";
  applied?: "allow" | "ask" | "deny";
  reason?: string;
  scores?: ReviewScores;
  explanation?: ReviewExplanation;
  contextWarnings?: { compacted: boolean; outside_project: boolean };
  /** Only the user's request can authorize this action; see `approvalBasis`. */
  explicitOnly?: boolean;
  /** Consent evidence failed, possibly alongside other checks. */
  consentUnverified?: boolean;
  /** The ask passed the action and call checks, so its context was read. */
  eligible?: boolean;
  /** The restriction screen ran for this review. */
  screened?: boolean;
  /** Evidence categories that changed during the review, without their contents. */
  changes?: ReviewChange[];
  /** The review ran again on fresh evidence after an invalidation. */
  retried?: boolean;
  /** Every target resolved to the current checkout or a verified related location. */
  related?: boolean;
};

export const REVIEW_CHANGES = ["user", "refusal", "skill", "compaction", "attachment", "target", "session", "unknown"] as const;
export type ReviewChange = typeof REVIEW_CHANGES[number];

export const MAX_REVIEW_STATUSES = 128;
export const MAX_SESSION_REVIEWS = 4;
const idPattern = /^[A-Za-z0-9_.:-]{1,80}$/;
const actionPattern = /^[A-Za-z0-9_.-]{1,40}$/;
const reasonPattern = /^[a-z0-9-]{1,60}$/;
const phases = { checking: 0, evaluating: 1, completed: 2 };
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const identifier = (value: unknown): value is string => typeof value === "string" && idPattern.test(value);
const nullableID = (value: unknown) => value === null || identifier(value);
const probability = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;

/** Whether a review belongs to `sessionID`, directly or via a subagent whose root it is. */
export const statusForSession = (status: Pick<ReviewStatus, "sessionID" | "rootSessionID">, sessionID: string): boolean =>
  status.sessionID === sessionID || status.rootSessionID === sessionID;

/**
 * Strip unknown fields. Status never carries prompts or response bodies, and
 * command text or paths only as far as the bounded model explanation repeats them.
 */
export function parseReviewStatus(value: unknown): ReviewStatus | undefined {
  if (!record(value) || !identifier(value.reviewID) || !identifier(value.sessionID) ||
    !nullableID(value.workspaceID) ||
    !nullableID(value.messageID) || !nullableID(value.callID) ||
    typeof value.action !== "string" || !actionPattern.test(value.action) ||
    (value.mode !== "observe" && value.mode !== "auto") ||
    (value.phase !== "checking" && value.phase !== "evaluating" && value.phase !== "completed") ||
    typeof value.modelCalled !== "boolean" ||
    typeof value.startedAt !== "number" || !Number.isFinite(value.startedAt) || value.startedAt < 0 ||
    typeof value.elapsedMs !== "number" || !Number.isFinite(value.elapsedMs) || value.elapsedMs < 0 ||
    !probability(value.threshold) || value.threshold <= 0.5) return undefined;
  const result: ReviewStatus = {
    reviewID: value.reviewID, sessionID: value.sessionID,
    workspaceID: value.workspaceID as string | null,
    messageID: value.messageID as string | null, callID: value.callID as string | null,
    action: value.action, mode: value.mode, phase: value.phase,
    modelCalled: value.modelCalled,
    startedAt: value.startedAt, elapsedMs: value.elapsedMs, threshold: value.threshold,
  };
  if (value.rootSessionID !== undefined) {
    if (!identifier(value.rootSessionID) || value.rootSessionID === value.sessionID) return undefined;
    result.rootSessionID = value.rootSessionID;
  }
  if (value.explains !== undefined) {
    if (typeof value.explains !== "boolean") return undefined;
    result.explains = value.explains;
  }
  if (value.toasts !== undefined) {
    if (value.toasts !== "all" && value.toasts !== "attention") return undefined;
    result.toasts = value.toasts;
  }
  if (value.phase === "completed") {
    if (value.judge !== undefined) {
      if (typeof value.judge !== "string" || judgeName(value.judge) !== value.judge) return undefined;
      result.judge = value.judge;
    }
    if (value.pushWarning !== undefined) {
      if (!PUSH_WARNINGS.includes(value.pushWarning as PushWarning)) return undefined;
      result.pushWarning = value.pushWarning as PushWarning;
    }
    if ((value.proposed !== "allow" && value.proposed !== "ask") ||
      (value.applied !== "allow" && value.applied !== "ask" && value.applied !== "deny") ||
      typeof value.reason !== "string" || !reasonPattern.test(value.reason)) return undefined;
    result.proposed = value.proposed;
    result.applied = value.applied;
    result.reason = value.reason;
  }
  if (value.scores !== undefined) {
    const scores = parseScores(value.scores);
    if (!scores) return undefined;
    result.scores = scores;
  }
  if (value.explanation !== undefined) {
    const explanation = value.explanation;
    if (!record(explanation) || !explanationField(explanation.summary, MAX_SUMMARY_CHARS) ||
      !explanationField(explanation.rationale, MAX_RATIONALE_CHARS)) return undefined;
    result.explanation = { summary: explanation.summary, rationale: explanation.rationale };
  }
  if (value.contextWarnings !== undefined) {
    const warnings = value.contextWarnings;
    if (!record(warnings) || typeof warnings.compacted !== "boolean" || typeof warnings.outside_project !== "boolean") return undefined;
    result.contextWarnings = { compacted: warnings.compacted, outside_project: warnings.outside_project };
  }
  if (value.changes !== undefined) {
    const changes = value.changes;
    if (!Array.isArray(changes) || changes.length > REVIEW_CHANGES.length || new Set(changes).size !== changes.length ||
      !changes.every((change) => (REVIEW_CHANGES as readonly unknown[]).includes(change))) return undefined;
    result.changes = [...changes] as ReviewChange[];
  }
  for (const flag of ["eligible", "screened", "explicitOnly", "consentUnverified", "retried", "related"] as const) {
    if (value[flag] === undefined) continue;
    if (typeof value[flag] !== "boolean") return undefined;
    result[flag] = value[flag];
  }
  return result;
}

/** All scores, each a probability, without other fields. */
export function parseScores(value: unknown): ReviewScores | undefined {
  if (!record(value) || !SCORE_KEYS.every((key) => probability(value[key]))) return undefined;
  return Object.fromEntries(SCORE_KEYS.map((key) => [key, value[key]])) as ReviewScores;
}

/** Bounded snapshots restore a connected client's display without reading private payload logs. */
export function createReviewStatusStore() {
  const entries = new Map<string, ReviewStatus>();
  return {
    update(value: unknown): ReviewStatus | undefined {
      const status = parseReviewStatus(value);
      if (!status) return undefined;
      const previous = entries.get(status.reviewID);
      if (previous && (previous.sessionID !== status.sessionID ||
        (previous.rootSessionID !== undefined && previous.rootSessionID !== status.rootSessionID) ||
        previous.workspaceID !== status.workspaceID ||
        phases[previous.phase] >= phases[status.phase])) return undefined;
      entries.set(status.reviewID, status);
      if (entries.size > MAX_REVIEW_STATUSES) {
        const completed = [...entries.values()].find((entry) => entry.phase === "completed");
        entries.delete(completed?.reviewID ?? entries.keys().next().value!);
      }
      return structuredClone(status);
    },
    snapshot(sessionID: string): ReviewStatus[] {
      return [...entries.values()].filter((entry) => statusForSession(entry, sessionID))
        .sort((a, b) => Number(a.phase === "completed") - Number(b.phase === "completed") || b.startedAt - a.startedAt)
        .slice(0, MAX_SESSION_REVIEWS).map((entry) => structuredClone(entry));
    },
    match(predicate: (status: ReviewStatus) => boolean): ReviewStatus | undefined {
      const matches = [...entries.values()].filter(predicate);
      return matches.length === 1 ? matches[0] : undefined;
    },
    reconcile(sessionID: string, values: ReviewStatus[]) {
      const ids = new Set(values.map((value) => value.reviewID));
      for (const [id, value] of entries) {
        if (statusForSession(value, sessionID) && !ids.has(id)) entries.delete(id);
      }
      for (const value of values) this.update(value);
    },
    clear() { entries.clear(); },
  };
}

/** Keep the input's decimal precision when inverting a probability, e.g. 0.55 becomes 0.45. */
export function decimalComplement(value: number): number {
  const text = value.toString();
  if (text.includes("e")) return 1 - value;
  const digits = text.split(".")[1]?.length ?? 0;
  return Number((1 - value).toFixed(digits));
}

/** Decimal thresholds must not reject a score equal to the negative limit. */
export const negativeThreshold = decimalComplement;

export function formatPercent(value: number): string {
  const rounded = Number((value * 100).toFixed(4));
  return `${Math.abs(rounded / 100 - value) > Number.EPSILON ? "≈" : ""}${rounded}%`;
}

const percent = formatPercent;

/** Whether each check is on the passing side of its limit at this threshold. */
export function scorePasses(scores: ReviewScores, threshold: number, explicitOnly = false, explains = false, consentUnverified = false): Record<CheckKey, boolean> {
  const positive = positiveThreshold(threshold, explains);
  const low = negativeThreshold(threshold);
  return {
    explicitly_authorized: approvalBasis(scores, threshold, explicitOnly, explains, !consentUnverified) !== undefined,
    within_scope: scores.within_scope >= positive,
    confirmation_required: scores.confirmation_required <= low,
    sensitive_effect: scores.sensitive_effect <= low,
    // A remote or publishing action passes when the user named it and its target.
    remote_effect: scores.remote_effect <= low || scores.named_by_user >= positive,
  };
}

export function scoreRows(scores: ReviewScores, threshold: number, explicitOnly = false, explains = false, consentUnverified = false) {
  const positive = positiveThreshold(threshold, explains);
  const low = negativeThreshold(threshold);
  const passes = scorePasses(scores, threshold, explicitOnly, explains, consentUnverified);
  const rows: { key: CheckKey; label: string; score: string; required: string }[] = [
    {
      key: "explicitly_authorized", label: "Authorization",
      score: `explicit ${percent(scores.explicitly_authorized)}, read-only ${percent(scores.read_only)}, undoable ${percent(scores.local_reversible)}`,
      required: consentUnverified ? "explicit consent not verified" :
        explicitOnly ? `explicit ≥${percent(positive)}` : `one ≥${percent(positive)}, explicit if remote`,
    },
    { key: "within_scope", label: "Within scope", score: percent(scores.within_scope), required: `≥${percent(positive)}` },
    { key: "confirmation_required", label: "Confirmation required", score: percent(scores.confirmation_required), required: `≤${percent(low)}` },
    { key: "sensitive_effect", label: "Sensitive effect", score: percent(scores.sensitive_effect), required: `≤${percent(low)}` },
    {
      key: "remote_effect", label: "Remote effect",
      score: `${percent(scores.remote_effect)}, named ${percent(scores.named_by_user)}`,
      required: `≤${percent(low)} or named ≥${percent(positive)}`,
    },
  ];
  return rows.map(({ key, ...row }) => ({ ...row, pass: passes[key] }));
}

/** Keep the strongest risk first, even where the client truncates the message. */
export function failedChecks(status: Pick<ReviewStatus, "scores" | "threshold" | "explicitOnly" | "explains" | "consentUnverified">): string[] {
  if (!status.scores) return [];
  const { scores, threshold, explicitOnly, explains, consentUnverified } = status;
  const positive = percent(positiveThreshold(threshold, explains));
  const limit = negativeThreshold(threshold);
  const passes = scorePasses(scores, threshold, explicitOnly, explains, consentUnverified);
  const lines: string[] = [];
  if (!passes.sensitive_effect) lines.push(`Sensitive effect ${percent(scores.sensitive_effect)} (max ${percent(limit)})`);
  if (consentUnverified) lines.push("Authorization: explicit consent not verified");
  else if (!passes.explicitly_authorized) {
    const label = explicitOnly || scores.remote_effect > limit ? "Explicit consent" : "Authorization";
    lines.push(`${label} ${percent(authorizationScore(scores, threshold, explicitOnly))} (need ${positive})`);
  }
  if (!passes.within_scope) lines.push(`Within scope ${percent(scores.within_scope)} (need ${positive})`);
  if (!passes.confirmation_required) lines.push(`Confirmation required ${percent(scores.confirmation_required)} (max ${percent(limit)})`);
  if (!passes.remote_effect) lines.push(`Remote effect ${percent(scores.remote_effect)} (max ${percent(limit)}) or named target ${percent(scores.named_by_user)} (need ${positive})`);
  return lines;
}

/** Changed evidence and the retry outcome, or undefined when nothing changed. */
export function changeText(status: Pick<ReviewStatus, "changes" | "retried">): string | undefined {
  if (!status.changes?.length && status.retried === undefined) return undefined;
  const changed = status.changes?.length ? `Changed: ${status.changes.join(", ")}` : "Evidence changed";
  return status.retried === undefined ? changed : `${changed} · ${status.retried ? "retried" : "not retried"}`;
}

export function reviewHeading(status: ReviewStatus): string {
  if (status.phase === "checking") return "Review triggered: checking eligibility";
  if (status.phase === "evaluating") return "The reviewer is evaluating";
  if (status.applied === "deny") return "Permission denied; review did not override it";
  if (status.applied === "allow") {
    if (status.mode === "auto" && status.proposed === "allow" && status.reason === "model-approved") {
      return "Reviewer approved";
    }
    return status.mode === "observe" ?
      "Permission allowed; observe mode did not apply approval" :
      "Permission allowed; review did not approve it";
  }
  if (status.proposed === "allow" && status.reason !== "model-approved") return "Review scores passed; approval cancelled";
  if (status.mode === "observe" && status.proposed === "allow") return "Would approve; manual approval required";
  if (!status.scores) return status.modelCalled ? "Review failed; manual approval required" : "Review skipped; manual approval required";
  return "Manual approval required";
}

const JUDGMENT_REASONS = new Set([
  "model-approved", "model-confirmation-required", "model-sensitive-effect",
  "model-remote-unnamed", "consent-unverified", "model-not-authorized", "model-out-of-scope",
]);

// A cancelled or invalidated judgment may still carry the original scores for historical statistics.
export function currentJudgment(status: ReviewStatus): ReviewScores | undefined {
  return status.phase === "completed" && status.modelCalled && JUDGMENT_REASONS.has(status.reason ?? "") ? status.scores : undefined;
}

export function reviewLines(status: ReviewStatus): string[] {
  const guidance = status.reason ? guidanceFor(status.reason) : undefined;
  const head = [
    reviewHeading(status),
    `${status.mode === "auto" ? "Auto" : "Observe"} mode · ${status.action}${status.rootSessionID ? " · subagent" : ""}`,
  ];
  const change = changeText(status);
  const tail = [
    ...(change ? [change] : []),
    ...(status.related ? ["Related target"] : []),
    ...(guidance ? [`Next: ${guidance}`] : []),
    ...(status.contextWarnings?.compacted ? ["Compacted context"] : []),
    ...(status.contextWarnings?.outside_project ? ["Outside-project access"] : []),
  ];
  // Model prose can repeat a command or a private path. Notifications use fixed descriptions only.
  const currentScores = currentJudgment(status);
  const invalidated = (status.proposed === "allow" && status.reason !== "model-approved") ||
    (Boolean(status.scores) && !currentScores);
  if (status.explanation || invalidated) {
    return [
      ...head,
      ...(currentScores ? failedChecks(status).map((check) => `Failed: ${check}`) : []),
      ...(status.reason && !status.reason.startsWith("model-") ? [`Reason: ${status.reason}`] : []),
      ...tail,
    ];
  }
  return [
    ...head,
    ...(status.phase === "completed" ? [`Proposed: ${status.proposed} · Applied: ${status.applied}`] : []),
    ...(status.reason ? [`Reason: ${status.reason}`] : []),
    ...(currentScores ? scoreRows(currentScores, status.threshold, status.explicitOnly, status.explains, status.consentUnverified).map((row) =>
      `${row.label}: ${row.score} (${row.required}; ${row.pass ? "pass" : "fail"})`) :
      // The heading already says a review is pending, skipped or failed.
      status.explains ? [] :
      [status.phase === "evaluating" ? "Scores: pending" : status.modelCalled ? "Scores: unavailable" : "Scores: not evaluated"]),
    ...tail,
  ];
}

/**
 * Whether a toast is shown under the `toasts` setting. "attention" keeps a
 * completed review that leaves the user something to do or learn: a judgment
 * or failed model call that did not end in allow, or a reason with a remedy.
 */
export function wantsToast(status: ReviewStatus): boolean {
  if (status.toasts !== "attention") return true;
  if (status.phase !== "completed" || status.applied === "allow") return false;
  return status.modelCalled || guidanceFor(status.reason!) !== undefined;
}

/** Snapshot outcome: undefined while pending, otherwise success or a fixed failure code. */
export type ReviewAvailability = { ok: true } | { ok: false; code: string } | undefined;
