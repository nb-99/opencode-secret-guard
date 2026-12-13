/** The native request owns its warning. History and live RPC events can arrive in either order. */
import { parseNote } from "./review-notes.ts";
import {
  currentJudgment, failedChecks, judgeName, negativeThreshold,
  type CheckKey, type PushWarning, type ReviewStatus,
} from "./review-status.ts";
import { CHECKS, checkText, INDICATORS, SEVERITIES, severityLabel, type FailedCheck, type Severity } from "./review-vocabulary.ts";

export { currentJudgment };

export type PendingPermission = {
  id: string;
  sessionID: string;
  action: string;
  source?: { type: string; messageID: string; id: string };
  message?: string;
  metadata?: Record<string, unknown>;
};

export type PromptReview = {
  severity: Severity;
  label: string;
  /** A fixed sentence about a risky push; the strongest signal, so it comes first. */
  effect?: string;
  checks: FailedCheck[];
  /** Fixed sentences: why the review is unavailable, or that every check passed. */
  notes: string[];
  judge?: string;
};

const effects: Record<PushWarning, string> = {
  force: "Force push may discard remote commits.",
  "force-default": "Force push to the default branch may discard commits.",
  delete: "Deletes a remote ref.",
  "different-upstream": "Push destination differs from the tracked upstream.",
};
const EFFECTS: readonly string[] = Object.values(effects);

function unavailableReason(reason?: string): string {
  switch (reason) {
    case "deadline": return "Review timed out";
    case "auth-no-connection": return "No active OpenCode Zen connection";
    case "action-unsupported": return "This action is outside the reviewer's scope";
    case "agent-mismatch": return "The requesting agent changed";
    case "call-unknown": case "no-tool-source": return "No matching tool call";
    case "call-ambiguous": return "More than one tool call matched";
    case "context-changed": return "The review context changed";
    case "target-changed": return "The target changed during review";
    case "call-changed": return "The tool call changed during review";
    case "session-changed": return "The session changed during review";
    case "scratch-changed": return "The scratch target changed during review";
    case "context-rejected-turn": return "You already rejected a request this turn";
    case "model-approved": return "Missing scores";
    case "approval-cancelled": return "The approval was cancelled";
    case "action-not-eligible": return "This request is not reviewed";
  }
  if (!reason) return "Missing evidence";
  if (reason.startsWith("auth-")) return "No usable OpenCode Zen key";
  if (reason.startsWith("model-") || reason.startsWith("opencode-") || reason.startsWith("endpoint-")) return "The reviewer did not answer";
  const words = reason.replaceAll("-", " ");
  return `${words[0]!.toUpperCase()}${words.slice(1)}`;
}

/** For review history only. Model prose can repeat a private command or path. */
export function historyExplanation(status: ReviewStatus): string | undefined {
  if (!currentJudgment(status) || !status.explanation) return;
  return `Judge's explanation: ${status.explanation.summary} ${status.explanation.rationale}`;
}

/** No model prose, tool input, paths or provider errors enter this representation. */
export function reviewPrompt(status: ReviewStatus): PromptReview {
  const scores = currentJudgment(status);
  const warning = status.pushWarning;
  const checks = scores ? failedChecks(status) : [];
  const notes: string[] = [];
  let severity: Severity;
  if (!scores) {
    severity = "unavailable";
    const why = unavailableReason(status.reason);
    // A push warning raises the label, so the note keeps saying that the review did not run.
    notes.push(warning ? `Review unavailable: ${why}` : why);
  } else {
    if (scores.sensitive_effect >= status.threshold) severity = "high";
    else if (scores.sensitive_effect > negativeThreshold(status.threshold)) severity = "warning";
    else if (status.reason !== "model-approved" || checks.length) severity = "confirm";
    else severity = "pass";
    if (!checks.length) notes.push(severity === "confirm" ? "Manual approval required." :
      status.mode === "observe" ? "All checks passed. You decide." : "All checks passed.");
  }
  if (warning && warning !== "different-upstream") severity = "high";
  else if (warning && severity !== "high") severity = "warning";
  return {
    severity, label: severityLabel(severity, status.mode), checks, notes,
    ...(warning ? { effect: effects[warning] } : {}), ...(status.judge ? { judge: status.judge } : {}),
  };
}

/** The review as plain text lines, strongest first. */
export const promptLines = (review: PromptReview): string[] =>
  [...(review.effect ? [review.effect] : []), ...review.notes, ...review.checks.map(checkText)];

const separator = " · ";
// Check accidental misassociation after a source changes without printing the tool IDs in the dock.
// Like the existing note, this is a display convention, not authentication.
function reference(session: string, message: string | null, call: string | null, action: string, text: string, nonce: string) {
  let hash = 2166136261;
  const key = JSON.stringify([session, message, call, action, text, nonce]);
  for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 16777619);
  return nonce + (hash >>> 0).toString(16).padStart(8, "0");
}

/** One line also works in clients that collapse newlines. The reference distinguishes repeated evaluations. */
export function promptMessage(status: ReviewStatus): string {
  const review = reviewPrompt(status);
  const text = [review.label, ...promptLines(review), ...(review.judge ? [`Judge: ${review.judge}`] : [])].join(separator);
  const ref = reference(status.sessionID, status.messageID, status.callID, status.action, text, status.reviewID.slice(-8));
  return `${text}${separator}Secret Guard #${ref}`;
}

/** Read only the guard's first line, never a previous plugin's message or the diagnostic suffix. */
export function permissionReview(request: PendingPermission): PromptReview | undefined {
  const message = request.message;
  if (!request.id || !request.sessionID || !request.action || typeof message !== "string" || !parseNote(message)) return;
  const first = message.split("\n", 1)[0]!;
  if (first.length > 640 || !/^[a-zA-Z0-9 .:'#%()_·≈-]+$/.test(first)) return;
  const parts = first.split(separator);
  const ref = /^Secret Guard #([\w-]{1,8}[a-f0-9]{8})$/.exec(parts.pop() ?? "")?.[1];
  if (!ref || ref !== reference(request.sessionID, request.source?.messageID ?? null, request.source?.id ?? null,
    request.action, parts.join(separator), ref.slice(0, -8))) return;
  const label = parts.shift()!;
  const severity = SEVERITIES.find((candidate) => INDICATORS[candidate].label === label);
  if (!severity) return;
  const judge = parts.at(-1)?.startsWith("Judge: ") ? parts.pop()!.slice(7) : undefined;
  if (judge !== undefined && judgeName(judge) !== judge) return;
  if (!parts.length || parts.length > 6 || parts.some((part) => !part || part.length > 120)) return;
  if (parts.some((part) => part.includes("%")) &&
      (request.source?.type !== "tool" || !request.source.id || !request.source.messageID)) return;
  const review: PromptReview = { severity, label, checks: [], notes: [], ...(judge ? { judge } : {}) };
  for (const [index, part] of parts.entries()) {
    const check = parseCheck(part);
    if (check) review.checks.push(check);
    else if (index === 0 && EFFECTS.includes(part)) review.effect = part;
    else review.notes.push(part);
  }
  return review;
}

const CHECK_KEY_BY_NAME = new Map(Object.entries(CHECKS).map(([key, check]) => [check.name, key as CheckKey]));
const PERCENT = String.raw`≈?\d+(?:\.\d+)?%`;
const CHECK_PATTERN = new RegExp(String.raw`^(\w+) (?:(${PERCENT}) \(((?:max|need) ${PERCENT})\)|(not verified))$`);

function parseCheck(part: string): FailedCheck | undefined {
  const match = CHECK_PATTERN.exec(part);
  const key = match && CHECK_KEY_BY_NAME.get(match[1]!);
  if (!key) return;
  return match[4] ? { key, limit: match[4] } : { key, score: match[2]!, limit: match[3]! };
}

/** Cross-stream joins require the original tool identity as well as the review on this native request. */
export function matchesReview(request: PendingPermission, status: ReviewStatus): boolean {
  return !!request.id && request.sessionID === status.sessionID && request.action === status.action &&
    request.source?.type === "tool" && !!status.messageID && !!status.callID &&
    request.source.messageID === status.messageID && request.source.id === status.callID &&
    request.message?.split("\n", 1)[0] === promptMessage(status);
}

/** The TUI pins the displayed request. After a reconnect there may be no way to infer which one it pinned. */
export function pinnedRequest(requests: PendingPermission[], previous?: PendingPermission): PendingPermission | undefined {
  if (requests.length === 1) return requests[0];
  if (!previous) return;
  const required = requests.filter((r) => r.metadata?.required === true);
  const sameID = requests.filter((r) => r.id === previous.id);
  // After a known reply the host advances to the first remaining request. Autoaccept
  // filters out optional requests, so only advance when both views agree.
  if (!sameID.length) return !required.length || required[0] === requests[0] ? requests[0] : undefined;
  const [pinned] = sameID;
  if (sameID.length !== 1 || !pinned || (required.length && pinned.metadata?.required !== true)) return;
  if (pinned.sessionID === previous.sessionID && pinned.action === previous.action &&
      pinned.source?.messageID === previous.source?.messageID && pinned.source?.id === previous.source?.id) return pinned;
}
