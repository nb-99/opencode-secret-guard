/** The native request owns its warning. History and live RPC events can arrive in either order. */
import { parseNote } from "./review-notes.ts";
import {
  failedChecks, judgeName, negativeThreshold,
  type PushWarning, type ReviewStatus,
} from "./review-status.ts";

export type PendingPermission = {
  id: string;
  sessionID: string;
  action: string;
  source?: { type: string; messageID: string; id: string };
  message?: string;
  metadata?: Record<string, unknown>;
};

const tones = {
  "High risk": "error", Warning: "warning", "Confirmation needed": "warning", "Review unavailable": "info",
  "Would approve": "success", "Reviewer approved": "success",
} as const;
type Label = keyof typeof tones;
export type PromptReview = { label: Label; tone: typeof tones[Label]; lines: string[]; judge?: string };

const effects: Record<PushWarning, string> = {
  force: "Force push may discard remote commits.",
  "force-default": "Force push to the default branch may discard commits.",
  delete: "Deletes a remote ref.",
  "different-upstream": "Push destination differs from the tracked upstream.",
};

const judgments = new Set(["model-approved", "model-confirmation-required", "model-sensitive-effect",
  "model-remote-unnamed", "consent-unverified", "model-not-authorized", "model-out-of-scope"]);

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
    case "context-rejected-turn": return "You already rejected a request this turn";
    case "model-approved": return "Missing scores";
    default: return reason?.replaceAll("-", " ") ?? "Missing evidence";
  }
}

// A cancelled pass may still carry the original scores for historical statistics.
export const currentJudgment = (status: ReviewStatus) =>
  status.phase === "completed" && status.modelCalled && judgments.has(status.reason ?? "") ? status.scores : undefined;

/** For review history only. Model prose can repeat a private command or path. */
export function historyExplanation(status: ReviewStatus): string | undefined {
  if (!currentJudgment(status) || !status.explanation) return;
  return `Judge's explanation: ${status.explanation.summary} ${status.explanation.rationale}`;
}

/** No model prose, tool input, paths or provider errors enter this representation. */
export function reviewPrompt(status: ReviewStatus): PromptReview {
  const scores = currentJudgment(status);
  const warning = status.pushWarning;
  const lines: string[] = warning ? [effects[warning]] : [];
  let label: Label;
  if (!scores) {
    label = "Review unavailable";
    const why = unavailableReason(status.reason);
    lines.push(warning ? `Review unavailable: ${why}` : why);
  } else {
    const failures = failedChecks(status);
    lines.push(...failures);
    if (scores.sensitive_effect >= status.threshold) label = "High risk";
    else if (scores.sensitive_effect > negativeThreshold(status.threshold)) label = "Warning";
    else if (status.reason !== "model-approved" || failures.length) label = "Confirmation needed";
    else label = status.mode === "observe" ? "Would approve" : "Reviewer approved";
    if (!lines.length) lines.push(label === "Confirmation needed" ? "Manual approval required." :
      status.mode === "observe" ? "All checks passed. You decide." : "All checks passed.");
  }
  if (warning && warning !== "different-upstream") label = "High risk";
  else if (warning && label !== "High risk") label = "Warning";
  return { label, tone: tones[label], lines, ...(status.judge ? { judge: status.judge } : {}) };
}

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
  const { label, lines, judge } = reviewPrompt(status);
  const text = [label, ...lines, ...(judge ? [`Judge: ${judge}`] : [])].join(separator);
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
  const label = parts.shift() as Label;
  if (!Object.hasOwn(tones, label) || label === "Reviewer approved") return;
  const judge = parts.at(-1)?.startsWith("Judge: ") ? parts.pop()!.slice(7) : undefined;
  if (judge !== undefined && judgeName(judge) !== judge) return;
  if (!parts.length || parts.length > 6 || parts.some((part) => !part || part.length > 120)) return;
  if (parts.some((part) => part.includes("%")) &&
      (request.source?.type !== "tool" || !request.source.id || !request.source.messageID)) return;
  return { label, tone: tones[label], lines: parts, ...(judge ? { judge } : {}) };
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
