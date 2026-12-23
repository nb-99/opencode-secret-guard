/**
 * Text the reviewer places in OpenCode's native permission prompt. Messages
 * stay short, lead with the concrete effect or Git hazard, and never carry
 * scores, raw tool input, or credentials.
 */
import { type Decision, type DeferReason, UNVERIFIED_EFFECT } from "./review-decision.ts";
import type { CredentialCheck } from "./review-evidence.ts";
import type { GitEvidence } from "./review-git.ts";

export type PushWarning = "force" | "force-default" | "delete" | "different-upstream";

export interface PromptMessageInput {
  readonly mode: "observe" | "auto";
  readonly decision: Decision;
  readonly pushWarning?: PushWarning;
  readonly unavailableReason?: string;
  readonly logUnavailable?: boolean;
}

export const MAX_EFFECT_CHARS = 240;
export const MAX_QUESTION_CHARS = 180;
export const LOG_UNAVAILABLE_NOTICE = "Secret Guard: diagnostic log unavailable.";
const OBSERVE_APPROVE_NOTICE = "Secret Guard (observe): would approve once.";

export function pushWarningFor(git: GitEvidence | undefined): PushWarning | undefined {
  if (!git) return undefined;
  if (git.delete) return "delete";
  if (git.force) return git.default_branch && git.default_branch === git.requested_target ? "force-default" : "force";
  if (git.destination_matches_upstream === false) return "different-upstream";
  return undefined;
}

export function pushWarningText(warning: PushWarning): string {
  switch (warning) {
    case "force-default":
      return "Warning: force push to the default branch may discard commits.";
    case "force":
      return "Warning: force push may discard remote commits.";
    case "delete":
      return "Warning: deletes a remote Git ref.";
    case "different-upstream":
      return "Note: push destination differs from the tracked upstream.";
  }
}

const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/gu;

export function sanitizePromptText(
  text: string | undefined,
  maxChars: number,
  credentials: CredentialCheck,
): string | undefined {
  if (typeof text !== "string") return undefined;
  if (credentials.any(text)) return undefined;
  let cleaned = text.replace(UNSAFE_CHARS, " ").replace(/\s+/g, " ").trim();
  if (!cleaned) return undefined;
  const points = Array.from(cleaned);
  if (points.length > maxChars) {
    cleaned = points.slice(0, Math.max(0, maxChars - 1)).join("").trimEnd() + "…";
  }
  if (credentials.any(cleaned)) return undefined;
  return cleaned;
}

const UNAVAILABLE_MESSAGES: Readonly<Record<string, string>> = {
  deadline: "Review timed out.",
  "auth-rejected": "Reviewer API rejected the API key (HTTP 401); check apiKeyFile.",
  "key-unreadable": "Reviewer API key file cannot be read; check apiKeyFile.",
  "key-empty": "Reviewer API key file is empty; check apiKeyFile.",
  "opencode-unsupported": "This OpenCode version does not support generate.text for permission review.",
  "opencode-model-unsupported": "The configured reviewer model does not support text generation.",
  "opencode-model-not-found": "The configured reviewer model was not found.",
  "opencode-invalid-request": "OpenCode rejected the review request.",
  "opencode-unavailable": "OpenCode cannot run the reviewer right now.",
  "opencode-error": "OpenCode failed to run the reviewer.",
  "command-oversize": "Command exceeded the review size limit.",
  "input-oversize": "Tool input exceeded the review size limit.",
  "request-oversize": "Review context exceeded the configured request size limit.",
  "response-oversize": "Reviewer returned an unusable response.",
  "response-json": "Reviewer returned an unusable response.",
  "response-shape": "Reviewer returned an unusable response.",
  busy: "Reviewer queue was full.",
  "events-unavailable": "OpenCode event stream is unavailable; restart OpenCode to resume review.",
  "events-ended": "OpenCode event stream is unavailable; restart OpenCode to resume review.",
  "session-event": "The session was interrupted.",
  "session-rejected": "Manual approval required after a recent refusal.",
  "call-ambiguous": "Could not uniquely identify the tool call.",
  repeat: "Repeated permission check requires manual approval.",
};

export function unavailableMessage(reason: string): string {
  if (Object.hasOwn(UNAVAILABLE_MESSAGES, reason)) return UNAVAILABLE_MESSAGES[reason]!;
  if (reason.startsWith("opencode-provider-")) return "Model provider failed the review request.";
  if (reason.startsWith("http-")) return "Reviewer endpoint returned an HTTP error.";
  return "Review unavailable.";
}

const REASON_LABELS: Record<DeferReason, string | undefined> = {
  "human-only": undefined,
  "evidence-missing": undefined,
  "prompt-injection": "Potential prompt injection detected.",
  "user-restricted": "Restricted by your instructions.",
  "prior-refusal": "Requires confirmation after a prior refusal.",
  "evidence-unclear": "Some session instructions could not fit in the review request.",
  "evidence-stale": "Context changed during review.",
  "risk-critical": "Critical-risk action requires your approval.",
  "risk-unknown": "Unable to determine action risk.",
  "outside-project-unverified-authorization": "Action targets paths outside the project without verified user authorization.",
  "medium-risk-broad-scope": "Medium-risk action with broad scope.",
  "high-risk-broad-scope": "High-risk action with broad scope.",
  "high-risk-unknown-scope": "High-risk action with unknown scope.",
  "high-risk-unverified-authorization": "High-risk action without verified user authorization.",
};

function verifiedEffect(effect: string): string | undefined {
  const trimmed = effect.trim();
  return trimmed && trimmed !== UNVERIFIED_EFFECT ? trimmed : undefined;
}

export function formatPermissionMessage(input: PromptMessageInput, existingMessage?: string): string | undefined {
  const { decision } = input;
  if (decision.outcome === "deny") return existingMessage;
  if (input.mode === "auto" && decision.outcome === "approve-once") return existingMessage;

  const lines: string[] = [];
  const add = (line: string | undefined): void => {
    const trimmed = line?.trim();
    if (trimmed && !lines.includes(trimmed)) lines.push(trimmed);
  };

  if (input.pushWarning) add(pushWarningText(input.pushWarning));
  if (decision.outcome === "approve-once") {
    add(verifiedEffect(decision.effect));
    add(OBSERVE_APPROVE_NOTICE);
  } else if (input.unavailableReason) {
    add(unavailableMessage(input.unavailableReason));
    add(verifiedEffect(decision.effect));
  } else {
    add(decision.effect);
    add(REASON_LABELS[decision.reason]);
    if (decision.question && decision.question.trim() !== decision.effect.trim()) add(decision.question);
  }
  if (input.logUnavailable) add(LOG_UNAVAILABLE_NOTICE);

  const message = lines.join("\n");
  const existing = existingMessage?.trim();
  if (!existing) return message || undefined;
  if (!message) return existing;
  return `${message}\n\n${existing}`;
}
