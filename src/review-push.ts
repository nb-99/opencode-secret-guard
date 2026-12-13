import { matchesReview, promptLines, reviewPrompt, type PendingPermission } from "./review-prompt.ts";
import { nextStep } from "./review-notes.ts";
import type { ReviewStatus } from "./review-status.ts";
import { nextText } from "./review-vocabulary.ts";

interface PushEvent {
  type: string;
  id: string;
  data: Partial<PendingPermission> & { requestID?: string; replySessionID?: string; truncated?: boolean };
  body: string;
}

export interface ReviewPush {
  hook(name: "send", handler: (event: PushEvent) => void): Promise<{ dispose(): Promise<void> }>;
}

/** OpenCode 2.5.1 sends a permission push from the root location, including for a child session. */
export function registerReviewPush(push: ReviewPush | undefined, match: (predicate: (status: ReviewStatus) => boolean) => ReviewStatus | undefined) {
  let disposed = false;
  let registration: Awaited<ReturnType<ReviewPush["hook"]>> | undefined;
  const send = (event: PushEvent) => {
    // OpenCode drops the entire notification if a hook throws.
    try {
      if (disposed || event.type !== "permission") return;
      const { requestID, replySessionID, action, source, message } = event.data;
      if (!requestID || event.id !== requestID || !replySessionID || !action || !message) return;
      const request = { id: requestID, sessionID: replySessionID, action, source, message };
      const status = match((item) => item.applied === "ask" && matchesReview(request, item));
      if (!status) return;
      const review = reviewPrompt(status);
      const lines = promptLines(review);
      const step = nextStep(status.reason);
      if (step) lines.push(nextText(step));
      // Phones render known types from data, with body as fallback. Keep the native reply and clear lifecycle.
      // Never cut a number or its limit in half. If a check or a separate note is missing,
      // the phone must fetch the full request before offering an approval (push spec v1).
      let compact: string = review.label;
      let truncated = message.split("\n").length > 2;
      for (const line of lines) {
        const next = `${compact} · ${line}`;
        if (next.length > 179) { truncated = true; break; }
        compact = next;
      }
      if (truncated) compact += "…";
      event.data = { ...event.data, message: compact, ...(truncated ? { truncated: true } : {}) };
      event.body = compact;
    } catch { /* Keep the native notification. */ }
  };
  if (push) void (async () => {
    try {
      registration = await push.hook("send", send);
      if (disposed) await registration.dispose();
    } catch { /* Optional host API. */ }
  })();
  return () => {
    disposed = true;
    try { void registration?.dispose().catch(() => {}); } catch { /* Optional host API. */ }
  };
}
