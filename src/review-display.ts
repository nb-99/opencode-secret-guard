import { JevRpc } from "./review-rpc.ts";
import { matchesReview, reviewPrompt, type PendingPermission } from "./review-prompt.ts";
import { createReviewStatusStore, MAX_REVIEW_STATUSES, parseReviewStatus, reviewLines, statusForSession, wantsToast, type ReviewAvailability, type ReviewStatus } from "./review-status.ts";
import { readReviewSnapshot, type ReviewClient } from "./review-snapshot.ts";
import { parseReviewSummary, type ReviewSummary } from "./review-summary.ts";

type Location = { directory: string; workspaceID?: string };
export interface ReviewDisplayContext {
  readonly location?: Location;
  readonly data: {
    session?: {
      get(id: string): { parentID?: string } | undefined;
      family(id: string): string[];
      permission: { list(id: string): PendingPermission[] | undefined; sync(id: string): Promise<void> };
    };
    location?: { default(): Location };
    listen(listener: (event: { details: { type: string; location?: { directory: string }; data?: unknown } }) => void): () => void;
  };
  readonly client: ReviewClient;
  readonly ui: {
    readonly toast: { show(options: {
      title: string; message: string; variant: "info" | "success" | "warning" | "error"; duration: number; sessionID: string;
    }): void };
  };
}

/** Fixed codes only: host error messages never reach the display. */
export type RefreshResult = NonNullable<ReviewAvailability>;
const failed = (code: string): RefreshResult => ({ ok: false, code });

/** Live updates notify. Snapshots only restore the display, without replaying old notifications. */
export function createReviewDisplay(ctx: ReviewDisplayContext, refreshTimeoutMs = 4_000) {
  const store = createReviewStatusStore();
  const notified = createReviewStatusStore();
  const summaries = new Map<string, ReviewSummary>();
  // Totals only grow during one server run, so the larger count is the newer one.
  const keepSummary = (summary: ReviewSummary) => {
    const previous = summaries.get(summary.sessionID);
    if (previous && previous.reviews > summary.reviews) return false;
    summaries.delete(summary.sessionID);
    summaries.set(summary.sessionID, summary);
    if (summaries.size > MAX_REVIEW_STATUSES) summaries.delete(summaries.keys().next().value!);
    return true;
  };
  const listeners = new Set<(sessionID?: string) => void>();
  const reconnectListeners = new Set<() => void>();
  const visible = new Set<PendingPermission>();
  const deferred = new Set<ReturnType<typeof setTimeout>>();
  const clearNotices = () => {
    visible.clear();
    for (const timer of deferred) clearTimeout(timer);
    deferred.clear();
  };
  const notify = (status: ReviewStatus) => {
    try {
      if ([...visible].some((request) => matchesReview(request, status))) return;
      const prompt = status.phase === "completed" && (status.applied === "ask" || status.pushWarning) ? reviewPrompt(status) : undefined;
      ctx.ui.toast.show({
        title: prompt ? `${prompt.label} · Secret Guard` : "Permission review",
        message: [...(status.pushWarning && prompt ? [prompt.lines[0]] : []), ...reviewLines(status)].join("\n"),
        variant: prompt?.tone === "error" ? "error" : status.phase !== "completed" ? "info" : status.applied === "allow" ? "success" : "warning",
        duration: status.phase === "completed" ? 10_000 : 4_000,
        sessionID: status.rootSessionID ?? status.sessionID,
      });
    } catch { /* Display only. */ }
  };
  const requests = new Set<{ controller: AbortController; sessionID: string; live: ReturnType<typeof createReviewStatusStore> }>();
  let disposed = false;
  const location = () => ctx.location ?? ctx.data.location?.default();
  const changed = (sessionID?: string) => {
    for (const listener of listeners) {
      try { listener(sessionID); } catch { /* Display only. */ }
    }
  };
  // Use the host's reconnecting bus, not a second raw RPC event stream.
  const stop = ctx.data.listen(({ details: event }) => {
    if (disposed) return;
    if (event.type === "server.connected") {
      clearNotices();
      for (const request of requests) request.controller.abort();
      store.clear();
      summaries.clear();
      changed();
      for (const listener of reconnectListeners) {
        try { listener(); } catch { /* Display only. */ }
      }
      return;
    }
    const summaryEvent = event.type === `rpc.${JevRpc.id}.summary`;
    if (!summaryEvent && event.type !== `rpc.${JevRpc.id}.review`) return;
    const current = location();
    if (!current || event.location?.directory !== current.directory) return;
    // Public event locations omit workspaceID. The server includes it in the validated payload.
    if (summaryEvent) {
      const summary = parseReviewSummary(event.data);
      if (summary && summary.workspaceID === (current.workspaceID ?? null) && keepSummary(summary)) changed(summary.sessionID);
      return;
    }
    const status = parseReviewStatus(event.data);
    if (!status || status.workspaceID !== (current.workspaceID ?? null)) return;
    for (const request of requests) {
      if (statusForSession(status, request.sessionID)) request.live.update(status);
    }
    if (store.update(status)) {
      changed(status.sessionID);
      if (status.rootSessionID) changed(status.rootSessionID);
    }
    // Snapshots cannot consume a live phase's notification.
    if (!notified.update(status) || !wantsToast(status)) return;
    // The server emits completion before OpenCode publishes permission.asked. Give the mounted slot one turn to render.
    if (!ctx.data.session?.permission || status.phase !== "completed" || status.applied !== "ask") return notify(status);
    const timer = setTimeout(() => { deferred.delete(timer); notify(status); }, 150);
    deferred.add(timer);
  });
  return {
    showing(request: PendingPermission) {
      visible.add(request);
      return () => { visible.delete(request); };
    },
    snapshot(sessionID: string): ReviewStatus[] { return store.snapshot(sessionID); },
    summary(sessionID: string): ReviewSummary | undefined {
      const summary = summaries.get(sessionID);
      return summary && structuredClone(summary);
    },
    async refresh(sessionID: string): Promise<RefreshResult> {
      const current = location();
      if (disposed) return failed("disposed");
      if (!current) return failed("no-location");
      const controller = new AbortController();
      const request = { controller, sessionID, live: createReviewStatusStore() };
      requests.add(request);
      const result = await readReviewSnapshot(ctx.client, sessionID, current, controller, refreshTimeoutMs);
      requests.delete(request);
      if (!result.ok) return result;
      if (disposed) return failed("disposed");
      if (controller.signal.aborted) return failed("cancelled");
      if (result.summary) keepSummary(result.summary);
      store.reconcile(sessionID, [...result.reviews, ...request.live.snapshot(sessionID)]);
      changed(sessionID);
      return { ok: true };
    },
    subscribe(listener: (sessionID?: string) => void): () => void {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    onReconnect(listener: () => void): () => void {
      reconnectListeners.add(listener);
      return () => { reconnectListeners.delete(listener); };
    },
    dispose() {
      disposed = true;
      clearNotices();
      for (const request of requests) request.controller.abort();
      requests.clear();
      stop();
      listeners.clear();
      reconnectListeners.clear();
      store.clear();
      summaries.clear();
      notified.clear();
    },
  };
}

export type ReviewDisplay = ReturnType<typeof createReviewDisplay>;
