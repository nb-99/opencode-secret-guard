import { describe, expect, test } from "bun:test";
import { createReviewDisplay, type ReviewDisplayContext } from "../src/review-display.ts";
import { formatNote } from "../src/review-notes.ts";
import { permissionReview, pinnedRequest, promptLines, promptMessage, reviewPrompt, unavailableReason, type PendingPermission } from "../src/review-prompt.ts";
import { registerReviewPush, type ReviewPush } from "../src/review-push.ts";
import { createReviewStatusStore, parseReviewStatus, type ReviewStatus } from "../src/review-status.ts";

const scores = { explicitly_authorized: 0.24, within_scope: 0.91, confirmation_required: 0.05, sensitive_effect: 0.98,
  remote_effect: 1, named_by_user: 1, read_only: 0, local_reversible: 0 };
const high: ReviewStatus = {
  sessionID: "child", rootSessionID: "parent", messageID: "turn", callID: "call", reviewID: "review-1", action: "shell",
  workspaceID: null, startedAt: 0, elapsedMs: 11, phase: "completed", threshold: 0.9, modelCalled: true,
  judge: "claude-haiku-5.5#low", mode: "observe", explains: true, proposed: "ask", applied: "ask",
  scores, reason: "model-sensitive-effect", pushWarning: "force-default",
  explanation: { summary: "private summary", rationale: "private rationale" },
};
const pending = (status: ReviewStatus = high): PendingPermission => ({
  sessionID: status.sessionID, id: `perm-${status.reviewID}`, action: status.action,
  source: { type: "tool", messageID: status.messageID!, id: status.callID! },
  message: `${promptMessage(status)}\nprivate previous message\n${formatNote("manual approval", status.reason!)}`,
});

describe("request-bound review", () => {
  test("shows the strongest signal first with all failed checks and the selected text judge", () => {
    const request = pending();
    expect(permissionReview(request)).toEqual({
      severity: "high", label: "High risk", judge: "claude-haiku-5.5#low", notes: [],
      effect: "Force push to the default branch may discard commits.",
      checks: [
        { key: "sensitive_effect", score: "98%", limit: "max 10%" },
        { key: "explicitly_authorized", score: "24%", limit: "need 80%" },
      ],
    });
    expect(promptMessage(high)).toStartWith(
      "High risk · Force push to the default branch may discard commits. · Sensitivity 98% (max 10%) · Consent 24% (need 80%) · Judge: claude-haiku-5.5#low · Secret Guard #");
    expect(request.message).not.toContain("private rationale");
    expect(parseReviewStatus({ ...high, pushWarning: "arbitrary" })).toBeUndefined();
    expect(parseReviewStatus({ ...high, judge: "path/to/private" })).toBeUndefined();
  });

  test.each([[0.1, "Needs confirmation"], [0.10001, "Warning"], [0.89999, "Warning"], [0.9, "High risk"]] as const)(
    "sensitive effect %s uses the actual positive and negative boundaries", (sensitive_effect, label) => {
      const review = reviewPrompt({ ...high, reason: "model-not-authorized", pushWarning: undefined,
        scores: { ...scores, explicitly_authorized: 0.72, sensitive_effect } });
      expect(review.label).toBe(label);
      expect(review.checks).toContainEqual({ key: "explicitly_authorized", score: "72%", limit: "need 80%" });
    });

  test("a passing explicit score cannot replace missing consent evidence", () => {
    const unverified = { ...high, reason: "consent-unverified", consentUnverified: true, pushWarning: undefined,
      scores: { ...scores, explicitly_authorized: 0.98, sensitive_effect: 0 } };
    expect(permissionReview(pending(unverified))).toMatchObject({ severity: "confirm", label: "Needs confirmation",
      checks: [{ key: "explicitly_authorized", limit: "not verified" }] });
    expect(promptLines(reviewPrompt({ ...unverified, reason: "model-sensitive-effect", scores: { ...unverified.scores, sensitive_effect: 0.98 } })))
      .toEqual(["Sensitivity 98% (max 10%)", "Consent not verified"]);
  });

  test("authorization alternatives, unnamed effects and a verified mismatch are distinct", () => {
    const local = { ...high, explains: false, pushWarning: undefined, reason: "model-approved", proposed: "allow" as const,
      scores: { ...scores, remote_effect: 0, sensitive_effect: 0, read_only: 1 } };
    expect(reviewPrompt(local)).toMatchObject({ severity: "pass", label: "Would approve", notes: ["All checks passed. You decide."] });
    expect(reviewPrompt({ ...local, mode: "auto", applied: "allow" }).label).toBe("Approved");
    // Another hook can deny a passing request; only an applied approval reads as done.
    expect(reviewPrompt({ ...local, mode: "auto", applied: "deny" }).label).toBe("Would approve");
    expect(reviewPrompt({ ...local, mode: "auto" }).label).toBe("Would approve");
    const remote = { ...local, scores: { ...local.scores, remote_effect: 1, named_by_user: 0.8 } };
    expect(promptLines(reviewPrompt(remote))).toEqual(["Consent 24% (need 90%)", "Remote 100% (max 10%)"]);
    expect(reviewPrompt(remote).label).toBe("Needs confirmation");
    expect(reviewPrompt({ ...remote, pushWarning: "different-upstream" }).label).toBe("Warning");
  });

  test("invalidated scores do not survive a cancelled pass; independent facts survive a missing judgment", () => {
    const cancelled = { ...high, proposed: "allow" as const, pushWarning: undefined, reason: "context-changed", changes: ["user" as const] };
    expect(promptMessage(cancelled)).toStartWith("Review unavailable · The review context changed");
    expect(promptMessage(cancelled)).not.toContain("%");
    expect(reviewPrompt({ ...high, scores: undefined, reason: "deadline", pushWarning: "delete" })).toMatchObject({
      label: "High risk", effect: "Deletes a remote ref.", notes: ["Review unavailable: Review timed out"], checks: [],
    });
  });

  test("a pending review survives history eviction, but never follows a different tool or action", () => {
    const store = createReviewStatusStore();
    const request = pending();
    store.update(high);
    for (let i = 0; i < 7; i++) store.update({ ...high, reviewID: `new-${i}`, startedAt: i + 1 });
    expect(store.snapshot("parent").map((s) => s.reviewID)).not.toContain(high.reviewID);
    expect(permissionReview(structuredClone(request))?.label).toBe("High risk");
    for (const patch of [{ sessionID: "parent" }, { action: "external_directory" }, { source: undefined },
      { source: { ...request.source!, messageID: "different" } }, { source: { ...request.source!, id: "different" } },
      { message: request.message!.replace("98%", "1%") }]) expect(permissionReview({ ...request, ...patch })).toBeUndefined();
  });

  test("a pinned child stays visible; an ambiguous reconnect withholds scores until replies clear the queue", () => {
    const child = pending();
    const parent = pending({ ...high, sessionID: "parent", reviewID: "second" });
    const third = pending({ ...high, callID: "third-call", reviewID: "third" });
    expect(pinnedRequest([parent, child], child)).toBe(child);
    expect(pinnedRequest([parent, child, third], child)).toBe(child);
    expect(pinnedRequest([parent, third], child)).toBe(parent);
    expect(pinnedRequest([parent, { ...third, metadata: { required: true } }], child)).toBeUndefined();
    expect(pinnedRequest([parent, child])).toBeUndefined();
    expect(pinnedRequest([{ ...parent, metadata: { required: true } }, child], child)).toBeUndefined();
    expect(pinnedRequest([parent], child)).toBe(parent);
    expect(pinnedRequest([], parent)).toBeUndefined();
  });

  test("only the mounted matching review suppresses a toast, regardless of event order", async () => {
    const notices: string[] = [];
    let emit!: (status: ReviewStatus) => void;
    const display = createReviewDisplay({
      location: { directory: "/test" }, client: { rpc: () => { throw new Error(); } },
      data: { session: { permission: {} } as ReviewDisplayContext["data"]["session"], listen(callback) {
        emit = data => callback({ details: { type: "rpc.opencode-secret-guard.jev.review", location: { directory: "/test" }, data } });
        return () => {};
      } }, ui: { toast: { show: ({ title }) => { notices.push(title); } } },
    });
    emit(high);
    const unmount = display.showing(pending());
    emit({ ...high, reviewID: "repeated" });
    await Bun.sleep(200);
    expect(notices).toEqual(["✖ High risk · shell · subagent"]);
    unmount();
    display.dispose();
  });

  test("edits only the matching native push, keeps reply fields and never forwards private prose", async () => {
    const store = createReviewStatusStore();
    store.update(high);
    let send!: Parameters<ReviewPush["hook"]>[1];
    const dispose = registerReviewPush({ hook: async (_, callback) => {
      send = callback;
      return { dispose: async () => {} };
    } }, store.match);
    const { id, sessionID, source, message, action } = pending();
    const data = { requestID: id, replySessionID: sessionID, source, action, decisions: ["once", "reject"] };
    const push = { type: "permission", id, sessionID: "parent", body: "Default", data: { ...data, message } };
    for (const other of [{ ...push, id: "different" }, { ...push, type: "form" }, { ...push, data: { ...push.data, replySessionID: "parent" } }]) {
      send(other);
      expect(other.body).toBe("Default");
    }
    send(push);
    expect(push.body).toStartWith("High risk");
    expect(push.body).toContain("Sensitivity 98% (max 10%)");
    expect(push.data).toEqual({ ...data, message: push.body, truncated: true });
    expect(JSON.stringify(push)).not.toContain("private");
    const short = { ...push, data: { ...data, message: message!.replace("private previous message\n", "") } };
    send(short);
    expect(short.data).toEqual({ ...data, message: short.body });
    expect(short.body).toEndWith("Consent 24% (need 80%)");
    const long = { ...high, reviewID: "long", scores: { ...scores, confirmation_required: 0.97, within_scope: 0.61, named_by_user: 0.32 } };
    store.update(long);
    const full = pending(long);
    const clipped = { ...push, id: full.id, data: { ...data, requestID: full.id, message: full.message!.replace("private previous message\n", "") } };
    send(clipped);
    expect(clipped.body).toEndWith(")…");
    expect(clipped.body.length).toBeLessThanOrEqual(180);
    expect(clipped.data).toHaveProperty("truncated", true);
    const skipped = { ...high, reviewID: "auth", reason: "auth-no-connection", modelCalled: false,
      judge: undefined, pushWarning: undefined, scores: undefined, explanation: undefined };
    store.update(skipped);
    const auth = pending(skipped);
    const remedy = { ...push, id: auth.id, data: { ...data, requestID: auth.id, message: auth.message!.replace("private previous message\n", "") } };
    send(remedy);
    expect(remedy.body).toContain("Next: Connect OpenCode Zen with an API key");
    expect(remedy.data).not.toHaveProperty("truncated");
    dispose();
  });
});

/** A small deterministic generator, so a failing case reproduces. */
function random(seed: number) {
  let state = seed;
  const next = () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return { next, pick: <T>(values: readonly T[]): T => values[Math.floor(next() * values.length)]! };
}

const SERVER_REASONS = [
  "deadline", "busy", "auth-unsupported", "auth-no-connection", "auth-unresolved", "auth-not-key", "auth-empty-key",
  "auth-rejected", "auth-error", "key-unreadable", "key-empty", "opencode-unsupported", "opencode-model-unsupported",
  "opencode-model-not-found", "opencode-invalid-request", "opencode-unavailable", "opencode-error", "decision-error",
  "request-aborted", "response-read", "response-json", "response-shape", "response-oversize", "request-oversize",
  "events-unavailable", "events-ended", "input-shape", "action-unsupported", "agent-mismatch", "call-unknown",
  "no-tool-source", "call-ambiguous", "call-shape", "call-unserialisable", "call-ended", "context-shape",
  "context-compacted", "context-no-human", "history-incomplete", "session-unknown", "session-location",
  "session-subpath", "session-ancestry", "session-event", "session-rejected", "context-changed", "target-changed",
  "call-changed", "session-changed", "scratch-changed", "context-rejected-turn",
] as const;

describe("unavailable reasons", () => {
  test.each(SERVER_REASONS)("%s has its own sentence that fits the prompt message", (reason) => {
    const sentence = unavailableReason(reason);
    expect(sentence.toLowerCase()).not.toBe(reason.replaceAll("-", " "));
    const status = { ...high, scores: undefined, pushWarning: undefined, judge: undefined, reason };
    expect(permissionReview(pending(status))?.notes).toEqual([sentence]);
  });

  test.each([
    ["opencode-provider-rate-limit", "The model provider failed the request"],
    ["http-503", "The reviewer endpoint answered with an error"],
    ["some-new-reason", "Some new reason"],
    [undefined, "Missing evidence"],
  ])("%s falls back to a family or the reason's words", (reason, sentence) => {
    expect(unavailableReason(reason)).toBe(sentence);
  });
});

describe("prompt message round trip", () => {
  const values = [0, 0.02, 0.05, 0.1, 0.10001, 0.123456, 0.2, 0.5, 0.62, 0.8, 0.8999, 0.9, 0.93, 0.98, 1];
  const judgments = ["model-approved", "model-confirmation-required", "model-sensitive-effect", "model-remote-unnamed",
    "consent-unverified", "model-not-authorized", "model-out-of-scope"] as const;

  test("the pending request reads back the review the status produced", () => {
    const { next, pick } = random(90);
    const score = () => (next() < 0.7 ? pick(values) : next());
    let checked = 0;
    for (let index = 0; index < 3_000; index++) {
      const judged = next() < 0.8;
      const status: ReviewStatus = {
        ...high, reviewID: `review-${index}`,
        mode: pick(["auto", "observe"] as const),
        threshold: pick([0.5000001, 0.51, 0.75, 0.8, 0.9, 0.93, 0.99, 1]),
        pushWarning: pick([undefined, undefined, "force", "force-default", "delete", "different-upstream"] as const),
        judge: pick([undefined, "claude-haiku-5.5#low", "gpt-6-luna"]),
        explains: next() < 0.5, explicitOnly: next() < 0.3, consentUnverified: next() < 0.2,
        modelCalled: judged || next() < 0.5,
        reason: judged ? pick(judgments) : pick([...SERVER_REASONS, "http-500", "opencode-provider-overloaded"]),
        scores: judged ? {
          explicitly_authorized: score(), within_scope: score(), confirmation_required: score(), sensitive_effect: score(),
          remote_effect: score(), named_by_user: score(), read_only: score(), local_reversible: score(),
        } : undefined,
      };
      const review = reviewPrompt(status);
      // Auto mode applies a pass itself, so no request ever shows one.
      if (review.label === "Approved") continue;
      expect({ index, review: permissionReview(pending(status)) }).toEqual({ index, review });
      checked++;
    }
    expect(checked).toBeGreaterThan(2_000);
  });
});
