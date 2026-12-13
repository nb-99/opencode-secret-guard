import { describe, expect, test } from "bun:test";
import { MAX_REVIEW_STATUSES, type ReviewScores, type ReviewStatus } from "../src/review-status.ts";
import {
  createReviewSummaryStore, lineText, MAX_SKIP_REASONS, panelSection, parseReviewSummary, reviewOutcome, type PanelLine, type PanelSection,
  type ReviewSummary,
} from "../src/review-summary.ts";

function completed(overrides: Partial<ReviewStatus> = {}): ReviewStatus {
  return {
    reviewID: "review-1", sessionID: "session-1", workspaceID: null, messageID: "message-1", callID: "call-1",
    action: "bash", mode: "auto", phase: "completed", modelCalled: true, startedAt: 1_000, elapsedMs: 250, threshold: 0.9,
    proposed: "ask", applied: "ask", reason: "model-confirmation-required",
    ...overrides,
  };
}

const scores = (a: number, w: number, c: number, s: number, r = 0.02, n = 0.1): ReviewScores =>
  ({ explicitly_authorized: a, within_scope: w, confirmation_required: c, sensitive_effect: s, remote_effect: r, named_by_user: n, read_only: 0, local_reversible: 0 });
const approved = (id: string, value: ReviewScores) =>
  completed({ reviewID: id, proposed: "allow", applied: "allow", reason: "model-approved", scores: value });
const passed = (a: number, w: number, c: number, s: number, r: number) =>
  ({ explicitly_authorized: a, within_scope: w, confirmation_required: c, sensitive_effect: s, remote_effect: r });

function summary(overrides: Partial<ReviewSummary> = {}): ReviewSummary {
  return {
    sessionID: "session-1", workspaceID: null, mode: "auto", threshold: 0.9,
    reviews: 4, approved: 2, manual: 1, skipped: 1, failed: 0, scored: 3,
    eligible: 3, invalidated: 0, screens: 1, skips: [{ reason: "context-rejected-turn", count: 1 }],
    average: scores(0.96, 0.95, 0.07, 0.04, 0.3, 0.6),
    authorization: 0.96,
    passed: passed(2, 3, 3, 3, 2),
    ...overrides,
  };
}

const text = (lines: PanelLine[]) => lines.map(lineText);
const clock = () => "14:04";

describe("reviewOutcome", () => {
  test("classifies completed reviews by what the model did", () => {
    expect(reviewOutcome(approved("a", scores(0.98, 0.95, 0.02, 0.01)))).toBe("approved");
    expect(reviewOutcome(completed({ scores: scores(0.98, 0.95, 0.22, 0.01) }))).toBe("manual");
    expect(reviewOutcome(completed({ modelCalled: false, reason: "context-rejected-turn" }))).toBe("skipped");
    expect(reviewOutcome(completed({ reason: "model-request-failed" }))).toBe("failed");
  });

  test("counts a passing judgment whose approval was cancelled as manual", () => {
    expect(reviewOutcome(completed({ proposed: "allow", reason: "context-changed", scores: scores(0.98, 0.95, 0.02, 0.01) })))
      .toBe("manual");
  });

  test("has no outcome before completion", () => {
    expect(reviewOutcome(completed({ phase: "evaluating", proposed: undefined, applied: undefined, reason: undefined })))
      .toBeUndefined();
  });
});

describe("createReviewSummaryStore", () => {
  test("averages scores and counts passes at each review's own threshold", () => {
    const store = createReviewSummaryStore();
    store.add(approved("r1", scores(1, 1, 0, 0, 0, 0)));
    store.add(completed({ reviewID: "r2", scores: scores(0.8, 0.9, 0.2, 0.1, 0.9, 0.95), eligible: true }));
    store.add(completed({ reviewID: "r3", modelCalled: false, reason: "context-rejected-turn" }));
    // At 0.93 the negative limit is exactly 0.07, which passes.
    const last = store.add(completed({ reviewID: "r4", threshold: 0.93, scores: scores(0.9, 0.94, 0.07, 0.08, 0.5, 0.5) }));
    const { average, authorization, ...counts } = last!;
    expect(counts).toEqual({
      sessionID: "session-1", workspaceID: null, mode: "auto", threshold: 0.93,
      reviews: 4, approved: 1, manual: 2, skipped: 1, failed: 0, scored: 3,
      eligible: 1, invalidated: 0, screens: 0, skips: [{ reason: "context-rejected-turn", count: 1 }],
      // The remote check passes through the user naming the action.
      passed: passed(1, 3, 2, 2, 2),
    });
    expect(average!.explicitly_authorized).toBeCloseTo(0.9, 10);
    expect(authorization).toBeCloseTo(0.9, 10);
    expect(average!.within_scope).toBeCloseTo(0.946667, 6);
    expect(average!.confirmation_required).toBeCloseTo(0.09, 10);
    expect(average!.sensitive_effect).toBeCloseTo(0.06, 10);
    expect(average!.remote_effect).toBeCloseTo(0.466667, 6);
    expect(average!.named_by_user).toBeCloseTo(0.483333, 6);
    expect(store.get("session-1")).toEqual(last);
  });

  test("averages the authorization score each review compared, such as a read-only one", () => {
    const store = createReviewSummaryStore();
    const last = store.add(approved("r1", { ...scores(0.05, 0.95, 0.02, 0.01), read_only: 0.95 }))!;
    expect(last.average!.explicitly_authorized).toBeCloseTo(0.05, 10);
    expect(last.authorization).toBeCloseTo(0.95, 10);
    expect(last.passed.explicitly_authorized).toBe(1);
    const only = createReviewSummaryStore().add(completed({
      reviewID: "r2", scores: { ...scores(0.05, 0.95, 0.02, 0.01), read_only: 0.95 }, explicitOnly: true,
    }))!;
    expect(only.authorization).toBeCloseTo(0.05, 10);
    expect(only.passed.explicitly_authorized).toBe(0);
  });

  test("counts eligible asks, invalidated approvals, screen runs and skips by reason", () => {
    const store = createReviewSummaryStore();
    store.add(completed({ reviewID: "r1", proposed: "allow", reason: "context-changed", scores: scores(1, 1, 0, 0), eligible: true, screened: true }));
    store.add(completed({ reviewID: "r2", modelCalled: false, reason: "session-rejected", eligible: true }));
    store.add(completed({ reviewID: "r3", modelCalled: false, reason: "action-unsupported" }));
    const last = store.add(completed({ reviewID: "r4", modelCalled: false, reason: "session-rejected", eligible: true }))!;
    expect(last).toMatchObject({
      reviews: 4, manual: 1, skipped: 3, eligible: 3, invalidated: 1, screens: 1,
      skips: [{ reason: "session-rejected", count: 2 }, { reason: "action-unsupported", count: 1 }],
    });
  });

  test("keeps at most the skip reasons it can show and counts the rest as other", () => {
    const store = createReviewSummaryStore();
    let last: ReviewSummary | undefined;
    for (let index = 0; index < MAX_SKIP_REASONS + 3; index++) {
      last = store.add(completed({ reviewID: `r${index}`, modelCalled: false, reason: `reason-${index}` }));
    }
    expect(last!.skips).toHaveLength(MAX_SKIP_REASONS);
    expect(last!.skips[0]).toEqual({ reason: "other", count: 4 });
    expect(parseReviewSummary(last)).toEqual(last);
  });

  test("omits the average until a review has scores", () => {
    const store = createReviewSummaryStore();
    const result = store.add(completed({ modelCalled: false, reason: "context-rejected-turn" }));
    expect(result).toEqual({
      sessionID: "session-1", workspaceID: null, mode: "auto", threshold: 0.9,
      reviews: 1, approved: 0, manual: 0, skipped: 1, failed: 0, scored: 0,
      eligible: 0, invalidated: 0, screens: 0, skips: [{ reason: "context-rejected-turn", count: 1 }],
      passed: passed(0, 0, 0, 0, 0),
    });
  });

  test("ignores reviews in progress and reviews from another workspace", () => {
    const store = createReviewSummaryStore();
    expect(store.add(completed({ phase: "checking", proposed: undefined, applied: undefined, reason: undefined }))).toBeUndefined();
    store.add(completed());
    expect(store.add(completed({ reviewID: "r2", workspaceID: "workspace-2" }))).toBeUndefined();
    expect(store.get("session-1")?.reviews).toBe(1);
  });

  test("returns copies that cannot change the stored totals", () => {
    const store = createReviewSummaryStore();
    store.add(approved("r1", scores(1, 1, 0, 0)))!.approved = 9;
    store.get("session-1")!.passed.within_scope = 9;
    expect(store.get("session-1")).toMatchObject({ approved: 1, passed: { within_scope: 1 } });
  });

  test("keeps the most recently active sessions within the bound", () => {
    const store = createReviewSummaryStore();
    for (let index = 0; index < MAX_REVIEW_STATUSES; index++) store.add(completed({ sessionID: `session-${index}` }));
    store.add(completed({ reviewID: "r2", sessionID: "session-0" }));
    store.add(completed({ sessionID: "session-new" }));
    expect(store.get("session-0")?.reviews).toBe(2);
    expect(store.get("session-1")).toBeUndefined();
    expect(store.get("session-new")?.reviews).toBe(1);
  });
});

describe("parseReviewSummary", () => {
  test("accepts consistent totals and strips unknown fields", () => {
    expect(parseReviewSummary({ ...summary(), note: "synthetic-private", passed: { ...summary().passed, extra: 1 } }))
      .toEqual(summary());
    const unscored = summary({ reviews: 1, approved: 0, manual: 0, skipped: 1, scored: 0, eligible: 0, screens: 0,
      passed: passed(0, 0, 0, 0, 0) });
    delete unscored.average;
    delete unscored.authorization;
    expect(parseReviewSummary(unscored)).toEqual(unscored);
  });

  test("rejects totals that do not add up or exceed their bounds", () => {
    const { average: _average, ...withoutAverage } = summary();
    for (const value of [
      null, [], summary({ reviews: 5 }), summary({ approved: 1.5 }), summary({ scored: 5 }),
      summary({ manual: -1, skipped: 3 }), summary({ passed: { ...summary().passed, sensitive_effect: 4 } }),
      summary({ average: scores(0.9, 0.9, 0.1, 1.2) }), summary({ sessionID: "bad session" }),
      summary({ authorization: 1.5 }), summary({ authorization: undefined }),
      summary({ threshold: 0.5 }), { ...summary(), mode: "off" }, withoutAverage,
      summary({ scored: 0, passed: passed(0, 0, 0, 0, 0) }),
      summary({ eligible: 5 }), summary({ invalidated: 2 }), summary({ screens: -1 }),
      summary({ skips: [] }), summary({ skips: [{ reason: "Bad reason", count: 1 }] }),
      summary({ skips: [{ reason: "a", count: 1 }, { reason: "a", count: 0 }] }),
      { ...summary(), skips: undefined },
    ]) expect(parseReviewSummary(value)).toBeUndefined();
  });
});

describe("panelSection", () => {
  const view = (section: PanelSection | undefined) => section && {
    header: lineText(section.header),
    collapsed: lineText(section.collapsed),
    notices: text(section.notices),
    latest: section.latest && [lineText(section.latest.head), ...text(section.latest.details)],
    totals: text(section.totals),
    checks: section.checks && [lineText(section.checks.title), ...text(section.checks.rows)],
  };
  const totals = ["4 reviews this session", "█".repeat(32), "2 approved  1 manual  1 skipped"];
  const checks = [
    "Checks · pass rate over 3 scored",
    "  Consent      ━━━━━━━━━━ 2/3 96%",
    "  Scope        ━━━━━━━━━━ 3/3 95%",
    "  Confirmation ━━━━━━━━━━ 3/3 7%",
    "  Sensitivity  ━━━━━━━━━━ 3/3 4%",
    "  Remote       ━━━━━━━━━━ 2/3 30%",
  ];

  test("stays hidden while pending or when no review RPC is registered", () => {
    expect(panelSection(undefined, undefined, undefined)).toBeUndefined();
    expect(panelSection(undefined, undefined, { ok: false, code: "rpc.unavailable" })).toBeUndefined();
  });

  test("shows an empty session and other failures", () => {
    expect(view(panelSection(undefined, undefined, { ok: true }))).toEqual({
      header: "⛨ Guard", collapsed: "no reviews", notices: ["No reviews in this session yet."], latest: undefined, totals: [], checks: undefined,
    });
    expect(view(panelSection(undefined, undefined, { ok: false, code: "timeout" }))).toMatchObject({
      collapsed: "unavailable", notices: ["⚠ Status unavailable (timeout)"],
    });
  });

  test("puts the current state first, then outcome totals and pass rates by check", () => {
    const latest = completed({ modelCalled: false, reason: "context-rejected-turn" });
    expect(view(panelSection(summary(), latest, { ok: true }, false, clock))).toEqual({
      header: "⛨ Guard  AUTO  ≥90% ≤10%",
      collapsed: "○ Review unavailable · 4 reviews",
      notices: [],
      latest: ["○ Review unavailable · bash · 14:04", "You already rejected a request this turn"],
      totals,
      checks,
    });
  });

  test("colors a check by whether every review passed it", () => {
    const rows = panelSection(summary(), undefined, { ok: true }, false, clock)!.checks!.rows;
    expect(rows.map((row) => row[1]!.tone)).toEqual(["caution", "success", "success", "success", "caution"]);
    expect(rows.map((row) => row[2]!.tone)).toEqual(["faint", "faint", "faint", "faint", "faint"]);
    expect(rows.map((row) => row[1]!.text.length)).toEqual([7, 10, 10, 10, 7]);
  });

  test("keeps cached totals visible beside a failure code", () => {
    expect(view(panelSection(summary(), undefined, { ok: false, code: "rpc.unavailable" }, false, clock))).toMatchObject({
      collapsed: "unavailable · 4 reviews",
      notices: ["⚠ Status unavailable (rpc.unavailable); showing cached data"],
      totals,
    });
  });

  test("uses observe wording and says when nothing was scored yet", () => {
    const observed = summary({ mode: "observe", reviews: 1, approved: 1, manual: 0, skipped: 0, scored: 1, skips: [],
      passed: passed(1, 1, 1, 1, 1) });
    const latest = completed({ mode: "observe", proposed: "allow", reason: "model-approved", scores: scores(0.96, 0.95, 0.07, 0.04) });
    expect(view(panelSection(observed, latest, { ok: true }, false, clock))).toMatchObject({
      header: "⛨ Guard  OBSERVE  ≥90% ≤10%",
      collapsed: "✓ Would approve · 1 review",
      latest: ["✓ Would approve · bash · 14:04", "All checks passed. You decide."],
      totals: ["1 review this session", "█".repeat(32), "1 would approve"],
    });
    const unscored = summary({ reviews: 1, approved: 0, manual: 0, skipped: 1, scored: 0, skips: [{ reason: "busy", count: 1 }],
      passed: passed(0, 0, 0, 0, 0) });
    delete unscored.average;
    expect(view(panelSection(unscored, undefined, { ok: true }, false, clock))).toMatchObject({
      collapsed: "1 review", totals: ["1 review this session", "█".repeat(32), "1 skipped", "No scored reviews yet."], checks: undefined,
    });
  });

  test("splits the outcome bar by count, with at least one cell for each outcome", () => {
    const bar = panelSection(summary({ reviews: 40, approved: 37, manual: 1, skipped: 1, failed: 1 }), undefined, { ok: true })!.totals[1]!;
    expect(bar.map((segment) => [segment.text.length, segment.tone])).toEqual([[29, "success"], [1, "caution"], [1, "faint"], [1, "error"]]);
  });

  test("shows a review in progress in the collapsed header", () => {
    const evaluating = completed({ phase: "evaluating", proposed: undefined, applied: undefined, reason: undefined });
    expect(view(panelSection(summary(), evaluating, { ok: true }, false, clock))!.collapsed).toBe("… reviewing bash · 4 reviews");
    expect(view(panelSection(undefined, evaluating, undefined, false, clock))).toMatchObject({
      collapsed: "… reviewing bash", latest: ["… Reviewing · bash · 14:04"],
    });
  });

  test("shows remedy text and context warnings", () => {
    const failing = completed({ modelCalled: false, reason: "auth-no-connection", contextWarnings: { compacted: true, outside_project: true } });
    expect(view(panelSection(undefined, failing, { ok: true }, false, clock))!.latest).toEqual([
      "○ Review unavailable · bash · 14:04",
      "No active OpenCode Zen connection",
      "⚠ compacted context · outside-project access",
      "→ Next: Connect OpenCode Zen with an API key in OpenCode, then retry.",
    ]);
  });

  test("shows failed checks, changed evidence, the judge and text-API limits", () => {
    const latest = completed({
      explains: true, reason: "context-changed", proposed: "ask",
      explanation: { summary: "Runs a script.", rationale: "Stale rationale." },
      scores: scores(0.96, 0.6, 0.07, 0.04), changes: ["user"], retried: false,
    });
    const section = view(panelSection(summary(), latest, { ok: true }, false, clock))!;
    expect(section.header).toBe("⛨ Guard  AUTO  ≥80% ≤10%");
    expect(JSON.stringify(section)).not.toContain("Stale rationale");
    expect(section.latest).toEqual(["○ Review unavailable · bash · 14:04", "The review context changed", "Changed: user · not retried"]);
    const fractional = completed({
      threshold: 0.75, explains: true, reason: "model-out-of-scope", proposed: "ask", judge: "gpt-6-luna#low",
      scores: scores(1, 0.62, 0, 0), explanation: { summary: "Runs a script.", rationale: "Outside the task." },
    });
    const awaiting = panelSection({ ...summary(), threshold: 0.75 }, fractional, { ok: true }, true, clock)!;
    expect(view(awaiting)).toMatchObject({
      header: "⛨ Guard  AUTO  ≥62.5% ≤25%",
      latest: [
        "● Needs confirmation · bash · 14:04", " AWAITING YOU ", "✗ Scope 62%", "Judge gpt-6-luna#low",
        "Judge's explanation: Runs a script. Outside the task.",
      ],
    });
    expect(awaiting.latest!.details[0]).toEqual([{ text: " AWAITING YOU ", tone: "warning", style: "badge" }]);
  });

  test("pairs failed checks two to a line", () => {
    const latest = completed({ reason: "model-sensitive-effect", scores: scores(0.2, 0.3, 0.5, 0.95, 0.9, 0) });
    expect(view(panelSection(undefined, latest, { ok: true }, false, clock))!.latest).toEqual([
      "✖ High risk · bash · 14:04", "✗ Sensitivity 95%  ✗ Consent 20%", "✗ Scope 30%  ✗ Confirmation 50%", "✗ Remote 90%",
    ]);
  });

  test("tags subagent reviews in latest line and rolls them into the root summary", () => {
    const store = createReviewSummaryStore();
    const sub = completed({
      sessionID: "child-1", rootSessionID: "root-1",
      proposed: "allow", applied: "allow", reason: "model-approved",
      scores: scores(0.84, 0.85, 0.04, 0.03), explains: true,
    });
    expect(store.add(sub)?.sessionID).toBe("child-1");
    const rootSummary = store.add(sub, "root-1")!;
    expect(rootSummary).toMatchObject({
      sessionID: "root-1", reviews: 1, approved: 1, scored: 1,
      passed: { explicitly_authorized: 1, within_scope: 1, confirmation_required: 1, sensitive_effect: 1, remote_effect: 1 },
    });
    expect(view(panelSection(rootSummary, sub, { ok: true }, false, clock))!.latest![0]).toBe("✓ Approved · bash · subagent · 14:04");
  });
});
