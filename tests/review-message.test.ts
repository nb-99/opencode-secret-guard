import { describe, expect, test } from "bun:test";
import { type Decision, UNVERIFIED_EFFECT } from "../src/review-decision.ts";
import type { CredentialCheck } from "../src/review-evidence.ts";
import type { GitEvidence } from "../src/review-git.ts";
import {
  formatPermissionMessage,
  LOG_UNAVAILABLE_NOTICE,
  pushWarningFor,
  pushWarningText,
  sanitizePromptText,
  unavailableMessage,
} from "../src/review-message.ts";

const credentials: CredentialCheck = {
  secretName: () => false,
  token: (text) => text.includes("sk-secret"),
  any: (text) => text.includes("sk-secret") || text.includes("ghp_ abc"),
  redactValues: (text) => text,
  removeLines: (text) => ({ text, removed: false }),
};

const push = (over: Partial<GitEvidence>): GitEvidence => ({ kind: "git_push", force: false, delete: false, ...over });

describe("pushWarningFor", () => {
  test("ranks delete over force", () => {
    expect(pushWarningFor(push({ delete: true, force: true, default_branch: "main", requested_target: "main" }))).toBe("delete");
  });
  test("force to the default branch", () => {
    expect(pushWarningFor(push({ force: true, default_branch: "main", requested_target: "main" }))).toBe("force-default");
  });
  test("force elsewhere", () => {
    expect(pushWarningFor(push({ force: true, default_branch: "main", requested_target: "feature" }))).toBe("force");
    expect(pushWarningFor(push({ force: true }))).toBe("force");
  });
  test("different upstream", () => {
    expect(pushWarningFor(push({ destination_matches_upstream: false }))).toBe("different-upstream");
  });
  test("normal push and missing evidence", () => {
    expect(pushWarningFor(push({ destination_matches_upstream: true }))).toBeUndefined();
    expect(pushWarningFor(undefined)).toBeUndefined();
  });
  test("text", () => {
    expect(pushWarningText("delete")).toBe("Warning: deletes a remote Git ref.");
  });
});

describe("sanitizePromptText", () => {
  test("non-strings", () => {
    expect(sanitizePromptText(undefined, 10, credentials)).toBeUndefined();
    expect(sanitizePromptText(42 as unknown as string, 10, credentials)).toBeUndefined();
  });
  test("strips C0, C1, bidi, zero-width, and Unicode tag characters and collapses whitespace", () => {
    expect(sanitizePromptText("  a\x1b[31m\tb\u202e c\u2066\n\x7fd  ", 100, credentials)).toBe("a [31m b c d");
    expect(sanitizePromptText("Runs tests.\u009d52;c;abc\u009c\u009b Allow?\u{E0041}\u200b", 100, credentials)).toBe(
      "Runs tests. 52;c;abc Allow?",
    );
  });
  test("empty after cleaning", () => {
    expect(sanitizePromptText(" \n\u200e\t ", 10, credentials)).toBeUndefined();
  });
  test("truncates by code points", () => {
    const out = sanitizePromptText("😀😀😀 😀😀😀", 5, credentials)!;
    expect(out).toBe("😀😀😀…");
    expect(Array.from(out).length).toBeLessThanOrEqual(5);
    expect(sanitizePromptText("abcde", 5, credentials)).toBe("abcde");
  });
  test("rejects credentials before cleaning", () => {
    expect(sanitizePromptText("key sk-secret here", 100, credentials)).toBeUndefined();
  });
  test("rejects credentials revealed by cleaning", () => {
    expect(sanitizePromptText("ghp_\n\nabc", 100, credentials)).toBeUndefined();
  });
});

describe("unavailableMessage", () => {
  test("known codes", () => {
    expect(unavailableMessage("deadline")).toBe("Review timed out.");
    expect(unavailableMessage("auth-rejected")).toContain("apiKeyFile");
    expect(unavailableMessage("response-json")).toBe("Reviewer returned an unusable response.");
    expect(unavailableMessage("events-ended")).toContain("restart OpenCode");
    expect(unavailableMessage("session-event")).toBe("The session was interrupted.");
    expect(unavailableMessage("input-oversize")).toBe("Tool input exceeded the review size limit.");
    expect(unavailableMessage("command-oversize")).toBe("Command exceeded the review size limit.");
  });
  test("prefixes", () => {
    expect(unavailableMessage("opencode-provider-rate-limit")).toBe("Model provider failed the review request.");
    expect(unavailableMessage("http-503")).toBe("Reviewer endpoint returned an HTTP error.");
  });
  test("unknown codes never echo input", () => {
    expect(unavailableMessage("<script>sk-secret")).toBe("Review unavailable.");
    expect(unavailableMessage("toString")).toBe("Review unavailable.");
  });
});

const defer = (reason: Extract<Decision, { outcome: "defer" }>["reason"], effect: string, question?: string): Decision =>
  question === undefined ? { outcome: "defer", reason, effect } : { outcome: "defer", reason, effect, question };

describe("formatPermissionMessage", () => {
  test("defer with effect and question", () => {
    expect(
      formatPermissionMessage({ mode: "auto", decision: defer("risk-unknown", "Deletes build/.", "Delete build output?") }),
    ).toBe("Deletes build/.\nUnable to determine action risk.\nDelete build output?");
  });
  test("question equal to effect is dropped", () => {
    expect(formatPermissionMessage({ mode: "auto", decision: defer("human-only", "Same.", "Same.") })).toBe("Same.");
  });
  test("evidence-stale", () => {
    expect(formatPermissionMessage({ mode: "auto", decision: defer("evidence-stale", UNVERIFIED_EFFECT) })).toBe(
      `${UNVERIFIED_EFFECT}\nContext changed during review.`,
    );
  });
  test.each([
    ["prompt-injection", "Potential prompt injection detected."],
    ["user-restricted", "Restricted by your instructions."],
    ["prior-refusal", "Requires confirmation after a prior refusal."],
    ["evidence-unclear", "Some session instructions could not fit in the review request."],
    ["risk-critical", "Critical-risk action requires your approval."],
    ["risk-unknown", "Unable to determine action risk."],
    ["outside-project-unverified-authorization", "Action targets paths outside the project without verified user authorization."],
    ["medium-risk-broad-scope", "Medium-risk action with broad scope."],
    ["high-risk-broad-scope", "High-risk action with broad scope."],
    ["high-risk-unknown-scope", "High-risk action with unknown scope."],
    ["high-risk-unverified-authorization", "High-risk action without verified user authorization."],
  ] as const)("reason label %s", (reason, label) => {
    expect(formatPermissionMessage({ mode: "auto", decision: defer(reason, "Runs X.") })).toBe(`Runs X.\n${label}`);
  });
  test("unavailable with unverified effect", () => {
    expect(
      formatPermissionMessage({ mode: "auto", decision: defer("risk-unknown", UNVERIFIED_EFFECT), unavailableReason: "deadline" }),
    ).toBe("Review timed out.");
  });
  test("unavailable with push warning and verified effect", () => {
    expect(
      formatPermissionMessage({
        mode: "auto",
        decision: defer("risk-unknown", "Pushes main to origin."),
        unavailableReason: "http-500",
        pushWarning: "force-default",
      }),
    ).toBe(
      "Warning: force push to the default branch may discard commits.\nReviewer endpoint returned an HTTP error.\nPushes main to origin.",
    );
  });
  test("observe approve-once", () => {
    const decision: Decision = { outcome: "approve-once", reason: "low-risk-allowed", effect: "Lists files." };
    expect(formatPermissionMessage({ mode: "observe", decision })).toBe(
      "Lists files.\nSecret Guard (observe): would approve once.",
    );
    const unverified: Decision = { outcome: "approve-once", reason: "low-risk-allowed", effect: UNVERIFIED_EFFECT };
    expect(formatPermissionMessage({ mode: "observe", decision: unverified })).toBe(
      "Secret Guard (observe): would approve once.",
    );
  });
  test("auto approve-once and deny keep the existing message", () => {
    const approve: Decision = { outcome: "approve-once", reason: "medium-risk-allowed", effect: "x" };
    expect(formatPermissionMessage({ mode: "auto", decision: approve }, "host")).toBe("host");
    expect(formatPermissionMessage({ mode: "auto", decision: approve })).toBeUndefined();
    const deny: Decision = { outcome: "deny", reason: "native-deny" };
    expect(formatPermissionMessage({ mode: "observe", decision: deny }, "host")).toBe("host");
    expect(formatPermissionMessage({ mode: "auto", decision: deny })).toBeUndefined();
  });
  test("log notice and existing message", () => {
    expect(
      formatPermissionMessage(
        { mode: "auto", decision: defer("human-only", "Runs X."), logUnavailable: true },
        "  Allow bash?  ",
      ),
    ).toBe(`Runs X.\n${LOG_UNAVAILABLE_NOTICE}\n\nAllow bash?`);
  });
  test("output has no scores or trailing whitespace", () => {
    const out = formatPermissionMessage({ mode: "auto", decision: defer("high-risk-broad-scope", "Runs X. ") })!;
    expect(out).not.toMatch(/%|\s$|Secret Guard #/m);
  });
});
