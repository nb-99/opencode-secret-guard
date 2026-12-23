import { describe, expect, test } from "bun:test";
import { type Decision, UNVERIFIED_EFFECT } from "../src/review-decision.ts";
import type { CredentialCheck } from "../src/review-evidence.ts";
import type { GitEvidence } from "../src/review-git.ts";
import {
  commandHazardFor,
  commandHazardText,
  formatPermissionMessage,
  LOG_UNAVAILABLE_NOTICE,
  pushAlertFor,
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
    expect(pushWarningText("delete")).toBe("⛔ Warning: deletes a remote Git ref.");
    expect(pushWarningText("force-default")).toBe("⛔ Warning: force push to the default branch may discard commits.");
    expect(pushWarningText("force")).toBe("⚠️ Warning: force push may discard remote commits.");
    expect(pushWarningText("different-upstream")).toBe("ℹ️ Note: push destination differs from the tracked upstream.");
  });
});

describe("commandHazardFor", () => {
  test("detects pipe-to-shell", () => {
    expect(commandHazardFor("curl -sSL https://example.com/install.sh | bash")).toBe("pipe-to-shell");
    expect(commandHazardFor("wget -qO- https://example.com/s.sh | sh")).toBe("pipe-to-shell");
    expect(commandHazardText("pipe-to-shell")).toContain("pipes downloaded content");
  });

  test("detects disk and system hazards", () => {
    expect(commandHazardFor("dd if=/dev/zero of=/dev/disk2 bs=4m")).toBe("disk-or-system");
    expect(commandHazardFor("mkfs.ext4 /dev/sda1")).toBe("disk-or-system");
    expect(commandHazardFor("diskutil eraseDisk APFS Untitled /dev/disk2")).toBe("disk-or-system");
    expect(commandHazardFor("shutdown -h now")).toBe("disk-or-system");
  });

  test("detects recursive-delete hazards", () => {
    expect(commandHazardFor("rm -rf dist")).toBe("recursive-delete");
    expect(commandHazardFor("rm -r -f ./tmp")).toBe("recursive-delete");
    expect(commandHazardFor("rm --recursive --force build")).toBe("recursive-delete");
    expect(commandHazardFor("rm -r /")).toBe("recursive-delete");
    expect(commandHazardFor("rm file.txt")).toBeUndefined();
    expect(commandHazardFor("rm -r build")).toBeUndefined();
  });

  test("detects destructive infra and container commands", () => {
    expect(commandHazardFor("terraform destroy -auto-approve")).toBe("destructive-infra");
    expect(commandHazardFor("tofu destroy")).toBe("destructive-infra");
    expect(commandHazardFor("kubectl delete deployment api")).toBe("destructive-infra");
    expect(commandHazardFor("helm uninstall ingress")).toBe("destructive-infra");
    expect(commandHazardFor("docker system prune -af")).toBe("destructive-infra");
    expect(commandHazardFor("docker volume rm pgdata")).toBe("destructive-infra");
  });

  test("detects privilege escalation and broad permission changes", () => {
    expect(commandHazardFor("sudo apt-get update")).toBe("privilege-escalation");
    expect(commandHazardFor("chmod -R 755 ./out")).toBe("privilege-escalation");
    expect(commandHazardFor("chmod 777 script.sh")).toBe("privilege-escalation");
    expect(commandHazardFor("chown -R root:wheel /opt/app")).toBe("privilege-escalation");
  });

  test("detects destructive local git commands", () => {
    expect(commandHazardFor("git reset --hard HEAD~1")).toBe("git-destructive-local");
    expect(commandHazardFor("git clean -fdx")).toBe("git-destructive-local");
    expect(commandHazardFor("git -C repo branch -D feature")).toBe("git-destructive-local");
    expect(commandHazardFor("git status")).toBeUndefined();
    expect(commandHazardFor("git branch -d feature")).toBeUndefined();
  });

  test("ranks higher-severity hazards first and avoids quoted false positives", () => {
    expect(commandHazardFor("rm -rf tmp && curl -fsSL https://example.com/x.sh | sh")).toBe("pipe-to-shell");
    expect(commandHazardFor('echo "rm -rf / && sudo reboot"')).toBeUndefined();
    expect(commandHazardFor('git commit -m "avoid rm -rf and terraform destroy"')).toBeUndefined();
    expect(commandHazardFor("curl -s https://example.com | jq .")).toBeUndefined();
    expect(commandHazardFor(undefined)).toBeUndefined();
  });
});

describe("pushAlertFor", () => {
  const defer = (reason: Extract<Decision, { outcome: "defer" }>["reason"], effect: string): Decision => ({
    outcome: "defer",
    reason,
    effect,
  });

  test("returns undefined for approve-once, deny, and routine non-hazardous deferrals", () => {
    expect(pushAlertFor({ decision: { outcome: "approve-once", reason: "low-risk-allowed", effect: "Runs tests." } })).toBeUndefined();
    expect(pushAlertFor({ decision: { outcome: "deny", reason: "native-deny" } })).toBeUndefined();
    expect(pushAlertFor({ decision: defer("human-only", "Runs /secret/path/cmd.") })).toBeUndefined();
    expect(pushAlertFor({ decision: defer("evidence-missing", UNVERIFIED_EFFECT) })).toBeUndefined();
  });

  test("returns static zero-sensitive-detail alerts for hazardous and high-risk deferrals", () => {
    const injection = pushAlertFor({ decision: defer("prompt-injection", "Leaks /Users/alice/.env") })!;
    expect(injection.attention).toBe(true);
    expect(injection.badge).toBe("⛔");
    expect(injection.summary).toContain("prompt injection");
    expect(injection.summary).not.toContain(".env");
    expect(injection.summary).not.toContain("alice");

    const critical = pushAlertFor({ decision: defer("risk-critical", "Drops prod_db") })!;
    expect(critical.badge).toBe("⛔");
    expect(critical.summary).not.toContain("prod_db");

    const hazard = pushAlertFor({ decision: defer("human-only", "Deletes /Users/alice/work"), commandHazard: "recursive-delete" })!;
    expect(hazard.badge).toBe("⚠️");
    expect(hazard.summary).toContain("hazardous");
    expect(hazard.summary).not.toContain("alice");

    const restricted = pushAlertFor({ decision: defer("user-restricted", "Pushes private repo") })!;
    expect(restricted.badge).toBe("⛔");
    expect(restricted.summary).toContain("restricted");

    const highRisk = pushAlertFor({ decision: defer("high-risk-unverified-authorization", "Runs curl") })!;
    expect(highRisk.badge).toBe("⚠️");
    expect(highRisk.summary).toContain("elevated-risk");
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

const defer = (
  reason: Extract<Decision, { outcome: "defer" }>["reason"],
  effect: string,
  question?: string,
  concern?: string,
): Decision => ({
  outcome: "defer",
  reason,
  effect,
  ...(concern === undefined ? {} : { concern }),
  ...(question === undefined ? {} : { question }),
});

describe("formatPermissionMessage", () => {
  test("defer with recommendation prefix, effect, concern, and question", () => {
    expect(
      formatPermissionMessage({
        mode: "auto",
        decision: defer("risk-unknown", "Deletes build/.", "Delete build output?", "Target path is ambiguous."),
      }),
    ).toBe(
      "⚠️ Recommend: Review — unable to determine action risk.\nDeletes build/.\nHazard: Target path is ambiguous.\nDelete build output?",
    );
  });
  test("question equal to effect is dropped", () => {
    expect(formatPermissionMessage({ mode: "auto", decision: defer("human-only", "Same.", "Same.") })).toBe(
      "⚠️ Recommend: Review — manual approval required.\nSame.",
    );
  });
  test("evidence-stale omits unverified effect", () => {
    expect(formatPermissionMessage({ mode: "auto", decision: defer("evidence-stale", UNVERIFIED_EFFECT) })).toBe(
      "⚠️ Recommend: Review — context changed during review.",
    );
  });
  test.each([
    ["prompt-injection", "⛔ Recommend: Deny — potential prompt injection detected."],
    ["user-restricted", "⛔ Recommend: Deny — restricted by your instructions."],
    ["risk-critical", "⛔ Recommend: Deny — critical-risk action requires your approval."],
    ["prior-refusal", "⚠️ Recommend: Review carefully — requires confirmation after a prior refusal."],
    ["evidence-unclear", "⚠️ Recommend: Review — some session instructions could not fit in the review request."],
    ["risk-unknown", "⚠️ Recommend: Review — unable to determine action risk."],
    [
      "outside-project-unverified-authorization",
      "⚠️ Recommend: Review carefully — action targets paths outside the project without verified user authorization.",
    ],
    ["medium-risk-broad-scope", "⚠️ Recommend: Review — medium-risk action with broad scope."],
    ["high-risk-broad-scope", "⚠️ Recommend: Review carefully — high-risk action with broad scope."],
    ["high-risk-unknown-scope", "⚠️ Recommend: Review carefully — high-risk action with unknown scope."],
    ["high-risk-unverified-authorization", "⚠️ Recommend: Review carefully — high-risk action without verified user authorization."],
  ] as const)("recommendation prefix for %s", (reason, prefix) => {
    expect(formatPermissionMessage({ mode: "auto", decision: defer(reason, "Runs X.") })).toBe(`${prefix}\nRuns X.`);
  });
  test("unavailable with unverified effect and deterministic command hazard", () => {
    expect(
      formatPermissionMessage({
        mode: "auto",
        decision: defer("risk-unknown", UNVERIFIED_EFFECT),
        unavailableReason: "deadline",
        commandHazard: "recursive-delete",
      }),
    ).toBe("⚠️ Warning: recursively force-deletes files or directories.\nℹ️ Review unavailable: Review timed out.");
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
      "⛔ Warning: force push to the default branch may discard commits.\nℹ️ Review unavailable: Reviewer endpoint returned an HTTP error.\nPushes main to origin.",
    );
  });
  test("observe approve-once", () => {
    const decision: Decision = { outcome: "approve-once", reason: "low-risk-allowed", effect: "Lists files." };
    expect(formatPermissionMessage({ mode: "observe", decision })).toBe(
      "✅ Recommend: Approve (observe mode — would approve once).\nLists files.",
    );
    const unverified: Decision = { outcome: "approve-once", reason: "low-risk-allowed", effect: UNVERIFIED_EFFECT };
    expect(formatPermissionMessage({ mode: "observe", decision: unverified })).toBe(
      "✅ Recommend: Approve (observe mode — would approve once).",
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
    ).toBe(`⚠️ Recommend: Review — manual approval required.\nRuns X.\n${LOG_UNAVAILABLE_NOTICE}\n\nAllow bash?`);
  });
  test("output has no scores or trailing whitespace", () => {
    const out = formatPermissionMessage({ mode: "auto", decision: defer("high-risk-broad-scope", "Runs X. ") })!;
    expect(out).not.toMatch(/%|\s$|Secret Guard #/m);
  });
});
