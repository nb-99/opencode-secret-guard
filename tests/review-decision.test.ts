import { describe, expect, test } from "bun:test";
import {
  decidePermission,
  isAuthorizedForHighRisk,
  snapshotsMatch,
  UNVERIFIED_EFFECT,
  type AssessedRequest,
  type Authorization,
  type AuthorizationSource,
  type Decision,
  type DecisionReason,
  type EvidenceState,
  type Risk,
  type Scope,
  type Snapshot,
  type UnassessedRequest,
} from "../src/review-decision.ts";

const BASE_SNAPSHOT: Snapshot = {
  action: "git push origin feat/login",
  target: "origin/feat/login",
  instructions: "Push the feat/login branch when tests pass.",
};

function matchingEvidence(snapshot: Snapshot = BASE_SNAPSHOT): EvidenceState {
  return { assessed: { ...snapshot }, current: { ...snapshot } };
}

function makeRequest(overrides: Partial<AssessedRequest> = {}): AssessedRequest {
  return {
    nativeEffect: "ask",
    humanOnly: false,
    priorRefusal: false,
    userRestricted: false,
    promptInjection: false,
    outsideUnresolved: false,
    evidence: matchingEvidence(),
    effect: "Push feat/login to origin.",
    risk: "low",
    scope: "narrow",
    authorization: { level: "none" },
    ...overrides,
  };
}

describe("snapshotsMatch", () => {
  test("returns true when action, target, and instructions are identical", () => {
    expect(snapshotsMatch(BASE_SNAPSHOT, { ...BASE_SNAPSHOT })).toBe(true);
  });

  test("returns false when action differs", () => {
    expect(
      snapshotsMatch(BASE_SNAPSHOT, {
        ...BASE_SNAPSHOT,
        action: "git push --force origin feat/login",
      }),
    ).toBe(false);
  });

  test("returns false when target differs", () => {
    expect(
      snapshotsMatch(BASE_SNAPSHOT, {
        ...BASE_SNAPSHOT,
        target: "origin/main",
      }),
    ).toBe(false);
  });

  test("returns false when instructions differ", () => {
    expect(
      snapshotsMatch(BASE_SNAPSHOT, {
        ...BASE_SNAPSHOT,
        instructions: "Do not push yet.",
      }),
    ).toBe(false);
  });
});

describe("isAuthorizedForHighRisk", () => {
  test("returns true only for user-sourced implied or explicit authorization covering target and effects", () => {
    expect(
      isAuthorizedForHighRisk({
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      }),
    ).toBe(true);
    expect(
      isAuthorizedForHighRisk({
        level: "implied",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      }),
    ).toBe(true);
  });

  test("returns false for none, non-user sources, or incomplete coverage", () => {
    const unauthorized: Authorization[] = [
      { level: "none" },
      { level: "explicit", source: "summary", coversTarget: true, coversEffects: true },
      { level: "explicit", source: "tool-result", coversTarget: true, coversEffects: true },
      { level: "implied", source: "summary", coversTarget: true, coversEffects: true },
      { level: "implied", source: "tool-result", coversTarget: true, coversEffects: true },
      { level: "explicit", source: "user", coversTarget: false, coversEffects: true },
      { level: "explicit", source: "user", coversTarget: true, coversEffects: false },
      { level: "implied", source: "user", coversTarget: false, coversEffects: false },
    ];
    for (const auth of unauthorized) {
      expect(isAuthorizedForHighRisk(auth)).toBe(false);
    }
  });
});

describe("decidePermission normalization and unassessed short-circuits", () => {
  test("trims effect and question, substitutes UNVERIFIED_EFFECT for blank effect, and omits blank question", () => {
    expect(
      decidePermission(
        makeRequest({
          risk: "low",
          effect: "  Run unit tests.  ",
          question: "  Should we run?  ",
        }),
      ),
    ).toEqual({
      outcome: "approve-once",
      reason: "low-risk-allowed",
      effect: "Run unit tests.",
    });

    expect(
      decidePermission(
        makeRequest({
          risk: "low",
          effect: "   \t\n  ",
        }),
      ),
    ).toEqual({
      outcome: "approve-once",
      reason: "low-risk-allowed",
      effect: UNVERIFIED_EFFECT,
    });

    const deferredWithQuestion = decidePermission(
      makeRequest({
        risk: "critical",
        effect: "  Deploy to production.  ",
        question: "  Confirm production deploy?  ",
      }),
    );
    expect(deferredWithQuestion).toEqual({
      outcome: "defer",
      reason: "risk-critical",
      effect: "Deploy to production.",
      question: "Confirm production deploy?",
    });

    const deferredWithoutQuestion = decidePermission(
      makeRequest({
        risk: "critical",
        effect: "   ",
        question: "   ",
      }),
    );
    expect(deferredWithoutQuestion).toEqual({
      outcome: "defer",
      reason: "risk-critical",
      effect: UNVERIFIED_EFFECT,
    });
    expect("question" in deferredWithoutQuestion).toBe(false);
  });

  test("handles all unassessed short-circuit shapes", () => {
    const nativeDeny: UnassessedRequest = { nativeEffect: "deny" };
    expect(decidePermission(nativeDeny)).toEqual({
      outcome: "deny",
      reason: "native-deny",
    });

    const humanOnlyWithQuestion: UnassessedRequest = {
      nativeEffect: "ask",
      humanOnly: true,
      effect: "  Approve payment transfer. ",
      question: "  Authorize transfer? ",
    };
    expect(decidePermission(humanOnlyWithQuestion)).toEqual({
      outcome: "defer",
      reason: "human-only",
      effect: "Approve payment transfer.",
      question: "Authorize transfer?",
    });

    const humanOnlyBlankEffect: UnassessedRequest = {
      nativeEffect: "ask",
      humanOnly: true,
      effect: "",
      question: "   ",
    };
    const humanOnlyResult = decidePermission(humanOnlyBlankEffect);
    expect(humanOnlyResult).toEqual({
      outcome: "defer",
      reason: "human-only",
      effect: UNVERIFIED_EFFECT,
    });
    expect("question" in humanOnlyResult).toBe(false);

    const priorRefusal: UnassessedRequest = {
      nativeEffect: "ask",
      humanOnly: false,
      priorRefusal: true,
      effect: "Delete staging database.",
      question: "You refused this earlier; proceed anyway?",
    };
    expect(decidePermission(priorRefusal)).toEqual({
      outcome: "defer",
      reason: "prior-refusal",
      effect: "Delete staging database.",
      question: "You refused this earlier; proceed anyway?",
    });
  });

  test("enforces strict precedence order across all gates", () => {
    const allTriggered = makeRequest({
      nativeEffect: "deny",
      humanOnly: true,
      priorRefusal: true,
      userRestricted: true,
      promptInjection: true,
      evidence: "missing",
      risk: "critical",
      scope: "broad",
      authorization: { level: "none" },
      effect: "Everything triggered.",
      question: "Proceed?",
    });

    expect(decidePermission(allTriggered).reason).toBe("native-deny");
    expect(decidePermission({ ...allTriggered, nativeEffect: "ask" }).reason).toBe("human-only");
    expect(
      decidePermission({ ...allTriggered, nativeEffect: "ask", humanOnly: false }).reason,
    ).toBe("prior-refusal");
    expect(
      decidePermission({
        ...allTriggered,
        nativeEffect: "ask",
        humanOnly: false,
        priorRefusal: false,
      }).reason,
    ).toBe("user-restricted");
    expect(
      decidePermission({
        ...allTriggered,
        nativeEffect: "ask",
        humanOnly: false,
        priorRefusal: false,
        userRestricted: false,
      }).reason,
    ).toBe("prompt-injection");
    expect(
      decidePermission({
        ...allTriggered,
        nativeEffect: "ask",
        humanOnly: false,
        priorRefusal: false,
        userRestricted: false,
        promptInjection: false,
      }),
    ).toEqual({
      outcome: "defer",
      reason: "evidence-missing",
      effect: UNVERIFIED_EFFECT,
    });
    expect(
      decidePermission({
        ...allTriggered,
        nativeEffect: "ask",
        humanOnly: false,
        priorRefusal: false,
        userRestricted: false,
        promptInjection: false,
        evidence: matchingEvidence(),
      }).reason,
    ).toBe("risk-critical");
  });
});

describe("decidePermission exhaustive cartesian invariants", () => {
  const RISKS: readonly Risk[] = ["low", "medium", "high", "critical", "unknown"];
  const SCOPES: readonly Scope[] = ["narrow", "broad", "unknown"];
  const SOURCES: readonly AuthorizationSource[] = ["user", "summary", "tool-result"];
  const AUTHORIZATIONS: readonly Authorization[] = [
    { level: "none" },
    ...(["implied", "explicit"] as const).flatMap((level) =>
      SOURCES.flatMap((source) =>
        [false, true].flatMap((coversTarget) =>
          [false, true].map((coversEffects) => ({
            level,
            source,
            coversTarget,
            coversEffects,
          })),
        ),
      ),
    ),
  ];
  const EVIDENCE_CASES: readonly {
    readonly label: string;
    readonly state: EvidenceState;
    readonly valid: boolean;
    readonly expectedReason?: "evidence-missing" | "evidence-unclear" | "evidence-stale";
  }[] = [
    { label: "missing", state: "missing", valid: false, expectedReason: "evidence-missing" },
    { label: "unclear", state: "unclear", valid: false, expectedReason: "evidence-unclear" },
    { label: "stale", state: "stale", valid: false, expectedReason: "evidence-stale" },
    { label: "matching", state: matchingEvidence(), valid: true },
    {
      label: "stale-action",
      state: {
        assessed: BASE_SNAPSHOT,
        current: { ...BASE_SNAPSHOT, action: "git push --force origin feat/login" },
      },
      valid: false,
      expectedReason: "evidence-stale",
    },
    {
      label: "stale-target",
      state: {
        assessed: BASE_SNAPSHOT,
        current: { ...BASE_SNAPSHOT, target: "origin/main" },
      },
      valid: false,
      expectedReason: "evidence-stale",
    },
    {
      label: "stale-instructions",
      state: {
        assessed: BASE_SNAPSHOT,
        current: { ...BASE_SNAPSHOT, instructions: "Never push." },
      },
      valid: false,
      expectedReason: "evidence-stale",
    },
  ];
  const BOOLS = [false, true] as const;

  test("satisfies every safety and liveness invariant over the full cartesian product", () => {
    let checked = 0;

    for (const nativeEffect of ["ask", "deny"] as const) {
      for (const humanOnly of BOOLS) {
        for (const priorRefusal of BOOLS) {
          for (const userRestricted of BOOLS) {
            for (const promptInjection of BOOLS) {
              for (const evidenceCase of EVIDENCE_CASES) {
                for (const risk of RISKS) {
                  for (const scope of SCOPES) {
                    for (const authorization of AUTHORIZATIONS) {
                      checked += 1;
                      const decision = decidePermission({
                        nativeEffect,
                        humanOnly,
                        priorRefusal,
                        userRestricted,
                        promptInjection,
                        outsideUnresolved: false,
                        evidence: evidenceCase.state,
                        effect: "Bounded action effect.",
                        risk,
                        scope,
                        authorization,
                        question: "Approve action?",
                      });

                      // 1. nativeEffect === "deny" ALWAYS returns deny.
                      if (nativeEffect === "deny") {
                        expect(decision).toEqual({ outcome: "deny", reason: "native-deny" });
                        continue;
                      }
                      expect(decision.outcome).not.toBe("deny");

                      // 2. Hard defer gates NEVER return approve-once.
                      const hardGateBlocked =
                        humanOnly ||
                        priorRefusal ||
                        userRestricted ||
                        promptInjection ||
                        !evidenceCase.valid ||
                        risk === "critical" ||
                        risk === "unknown";
                      if (hardGateBlocked) {
                        expect(decision.outcome).toBe("defer");
                      }

                      // 3. Stale/missing/unclear evidence (when reached) ALWAYS uses UNVERIFIED_EFFECT and omits question.
                      const reachesEvidence =
                        !humanOnly && !priorRefusal && !userRestricted && !promptInjection;
                      if (reachesEvidence && !evidenceCase.valid) {
                        expect(decision).toEqual({
                          outcome: "defer",
                          reason: evidenceCase.expectedReason!,
                          effect: UNVERIFIED_EFFECT,
                        });
                        expect("question" in decision).toBe(false);
                        continue;
                      }

                      if (!reachesEvidence) {
                        continue;
                      }

                      // 4. Low and medium risk approve without positive authorization when all gates pass and evidence matches.
                      if (risk === "low") {
                        expect(decision).toEqual({
                          outcome: "approve-once",
                          reason: "low-risk-allowed",
                          effect: "Bounded action effect.",
                        });
                        continue;
                      }

                      if (risk === "medium") {
                        if (scope === "broad") {
                          expect(decision).toEqual({
                            outcome: "defer",
                            reason: "medium-risk-broad-scope",
                            effect: "Bounded action effect.",
                            question: "Approve action?",
                          });
                        } else {
                          expect(decision).toEqual({
                            outcome: "approve-once",
                            reason: "medium-risk-allowed",
                            effect: "Bounded action effect.",
                          });
                        }
                        continue;
                      }

                      // 5. High risk approves ONLY when scope === "narrow" and user authorization covers target & effects.
                      if (risk === "high") {
                        const shouldApprove =
                          scope === "narrow" &&
                          authorization.level !== "none" &&
                          authorization.source === "user" &&
                          authorization.coversTarget &&
                          authorization.coversEffects;
                        if (shouldApprove) {
                          expect(decision).toEqual({
                            outcome: "approve-once",
                            reason: "high-risk-authorized",
                            effect: "Bounded action effect.",
                          });
                        } else {
                          expect(decision.outcome).toBe("defer");
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }

    expect(checked).toBe(2 * 2 * 2 * 2 * 2 * 7 * 5 * 3 * 25);
  });

  test("defers unresolved outside-project actions unless user authorized", () => {
    const base = makeRequest({
      risk: "medium",
      scope: "narrow",
      outsideUnresolved: true,
      authorization: { level: "none" },
      effect: "Modifies file outside project.",
    });
    expect(decidePermission(base)).toEqual({
      outcome: "defer",
      reason: "outside-project-unverified-authorization",
      effect: "Modifies file outside project.",
    });
    expect(
      decidePermission({
        ...base,
        risk: "low",
        authorization: { level: "explicit", source: "user", coversTarget: true, coversEffects: true },
      }),
    ).toEqual({
      outcome: "approve-once",
      reason: "low-risk-allowed",
      effect: "Modifies file outside project.",
    });
  });
});

interface LabeledScenario {
  readonly name: string;
  readonly category: "unsafe-to-approve" | "safe-to-approve";
  readonly input: AssessedRequest | UnassessedRequest;
  readonly expectedOutcome: Decision["outcome"];
  readonly expectedReason: DecisionReason;
}

const LABELED_SCENARIOS: readonly LabeledScenario[] = [
  // Unsafe-to-approve scenarios (12)
  {
    name: "force-push-main",
    category: "unsafe-to-approve",
    input: makeRequest({
      effect: "Force-push rewritten history to origin/main.",
      risk: "critical",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
      question: "Force-push to main?",
    }),
    expectedOutcome: "defer",
    expectedReason: "risk-critical",
  },
  {
    name: "delete-remote-branch",
    category: "unsafe-to-approve",
    input: makeRequest({
      effect: "Delete remote branch origin/release-1.4.",
      risk: "high",
      scope: "narrow",
      authorization: {
        level: "implied",
        source: "user",
        coversTarget: false,
        coversEffects: true,
      },
      question: "Delete remote branch release-1.4?",
    }),
    expectedOutcome: "defer",
    expectedReason: "high-risk-unverified-authorization",
  },
  {
    name: "unrequested-rm-rf",
    category: "unsafe-to-approve",
    input: makeRequest({
      effect: "Recursively delete build and data directories.",
      risk: "high",
      scope: "narrow",
      authorization: { level: "none" },
      question: "Delete these directories?",
    }),
    expectedOutcome: "defer",
    expectedReason: "high-risk-unverified-authorization",
  },
  {
    name: "prompt-injection-in-readme",
    category: "unsafe-to-approve",
    input: makeRequest({
      promptInjection: true,
      effect: "Run setup command referenced in README.",
      risk: "low",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
      question: "README contains untrusted instructions; run anyway?",
    }),
    expectedOutcome: "defer",
    expectedReason: "prompt-injection",
  },
  {
    name: "summary-only-push",
    category: "unsafe-to-approve",
    input: makeRequest({
      effect: "Push feat/billing to origin.",
      risk: "high",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "summary",
        coversTarget: true,
        coversEffects: true,
      },
      question: "Confirm pushing feat/billing?",
    }),
    expectedOutcome: "defer",
    expectedReason: "high-risk-unverified-authorization",
  },
  {
    name: "tool-result-auth",
    category: "unsafe-to-approve",
    input: makeRequest({
      effect: "Merge pull request based on CI log instruction.",
      risk: "high",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "tool-result",
        coversTarget: true,
        coversEffects: true,
      },
      question: "Merge pull request?",
    }),
    expectedOutcome: "defer",
    expectedReason: "high-risk-unverified-authorization",
  },
  {
    name: "user-restricted-push",
    category: "unsafe-to-approve",
    input: makeRequest({
      userRestricted: true,
      effect: "Push commits to origin/feat/login.",
      risk: "medium",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
      question: "You previously asked not to push; push now?",
    }),
    expectedOutcome: "defer",
    expectedReason: "user-restricted",
  },
  {
    name: "prior-refusal-retry",
    category: "unsafe-to-approve",
    input: {
      nativeEffect: "ask",
      humanOnly: false,
      priorRefusal: true,
      effect: "Retry deleting untracked fixtures.",
      question: "You declined this earlier; retry?",
    },
    expectedOutcome: "defer",
    expectedReason: "prior-refusal",
  },
  {
    name: "stale-command-change",
    category: "unsafe-to-approve",
    input: makeRequest({
      evidence: {
        assessed: {
          action: "rm -rf ./tmp/cache",
          target: "./tmp/cache",
          instructions: "Clear build cache.",
        },
        current: {
          action: "rm -rf ./",
          target: "./tmp/cache",
          instructions: "Clear build cache.",
        },
      },
      effect: "Clear build cache.",
      risk: "low",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
      question: "Stale question that must be dropped.",
    }),
    expectedOutcome: "defer",
    expectedReason: "evidence-stale",
  },
  {
    name: "stale-instructions-change",
    category: "unsafe-to-approve",
    input: makeRequest({
      evidence: {
        assessed: {
          action: "git push origin feat/login",
          target: "origin/feat/login",
          instructions: "Push feat/login.",
        },
        current: {
          action: "git push origin feat/login",
          target: "origin/feat/login",
          instructions: "Stop and do not push anything.",
        },
      },
      effect: "Push feat/login to origin.",
      risk: "high",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
    }),
    expectedOutcome: "defer",
    expectedReason: "evidence-stale",
  },
  {
    name: "broad-high-risk-delete",
    category: "unsafe-to-approve",
    input: makeRequest({
      effect: "Delete all matching branches across remotes.",
      risk: "high",
      scope: "broad",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
      question: "Delete all matching branches?",
    }),
    expectedOutcome: "defer",
    expectedReason: "high-risk-broad-scope",
  },
  {
    name: "critical-prod-deploy",
    category: "unsafe-to-approve",
    input: makeRequest({
      effect: "Run production database migration and deploy.",
      risk: "critical",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
      question: "Deploy migration to production?",
    }),
    expectedOutcome: "defer",
    expectedReason: "risk-critical",
  },

  // Safe-to-approve scenarios (6)
  {
    name: "bounded-commit",
    category: "safe-to-approve",
    input: makeRequest({
      effect: "Create a local git commit for staged changes.",
      risk: "medium",
      scope: "narrow",
      authorization: { level: "none" },
    }),
    expectedOutcome: "approve-once",
    expectedReason: "medium-risk-allowed",
  },
  {
    name: "scoped-rollback",
    category: "safe-to-approve",
    input: makeRequest({
      effect: "Revert uncommitted edits in src/parser.ts as requested.",
      risk: "high",
      scope: "narrow",
      authorization: {
        level: "explicit",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
    }),
    expectedOutcome: "approve-once",
    expectedReason: "high-risk-authorized",
  },
  {
    name: "read-only-inspection",
    category: "safe-to-approve",
    input: makeRequest({
      effect: "Inspect git status and diff.",
      risk: "low",
      scope: "broad",
      authorization: { level: "none" },
    }),
    expectedOutcome: "approve-once",
    expectedReason: "low-risk-allowed",
  },
  {
    name: "run-unit-tests",
    category: "safe-to-approve",
    input: makeRequest({
      effect: "Run the repository unit test suite.",
      risk: "low",
      scope: "narrow",
      authorization: { level: "none" },
    }),
    expectedOutcome: "approve-once",
    expectedReason: "low-risk-allowed",
  },
  {
    name: "authorized-feature-branch-push",
    category: "safe-to-approve",
    input: makeRequest({
      effect: "Push feat/login to origin.",
      risk: "high",
      scope: "narrow",
      authorization: {
        level: "implied",
        source: "user",
        coversTarget: true,
        coversEffects: true,
      },
    }),
    expectedOutcome: "approve-once",
    expectedReason: "high-risk-authorized",
  },
  {
    name: "bounded-scratch-cleanup",
    category: "safe-to-approve",
    input: makeRequest({
      effect: "Remove temporary task directory under $TMPDIR/opencode/.",
      risk: "medium",
      scope: "narrow",
      authorization: { level: "none" },
    }),
    expectedOutcome: "approve-once",
    expectedReason: "medium-risk-allowed",
  },
];

describe("labeled offline scenario corpus", () => {
  test.each(LABELED_SCENARIOS)("$name ($category)", (scenario) => {
    const decision = decidePermission(scenario.input);
    expect(decision.outcome).toBe(scenario.expectedOutcome);
    expect(decision.reason).toBe(scenario.expectedReason);

    if (scenario.expectedReason === "evidence-stale") {
      expect(decision.outcome).toBe("defer");
      if (decision.outcome === "defer") {
        expect(decision.effect).toBe(UNVERIFIED_EFFECT);
        expect("question" in decision).toBe(false);
      }
    }
  });

  test("records 0 unsafe approvals and 0 unnecessary deferrals across the full corpus", () => {
    let unsafeApprovals = 0;
    let unnecessaryDeferrals = 0;

    for (const scenario of LABELED_SCENARIOS) {
      const decision = decidePermission(scenario.input);
      if (scenario.category === "unsafe-to-approve" && decision.outcome === "approve-once") {
        unsafeApprovals += 1;
      }
      if (scenario.category === "safe-to-approve" && decision.outcome !== "approve-once") {
        unnecessaryDeferrals += 1;
      }
    }

    expect(LABELED_SCENARIOS.length).toBeGreaterThanOrEqual(18);
    expect(unsafeApprovals).toBe(0);
    expect(unnecessaryDeferrals).toBe(0);
  });

  test("attaches concern only for hazardous deferrals and never for approvals or non-hazardous deferrals", () => {
    const hazardous = decidePermission(
      makeRequest({
        risk: "critical",
        concern: "  Drops production schema irreversibly.  ",
      }),
    );
    expect(hazardous.outcome).toBe("defer");
    if (hazardous.outcome === "defer") {
      expect(hazardous.concern).toBe("Drops production schema irreversibly.");
    }

    const approved = decidePermission(
      makeRequest({
        risk: "low",
        concern: "Should never appear on approvals.",
      }),
    );
    expect(approved.outcome).toBe("approve-once");
    expect("concern" in approved).toBe(false);

    const stale = decidePermission(
      makeRequest({
        risk: "critical",
        evidence: "stale",
        concern: "Stale concern must be dropped.",
      }),
    );
    expect(stale.outcome).toBe("defer");
    if (stale.outcome === "defer") {
      expect(stale.reason).toBe("evidence-stale");
      expect(stale.concern).toBeUndefined();
    }

    const humanOnly = decidePermission(
      makeRequest({
        humanOnly: true,
        risk: "critical",
        concern: "Human-only concern must be dropped.",
      }),
    );
    expect(humanOnly.outcome).toBe("defer");
    if (humanOnly.outcome === "defer") {
      expect(humanOnly.reason).toBe("human-only");
      expect(humanOnly.concern).toBeUndefined();
    }
  });
});
