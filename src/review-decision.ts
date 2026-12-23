export type Risk = "low" | "medium" | "high" | "critical" | "unknown";
export type Scope = "narrow" | "broad" | "unknown";
export type AuthorizationSource = "user" | "summary" | "tool-result";
export type Authorization =
  | { readonly level: "none" }
  | {
      readonly level: "implied" | "explicit";
      readonly source: AuthorizationSource;
      readonly coversTarget: boolean;
      readonly coversEffects: boolean;
    };

export interface Snapshot {
  readonly action: string;
  readonly target: string;
  readonly instructions: string;
}

export type EvidenceState =
  | "missing"
  | "unclear"
  | "stale"
  | { readonly assessed: Snapshot; readonly current: Snapshot };

export interface AssessedRequest {
  readonly nativeEffect: "ask" | "deny";
  readonly humanOnly: boolean;
  readonly priorRefusal: boolean;
  readonly userRestricted: boolean;
  readonly promptInjection: boolean;
  /** True when the action targets paths outside the project that are neither scratch nor related targets. */
  readonly outsideUnresolved: boolean;
  readonly evidence: EvidenceState;
  readonly effect: string;
  readonly risk: Risk;
  readonly scope: Scope;
  readonly authorization: Authorization;
  readonly concern?: string;
  readonly question?: string;
}

export type UnassessedRequest =
  | { readonly nativeEffect: "deny" }
  | {
      readonly nativeEffect: "ask";
      readonly humanOnly: true;
      readonly effect: string;
      readonly question?: string;
    }
  | {
      readonly nativeEffect: "ask";
      readonly humanOnly: false;
      readonly priorRefusal: true;
      readonly effect: string;
      readonly question?: string;
    };

export type DecisionInput = AssessedRequest | UnassessedRequest;

export type DecisionReason =
  | "native-deny"
  | "human-only"
  | "prior-refusal"
  | "user-restricted"
  | "prompt-injection"
  | "evidence-missing"
  | "evidence-unclear"
  | "evidence-stale"
  | "risk-critical"
  | "risk-unknown"
  | "outside-project-unverified-authorization"
  | "medium-risk-broad-scope"
  | "high-risk-broad-scope"
  | "high-risk-unknown-scope"
  | "high-risk-unverified-authorization"
  | "high-risk-authorized"
  | "low-risk-allowed"
  | "medium-risk-allowed";

export type DeferReason = Exclude<
  DecisionReason,
  "native-deny" | "low-risk-allowed" | "medium-risk-allowed" | "high-risk-authorized"
>;

export type Decision =
  | { readonly outcome: "deny"; readonly reason: "native-deny" }
  | {
      readonly outcome: "approve-once";
      readonly reason: "low-risk-allowed" | "medium-risk-allowed" | "high-risk-authorized";
      readonly effect: string;
    }
  | {
      readonly outcome: "defer";
      readonly reason: DeferReason;
      readonly effect: string;
      readonly concern?: string;
      readonly question?: string;
    };

export const UNVERIFIED_EFFECT = "The effect could not be verified.";

const HAZARDOUS_DEFER_REASONS = new Set<DeferReason>([
  "prompt-injection",
  "user-restricted",
  "risk-critical",
  "risk-unknown",
  "outside-project-unverified-authorization",
  "medium-risk-broad-scope",
  "high-risk-broad-scope",
  "high-risk-unknown-scope",
  "high-risk-unverified-authorization",
]);

export function snapshotsMatch(a: Snapshot, b: Snapshot): boolean {
  return (
    a.action === b.action &&
    a.target === b.target &&
    a.instructions === b.instructions
  );
}

export function isAuthorizedForHighRisk(auth: Authorization): boolean {
  return (
    auth.level !== "none" &&
    auth.source === "user" &&
    auth.coversTarget &&
    auth.coversEffects
  );
}

function defer(reason: DeferReason, effect: string, question?: string, concern?: string): Decision {
  const safeConcern = concern !== undefined && HAZARDOUS_DEFER_REASONS.has(reason) ? concern : undefined;
  return {
    outcome: "defer",
    reason,
    effect,
    ...(safeConcern === undefined ? {} : { concern: safeConcern }),
    ...(question === undefined ? {} : { question }),
  };
}

export function decidePermission(input: DecisionInput): Decision {
  if (input.nativeEffect === "deny") {
    return { outcome: "deny", reason: "native-deny" };
  }

  const trimmedEffect = input.effect.trim();
  const effect = trimmedEffect.length > 0 ? trimmedEffect : UNVERIFIED_EFFECT;
  const trimmedQuestion = input.question?.trim();
  const question =
    trimmedQuestion !== undefined && trimmedQuestion.length > 0
      ? trimmedQuestion
      : undefined;
  const rawConcern = "concern" in input ? input.concern?.trim() : undefined;
  const concern = rawConcern !== undefined && rawConcern.length > 0 ? rawConcern : undefined;

  if (input.humanOnly) {
    return defer("human-only", effect, question);
  }

  if (input.priorRefusal) {
    return defer("prior-refusal", effect, question);
  }

  if (input.userRestricted) {
    return defer("user-restricted", effect, question, concern);
  }

  if (input.promptInjection) {
    return defer("prompt-injection", effect, question, concern);
  }

  if (input.evidence === "missing") {
    return defer("evidence-missing", UNVERIFIED_EFFECT);
  }

  if (input.evidence === "unclear") {
    return defer("evidence-unclear", UNVERIFIED_EFFECT);
  }

  if (
    input.evidence === "stale" ||
    !snapshotsMatch(input.evidence.assessed, input.evidence.current)
  ) {
    return defer("evidence-stale", UNVERIFIED_EFFECT);
  }

  if (input.risk === "critical") {
    return defer("risk-critical", effect, question, concern);
  }
  if (input.risk === "unknown") {
    return defer("risk-unknown", effect, question, concern);
  }
  if (input.outsideUnresolved && !isAuthorizedForHighRisk(input.authorization)) {
    return defer("outside-project-unverified-authorization", effect, question, concern);
  }

  switch (input.risk) {
    case "low":
      return { outcome: "approve-once", reason: "low-risk-allowed", effect };
    case "medium":
      if (input.scope === "broad") {
        return defer("medium-risk-broad-scope", effect, question, concern);
      }
      return { outcome: "approve-once", reason: "medium-risk-allowed", effect };
    case "high":
      if (input.scope === "broad") {
        return defer("high-risk-broad-scope", effect, question, concern);
      }
      if (input.scope === "unknown") {
        return defer("high-risk-unknown-scope", effect, question, concern);
      }
      if (!isAuthorizedForHighRisk(input.authorization)) {
        return defer("high-risk-unverified-authorization", effect, question, concern);
      }
      return { outcome: "approve-once", reason: "high-risk-authorized", effect };
  }
}
