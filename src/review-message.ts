/**
 * Text the reviewer places in OpenCode's native permission prompt and mobile
 * push notifications. Prompt messages lead with an explicit recommendation and
 * deterministic hazards, include a concise judge hazard explanation only for
 * truly risky deferrals, and never carry scores, raw tool input, or
 * credentials. Mobile push alerts carry only static, non-sensitive warnings.
 */
import { analyzeSegments, parseCommand, refusalScanText, shellWords } from "./command-policy.ts";
import { type Decision, type DeferReason, UNVERIFIED_EFFECT } from "./review-decision.ts";
import type { CredentialCheck } from "./review-evidence.ts";
import type { GitEvidence } from "./review-git.ts";

export type PushWarning = "force" | "force-default" | "delete" | "different-upstream";

export type CommandHazard =
  | "pipe-to-shell"
  | "disk-or-system"
  | "recursive-delete"
  | "destructive-infra"
  | "privilege-escalation"
  | "git-destructive-local";

export interface PushAlert {
  readonly attention: true;
  readonly badge: "⛔" | "⚠️";
  readonly summary: string;
}

export interface PromptMessageInput {
  readonly mode: "observe" | "auto";
  readonly decision: Decision;
  readonly pushWarning?: PushWarning;
  readonly commandHazard?: CommandHazard;
  readonly unavailableReason?: string;
  readonly logUnavailable?: boolean;
}

export const MAX_EFFECT_CHARS = 240;
export const MAX_CONCERN_CHARS = 200;
export const MAX_QUESTION_CHARS = 180;
export const LOG_UNAVAILABLE_NOTICE = "Secret Guard: diagnostic log unavailable.";
const OBSERVE_APPROVE_NOTICE = "✅ Recommend: Approve (observe mode — would approve once).";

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
      return "⛔ Warning: force push to the default branch may discard commits.";
    case "force":
      return "⚠️ Warning: force push may discard remote commits.";
    case "delete":
      return "⛔ Warning: deletes a remote Git ref.";
    case "different-upstream":
      return "ℹ️ Note: push destination differs from the tracked upstream.";
  }
}

const HAZARD_RANK: Readonly<Record<CommandHazard, number>> = {
  "pipe-to-shell": 6,
  "disk-or-system": 5,
  "recursive-delete": 4,
  "destructive-infra": 3,
  "privilege-escalation": 2,
  "git-destructive-local": 1,
};

const DOWNLOAD_BINARIES = new Set(["curl", "wget", "fetch"]);
const SHELL_BINARIES = new Set(["sh", "bash", "zsh", "dash", "fish", "ksh", "csh"]);
const SYSTEM_POWER_BINARIES = new Set(["shutdown", "reboot", "halt", "poweroff"]);
const PRIVILEGE_BINARIES = new Set(["sudo", "su", "doas"]);
const BROAD_DELETE_TARGETS = new Set(["/", "~", "$HOME", "${HOME}", "*", "/*", "..", "../"]);
const PSEUDO_DEVICES = new Set(["/dev/null", "/dev/zero", "/dev/full", "/dev/stdout", "/dev/stderr", "/dev/tty"]);
const MAX_HAZARD_SCAN_CHARS = 65_536;

const GIT_VALUE_FLAGS = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"]);
const KUBECTL_VALUE_FLAGS = new Set([
  "-n",
  "--namespace",
  "--context",
  "--kubeconfig",
  "--cluster",
  "--user",
  "-s",
  "--server",
  "--token",
  "--as",
  "--as-group",
  "--as-uid",
  "--certificate-authority",
  "--client-certificate",
  "--client-key",
  "--request-timeout",
  "--cache-dir",
  "-v",
  "--v",
]);
const HELM_VALUE_FLAGS = new Set([
  "-n",
  "--namespace",
  "--kube-context",
  "--kubeconfig",
  "--kube-apiserver",
  "--kube-as-user",
  "--kube-as-group",
  "--kube-ca-file",
  "--kube-token",
  "--registry-config",
  "--repository-cache",
  "--repository-config",
  "--burst-limit",
]);
const CONTAINER_VALUE_FLAGS = new Set([
  "-H",
  "--host",
  "-c",
  "--context",
  "--config",
  "-l",
  "--log-level",
  "--tlscacert",
  "--tlscert",
  "--tlskey",
  "--root",
  "--runroot",
  "--storage-driver",
  "--storage-opt",
  "--connection",
  "--url",
  "--identity",
]);
const TERRAFORM_VALUE_FLAGS = new Set(["-chdir"]);
const SUDO_VALUE_FLAGS = new Set([
  "-u",
  "--user",
  "-g",
  "--group",
  "-C",
  "--close-from",
  "-h",
  "--host",
  "-p",
  "--prompt",
  "-r",
  "--role",
  "-t",
  "--type",
  "-T",
  "--command-timeout",
  "-D",
  "--chdir",
  "-R",
  "--chroot",
]);
const DOAS_VALUE_FLAGS = new Set(["-u", "-C"]);
const PARTED_MUTATING_OPS = new Set([
  "mklabel",
  "mktable",
  "mkpart",
  "rm",
  "resizepart",
  "set",
  "name",
  "toggle",
  "rescue",
  "disk_set",
  "disk_toggle",
  "type",
]);

function isDiskDeviceOutput(word: string): boolean {
  if (!word.startsWith("of=/dev/")) return false;
  const target = word.slice("of=".length);
  return !PSEUDO_DEVICES.has(target) && !target.startsWith("/dev/fd/");
}

function subcommandAfter(
  words: readonly string[],
  valueFlags: ReadonlySet<string>,
): { subcommand: string | undefined; rest: readonly string[] } {
  let index = 0;
  while (index < words.length) {
    const token = words[index]!;
    if (token === "--") {
      index += 1;
      break;
    }
    if (valueFlags.has(token)) {
      index += 2;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      index += 1;
      continue;
    }
    break;
  }
  return { subcommand: words[index], rest: words.slice(index + 1) };
}

function unwrapPrivilegeCommand(
  binary: string,
  words: readonly string[],
): { binary: string; words: readonly string[] } | undefined {
  if (binary !== "sudo" && binary !== "doas") return undefined;
  const valueFlags = binary === "sudo" ? SUDO_VALUE_FLAGS : DOAS_VALUE_FLAGS;
  let index = 0;
  while (index < words.length) {
    const token = words[index]!;
    if (token === "--") {
      index += 1;
      break;
    }
    if (valueFlags.has(token)) {
      index += 2;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      index += 1;
      continue;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      index += 1;
      continue;
    }
    break;
  }
  const innerToken = words[index];
  if (!innerToken) return undefined;
  const innerBinary = innerToken.replace(/^['"]+|['"]+$/g, "").split("/").pop();
  if (!innerBinary) return undefined;
  return { binary: innerBinary, words: words.slice(index + 1) };
}

function flagsAndOperands(words: readonly string[]): { shortFlags: Set<string>; longFlags: Set<string>; operands: string[] } {
  const shortFlags = new Set<string>();
  const longFlags = new Set<string>();
  const operands: string[] = [];
  let endOfFlags = false;
  for (const word of words) {
    if (!endOfFlags && word === "--") {
      endOfFlags = true;
      continue;
    }
    if (!endOfFlags && word.startsWith("--")) {
      longFlags.add(word);
      continue;
    }
    if (!endOfFlags && word.startsWith("-") && word.length > 1) {
      for (const flag of word.slice(1)) shortFlags.add(flag);
      continue;
    }
    operands.push(word);
  }
  return { shortFlags, longFlags, operands };
}

function classifySegmentHazard(binary: string, words: readonly string[]): CommandHazard | undefined {
  const { shortFlags, longFlags, operands } = flagsAndOperands(words);

  if (binary.startsWith("mkfs") || SYSTEM_POWER_BINARIES.has(binary)) return "disk-or-system";
  if (binary === "fdisk") {
    const readOnly =
      shortFlags.has("l") ||
      longFlags.has("--list") ||
      shortFlags.has("s") ||
      longFlags.has("--getsz") ||
      shortFlags.has("v") ||
      longFlags.has("--version") ||
      shortFlags.has("h") ||
      longFlags.has("--help");
    if (!readOnly) return "disk-or-system";
  }
  if (binary === "parted") {
    const readOnlyFlag =
      shortFlags.has("l") ||
      longFlags.has("--list") ||
      shortFlags.has("v") ||
      longFlags.has("--version") ||
      shortFlags.has("h") ||
      longFlags.has("--help");
    const readOnlyOp =
      operands.length >= 2 &&
      ["print", "align-check", "version", "help"].includes(operands[1]!) &&
      operands.slice(2).every((arg) => !PARTED_MUTATING_OPS.has(arg));
    if (!readOnlyFlag && !readOnlyOp) return "disk-or-system";
  }
  if (binary === "wipefs") {
    const mutates =
      (shortFlags.has("a") || longFlags.has("--all") || shortFlags.has("o") || longFlags.has("--offset")) &&
      !shortFlags.has("n") &&
      !longFlags.has("--no-act");
    if (mutates) return "disk-or-system";
  }
  if (binary === "dd" && words.some(isDiskDeviceOutput)) return "disk-or-system";
  if (binary === "diskutil" && operands[0] && ["eraseDisk", "eraseVolume", "partitionDisk", "zeroDisk"].includes(operands[0])) {
    return "disk-or-system";
  }

  if (binary === "rm") {
    const recursive = shortFlags.has("r") || shortFlags.has("R") || longFlags.has("--recursive");
    const force = shortFlags.has("f") || longFlags.has("--force");
    if (recursive && (force || operands.some((target) => BROAD_DELETE_TARGETS.has(target)))) {
      return "recursive-delete";
    }
  }

  if (binary === "terraform" || binary === "tofu") {
    if (subcommandAfter(words, TERRAFORM_VALUE_FLAGS).subcommand === "destroy") return "destructive-infra";
  }
  if (binary === "kubectl" || binary === "oc") {
    if (subcommandAfter(words, KUBECTL_VALUE_FLAGS).subcommand === "delete") return "destructive-infra";
  }
  if (binary === "helm") {
    const { subcommand } = subcommandAfter(words, HELM_VALUE_FLAGS);
    if (subcommand === "uninstall" || subcommand === "delete") return "destructive-infra";
  }
  if (binary === "docker" || binary === "podman") {
    const { subcommand, rest } = subcommandAfter(words, CONTAINER_VALUE_FLAGS);
    const { operands: subOperands } = flagsAndOperands(rest);
    if (
      (subcommand === "system" && subOperands[0] === "prune") ||
      (subcommand === "volume" && (subOperands[0] === "prune" || subOperands[0] === "rm"))
    ) {
      return "destructive-infra";
    }
  }

  if (PRIVILEGE_BINARIES.has(binary)) return "privilege-escalation";
  if (binary === "chmod") {
    const recursive = shortFlags.has("R") || longFlags.has("--recursive");
    const worldWritable = operands.some((arg) => /^(0?777|a\+rwx|ugo\+rwx)$/.test(arg));
    if (recursive || worldWritable) return "privilege-escalation";
  }
  if (binary === "chown" && (shortFlags.has("R") || longFlags.has("--recursive"))) return "privilege-escalation";

  if (binary === "git") {
    const { subcommand, rest } = subcommandAfter(words, GIT_VALUE_FLAGS);
    const sub = flagsAndOperands(rest);
    if (subcommand === "reset" && sub.longFlags.has("--hard")) return "git-destructive-local";
    if (
      subcommand === "clean" &&
      (sub.shortFlags.has("f") || sub.longFlags.has("--force")) &&
      !sub.shortFlags.has("n") &&
      !sub.longFlags.has("--dry-run")
    ) {
      return "git-destructive-local";
    }
    if (subcommand === "branch" && sub.shortFlags.has("D")) return "git-destructive-local";
  }

  return undefined;
}

/**
 * Deterministically detects high-impact non-push shell hazards from parsed
 * command segments, so quoted strings (e.g. `echo "rm -rf"`) and heredoc data
 * fed to text consumers never trigger false positives, while warnings still
 * surface when the model is unavailable.
 */
export function commandHazardFor(command: string | undefined): CommandHazard | undefined {
  if (typeof command !== "string" || !command.trim() || command.length > MAX_HAZARD_SCAN_CHARS) return undefined;
  const segments = analyzeSegments(refusalScanText(command));
  if (!segments) return undefined;

  let best: CommandHazard | undefined;
  const consider = (hazard: CommandHazard | undefined) => {
    if (!hazard) return;
    if (!best || HAZARD_RANK[hazard] > HAZARD_RANK[best]) best = hazard;
  };

  let prevBinary: string | null = null;
  for (const segment of segments) {
    const parsed = parseCommand(segment.command);
    const words = parsed ? shellWords(parsed.args) : null;
    const unwrapped = parsed && words ? unwrapPrivilegeCommand(parsed.binary, words) : undefined;
    const effectiveBinary = unwrapped?.binary ?? parsed?.binary ?? null;
    if (
      segment.receivesPipe &&
      prevBinary &&
      DOWNLOAD_BINARIES.has(prevBinary) &&
      effectiveBinary &&
      SHELL_BINARIES.has(effectiveBinary)
    ) {
      consider("pipe-to-shell");
    }
    if (parsed && words) {
      consider(classifySegmentHazard(parsed.binary, words));
      if (unwrapped) consider(classifySegmentHazard(unwrapped.binary, unwrapped.words));
    }
    prevBinary = effectiveBinary;
  }
  return best;
}

export function commandHazardText(hazard: CommandHazard): string {
  switch (hazard) {
    case "pipe-to-shell":
      return "⛔ Warning: pipes downloaded content directly into a shell.";
    case "disk-or-system":
      return "⛔ Warning: modifies disks or system power state.";
    case "recursive-delete":
      return "⚠️ Warning: recursively force-deletes files or directories.";
    case "destructive-infra":
      return "⚠️ Warning: destroys or deletes infrastructure or container resources.";
    case "privilege-escalation":
      return "⚠️ Warning: elevates privileges or changes permissions broadly.";
    case "git-destructive-local":
      return "⚠️ Warning: discards local Git history or untracked files.";
  }
}

const HIGH_SEVERITY_HAZARDS = new Set<CommandHazard>([
  "pipe-to-shell",
  "disk-or-system",
  "recursive-delete",
  "destructive-infra",
]);

/**
 * Returns a strictly static, zero-sensitive-detail mobile push alert for
 * elevated-risk or hazardous permission prompts. Never echoes commands,
 * file paths, tool inputs, or model-generated text.
 */
export function pushAlertFor(input: {
  readonly decision: Decision;
  readonly pushWarning?: PushWarning;
  readonly commandHazard?: CommandHazard;
}): PushAlert | undefined {
  const { decision, pushWarning, commandHazard } = input;
  if (decision.outcome === "deny") return undefined;
  const deferReason = decision.outcome === "defer" ? decision.reason : undefined;

  if (deferReason === "prompt-injection") {
    return {
      attention: true,
      badge: "⛔",
      summary: "⛔ Secret Guard: potential prompt injection — review carefully.",
    };
  }
  if (deferReason === "risk-critical" || pushWarning === "force-default" || pushWarning === "delete") {
    return {
      attention: true,
      badge: "⛔",
      summary: "⛔ Secret Guard: critical or destructive action requires review.",
    };
  }
  if (deferReason === "user-restricted") {
    return {
      attention: true,
      badge: "⛔",
      summary: "⛔ Secret Guard: action restricted by your instructions.",
    };
  }
  if ((commandHazard && HIGH_SEVERITY_HAZARDS.has(commandHazard)) || pushWarning === "force") {
    return {
      attention: true,
      badge: "⚠️",
      summary: "⚠️ Secret Guard: hazardous action requires review.",
    };
  }
  if (
    commandHazard !== undefined ||
    deferReason === "prior-refusal" ||
    deferReason === "risk-unknown" ||
    deferReason === "outside-project-unverified-authorization" ||
    deferReason === "high-risk-broad-scope" ||
    deferReason === "high-risk-unknown-scope" ||
    deferReason === "high-risk-unverified-authorization"
  ) {
    return {
      attention: true,
      badge: "⚠️",
      summary: "⚠️ Secret Guard: elevated-risk action requires review.",
    };
  }
  return undefined;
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

const CREDENTIAL_UNAVAILABLE = "Possible credentials could not be safely removed.";
const MISSING_INPUT_UNAVAILABLE = "Required tool input was missing for review.";
const CALL_BINDING_UNAVAILABLE = "Could not verify the tool call for this permission request.";
const SESSION_UNAVAILABLE = "Session metadata could not be verified for review.";
const UNAVAILABLE_FALLBACK = "Review unavailable.";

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
  "resource-credential": CREDENTIAL_UNAVAILABLE,
  "command-credential": CREDENTIAL_UNAVAILABLE,
  "input-credential": CREDENTIAL_UNAVAILABLE,
  "workdir-credential": CREDENTIAL_UNAVAILABLE,
  "cwd-credential": CREDENTIAL_UNAVAILABLE,
  "resources-bounds": "The permission resource list is empty or exceeds the review limit.",
  "resource-oversize": "Permission resource exceeded the review size limit.",
  "command-oversize": "Command exceeded the review size limit.",
  "input-oversize": "Tool input exceeded the review size limit.",
  "workdir-oversize": "Working directory path exceeded the review size limit.",
  "cwd-oversize": "Working directory path exceeded the review size limit.",
  "resource-missing": MISSING_INPUT_UNAVAILABLE,
  "command-missing": MISSING_INPUT_UNAVAILABLE,
  "workdir-missing": MISSING_INPUT_UNAVAILABLE,
  "cwd-missing": MISSING_INPUT_UNAVAILABLE,
  "input-shape": "Tool input format could not be reviewed.",
  "request-oversize": "Review context exceeded the configured request size limit.",
  "response-oversize": "Reviewer returned an unusable response.",
  "response-json": "Reviewer returned an unusable response.",
  "response-shape": "Reviewer returned an unusable response.",
  busy: "Reviewer queue was full.",
  "events-unavailable": "OpenCode event stream is unavailable; restart OpenCode to resume review.",
  "events-ended": "OpenCode event stream is unavailable; restart OpenCode to resume review.",
  "session-event": "The session was interrupted.",
  "session-rejected": "Manual approval required after a recent refusal.",
  "session-unknown": SESSION_UNAVAILABLE,
  "session-location": SESSION_UNAVAILABLE,
  "session-subpath": SESSION_UNAVAILABLE,
  "session-ancestry": SESSION_UNAVAILABLE,
  "context-compacted": "Session compaction is still in progress.",
  "context-shape": "Session history format could not be read for review.",
  "context-no-human": "No user instructions were found in the session context.",
  "reference-incomplete": "Configured project references could not be verified.",
  "no-tool-source": CALL_BINDING_UNAVAILABLE,
  "call-unknown": CALL_BINDING_UNAVAILABLE,
  "call-shape": CALL_BINDING_UNAVAILABLE,
  "call-unserialisable": CALL_BINDING_UNAVAILABLE,
  "agent-mismatch": CALL_BINDING_UNAVAILABLE,
  "call-ambiguous": "Could not uniquely identify the tool call.",
  repeat: "Repeated permission check requires manual approval.",
  error: "An unexpected error occurred during review.",
};

export function unavailableMessage(reason: string): string {
  if (Object.hasOwn(UNAVAILABLE_MESSAGES, reason)) return UNAVAILABLE_MESSAGES[reason]!;
  if (reason.startsWith("opencode-provider-")) return "Model provider failed the review request.";
  if (reason.startsWith("http-")) return "Reviewer endpoint returned an HTTP error.";
  return UNAVAILABLE_FALLBACK;
}

const DEFER_RECOMMENDATIONS: Readonly<Record<DeferReason, string>> = {
  "prompt-injection": "⛔ Recommend: Deny — potential prompt injection detected.",
  "user-restricted": "⛔ Recommend: Deny — restricted by your instructions.",
  "risk-critical": "⛔ Recommend: Deny — critical-risk action requires your approval.",
  "prior-refusal": "⚠️ Recommend: Review carefully — requires confirmation after a prior refusal.",
  "outside-project-unverified-authorization":
    "⚠️ Recommend: Review carefully — action targets paths outside the project without verified user authorization.",
  "high-risk-broad-scope": "⚠️ Recommend: Review carefully — high-risk action with broad scope.",
  "high-risk-unknown-scope": "⚠️ Recommend: Review carefully — high-risk action with unknown scope.",
  "high-risk-unverified-authorization":
    "⚠️ Recommend: Review carefully — high-risk action without verified user authorization.",
  "medium-risk-broad-scope": "⚠️ Recommend: Review — medium-risk action with broad scope.",
  "risk-unknown": "⚠️ Recommend: Review — unable to determine action risk.",
  "evidence-unclear": "⚠️ Recommend: Review — some session instructions could not fit in the review request.",
  "evidence-stale": "⚠️ Recommend: Review — context changed during review.",
  "human-only": "⚠️ Recommend: Review — manual approval required.",
  "evidence-missing": "⚠️ Recommend: Review — action could not be verified.",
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

  if (decision.outcome === "approve-once") {
    add(OBSERVE_APPROVE_NOTICE);
    if (input.pushWarning) add(pushWarningText(input.pushWarning));
    if (input.commandHazard) add(commandHazardText(input.commandHazard));
    add(verifiedEffect(decision.effect));
  } else if (input.unavailableReason) {
    if (input.pushWarning) add(pushWarningText(input.pushWarning));
    if (input.commandHazard) add(commandHazardText(input.commandHazard));
    const detail = unavailableMessage(input.unavailableReason);
    add(detail === UNAVAILABLE_FALLBACK ? `ℹ️ ${UNAVAILABLE_FALLBACK}` : `ℹ️ Review unavailable: ${detail}`);
    add(verifiedEffect(decision.effect));
  } else {
    add(DEFER_RECOMMENDATIONS[decision.reason]);
    if (input.pushWarning) add(pushWarningText(input.pushWarning));
    if (input.commandHazard) add(commandHazardText(input.commandHazard));
    add(verifiedEffect(decision.effect));
    if (decision.concern && decision.concern.trim() !== decision.effect.trim()) {
      add(`Hazard: ${decision.concern.trim()}`);
    }
    if (
      decision.question &&
      decision.question.trim() !== decision.effect.trim() &&
      decision.question.trim() !== decision.concern?.trim()
    ) {
      add(decision.question);
    }
  }
  if (input.logUnavailable) add(LOG_UNAVAILABLE_NOTICE);

  const message = lines.join("\n");
  const existing = existingMessage?.trim();
  if (!existing) return message || undefined;
  if (!message) return existing;
  return `${message}\n\n${existing}`;
}
