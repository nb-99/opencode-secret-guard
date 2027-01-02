/**
 * The evidence a permission review sends, built in two steps. `parseContext`
 * validates one session's V2 context at the boundary. `refusalGate` applies
 * the refusal rules. `buildEvidence` fills the request `state` in tiers within
 * a byte budget, so that no amount of context makes a review impossible.
 *
 * Shapes and strings follow OpenCode v2.0.20 and v2.3.0:
 * schema/session-message.ts, session/recent-text.ts, runner/step.ts and
 * runner/to-llm-message.ts. A changed host string can only cause more prompts.
 */
import { createHash } from "node:crypto";
import * as os from "node:os";
import * as path from "node:path";
import { CONFIG_ENVIRONMENT } from "./policy.ts";
import { Ineligible } from "./review-judge.ts";
import type { Snapshot } from "./review-decision.ts";
import { gitDestinationFingerprint, type GitEvidence } from "./review-git.ts";
import type { RelatedTarget } from "./review-targets.ts";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The guard's configured secret environment names, reused for assignments. */
export interface SecretNames {
  readonly secretEnvironment: ReadonlyArray<string>;
  readonly secretEnvironmentPatterns: ReadonlyArray<string>;
}

/** Real token formats. In the pending action they keep the prompt. */
const TOKEN = new RegExp(
  [
    String.raw`\bsk-[A-Za-z0-9_-]{16,}`,
    String.raw`\bgh[pousr]_[A-Za-z0-9]{20,}`,
    String.raw`\bgithub_pat_\w{20,}`,
    String.raw`\bglpat-[\w-]{20,}`,
    String.raw`\bAKIA[0-9A-Z]{16}\b`,
    String.raw`\bxox[abprs]-[A-Za-z0-9-]{10,}`,
    String.raw`-----BEGIN [A-Z ]*PRIVATE KEY-----`,
    String.raw`\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}`,
    String.raw`://[^/\s:@]+:[^/\s@]+@`,
  ].join("|"),
  "i",
);
/** A generic credential name, including prefixed and suffixed forms such as AWS_SECRET_ACCESS_KEY or x-api-key. */
const GENERIC_NAME = /(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)\w*$/i;
/** At each identifier start: a name (optionally quoted, e.g. JSON keys) followed by `=` or `:`. Whitespace after the separator stays horizontal so empty lines fail closed rather than matching the next line as a variable reference. */
const ASSIGNMENT = /(?<![A-Za-z0-9_-])-*([A-Za-z0-9_][A-Za-z0-9_-]*)["']?\s*[=:][ \t]*/g;
/** A name (with optional leading CLI dashes), `=` or `:` with no space, and the rest of that word. */
const ASSIGNED_WORD = /(?<![A-Za-z0-9_-])(-*)([A-Za-z_][A-Za-z0-9_-]*)([=:])(\S*)/g;
/** Inner `KEY=value` inside a bare CLI option such as `--from-literal=API_KEY=plain`. */
const INNER_ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_-]*)=([\s\S]*)$/;
const NON_SPACE = /\S*/y;
/**
 * One word without quoting, expansion or shell operators, optionally in
 * matching quotes. Replacing it cannot hide shell syntax or leave part of
 * the secret.
 */
const PLAIN_VALUE = /^(["']?)[\w.~+/@%,:=-]+\1$/;
/** Plain inner CLI option value without `,`, so multi-entry flags such as `--set=API_KEY=x,rbac.create=false` fail closed. */
const INNER_PLAIN_VALUE = /^(["']?)[\w.~+/@%:=-]+\1$/;
/**
 * A pure shell variable reference or path rooted at one, optionally
 * double-quoted (`$VAR`, `${VAR}`, `$VAR/path`, `"$VAR/path"`). No command
 * substitution, backticks, single quotes, parameter operators, or shell
 * metacharacters.
 */
const VAR_REFERENCE = /^("?)\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})(?:\/(?:[\w.~+@%:-]|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}))*)*\1$/;
const VAR_TOKEN = /\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})/g;
/** Empty policy-fixture lists (`secretEnvironment: []`, `secretEnvironmentPatterns: []`) carry no values. */
const EMPTY_SECRET_LIST = /^(?:secretEnvironment|secretEnvironmentPatterns)["']?\s*:\s*\[\s*\](?=\s*(?:$|[,});\]]|['"](?=$|[\s,});\]])))/;
/** At each identifier start: a name (optionally quoted), then `=` or `:`, with optional spaces. Value is read only when `secretName` matches. */
const NAMED_WORD = /(?<![A-Za-z0-9_-])-*([A-Za-z_][A-Za-z0-9_-]*)["']?\s*[=:]\s*/g;
/** A word that looks like a secret rather than prose: quoted, or a digit and at least 6 characters, or at least 20. */
const SECRET_WORD = /^(?:(?=.*\d).{6,}|.{20,})$/;
const PEM_BEGIN = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
const PEM_END = /-----END [A-Z ]*PRIVATE KEY-----/;
export const REMOVED_LINE = "[line removed: possible credential]";
export const REMOVED_VALUE = "[value removed]";

/** Recognises some credentials; not an exhaustive scanner. */
export interface CredentialCheck {
  /** Whether a field or variable name matches a generic or configured secret name. */
  secretName(name: string): boolean;
  /** A real token format. */
  token(text: string): boolean;
  /** Any recognised credential, including a generic or configured `name=value`. */
  any(text: string): boolean;
  /** Replaces each plain one-word value of a generic or configured `name=value` or `name:value`. */
  redactValues(text: string): string;
  /**
   * For evidence text: replaces plain values, then replaces each private key
   * block, and each line with a token or a secret-looking named value, with a
   * marker. Prose such as `token: never print it` stays.
   */
  removeLines(text: string): { text: string; removed: boolean };
}

export function credentialCheck(secrets: SecretNames): CredentialCheck {
  const secretEnvSet = new Set(secrets.secretEnvironment);
  const compiledPatterns: RegExp[] = [];
  for (const pattern of secrets.secretEnvironmentPatterns) {
    try {
      compiledPatterns.push(new RegExp(pattern));
    } catch {
      // Invalid regexes fail closed via policy validation.
    }
  }
  const matchesConfigured = (name: string) =>
    secretEnvSet.has(name) || compiledPatterns.some((re) => re.test(name));
  const secretName = (name: string) => {
    if (name === CONFIG_ENVIRONMENT) return false;
    if (GENERIC_NAME.test(name) || matchesConfigured(name)) return true;
    if (!name.includes("-")) return false;
    // Configured env names cannot contain hyphens, so segment scanning matches dash-prefixed forms in O(N).
    for (const segment of name.split("-")) {
      if (segment && segment !== CONFIG_ENVIRONMENT && matchesConfigured(segment)) return true;
    }
    return false;
  };
  const isNonSecretVarRef = (value: string) => {
    // Allow a standalone shell statement terminator (`;`) before whitespace or end of input.
    const ref = value.endsWith(";") ? value.slice(0, -1) : value;
    if (!VAR_REFERENCE.test(ref)) return false;
    for (const match of ref.matchAll(VAR_TOKEN)) {
      if (secretName(match[1] ?? match[2]!)) return false;
    }
    return true;
  };
  const isEmptySecretList = (name: string, text: string, index: number) =>
    (name === "secretEnvironment" || name === "secretEnvironmentPatterns") &&
    EMPTY_SECRET_LIST.test(text.slice(index));
  const nextToken = (text: string, start: number) => {
    NON_SPACE.lastIndex = start;
    return NON_SPACE.exec(text)![0];
  };
  const any = (text: string) => {
    if (TOKEN.test(text)) return true;
    for (const match of text.matchAll(ASSIGNMENT)) {
      const name = match[1]!;
      if (!secretName(name)) continue;
      const start = match.index! + match[0].length;
      if (text.startsWith(REMOVED_VALUE, start)) continue;
      const value = nextToken(text, start);
      if (!isNonSecretVarRef(value) && !isEmptySecretList(name, text, match.index!)) return true;
    }
    return false;
  };
  const isBareShellToken = (text: string, start: number, end: number) => {
    if (start > 0 && !/\s/.test(text[start - 1]!)) return false;
    if (end < text.length && !/\s/.test(text[end]!)) return false;
    let quote: "" | "'" | '"' = "";
    for (let i = 0; i < start; i++) {
      const ch = text[i]!;
      if (quote === "'") {
        if (ch === "'") quote = "";
      } else if (quote === '"') {
        if (ch === "\\") i++;
        else if (ch === '"') quote = "";
      } else {
        if (ch === "\\") {
          i++;
          if (i >= start) return false;
        } else if (ch === "'" || ch === '"') {
          quote = ch;
        }
      }
    }
    return quote === "";
  };
  const redactValues = (text: string) =>
    text.replace(ASSIGNED_WORD, (whole, prefix: string, name: string, separator: string, value: string, offset: number) => {
      if (secretName(name)) {
        return PLAIN_VALUE.test(value) ? `${prefix}${name}${separator}${REMOVED_VALUE}` : whole;
      }
      if (
        (prefix === "-" || prefix === "--") &&
        separator === "=" &&
        isBareShellToken(text, offset, offset + whole.length)
      ) {
        const inner = INNER_ASSIGNMENT.exec(value);
        if (inner && secretName(inner[1]!) && INNER_PLAIN_VALUE.test(inner[2]!)) {
          return `${prefix}${name}=${inner[1]!}=${REMOVED_VALUE}`;
        }
      }
      return whole;
    });
  const secretLine = (line: string) => {
    if (TOKEN.test(line)) return true;
    for (const match of line.matchAll(NAMED_WORD)) {
      const name = match[1]!;
      if (!secretName(name)) continue;
      const value = nextToken(line, match.index! + match[0].length);
      if (!value || isNonSecretVarRef(value) || isEmptySecretList(name, line, match.index!)) continue;
      // Prose rarely quotes a value after a credential name.
      if (/^["']/.test(value) || SECRET_WORD.test(value.replace(/["'`,;.)]+$/, ""))) return true;
    }
    return false;
  };
  return {
    secretName,
    token: (text) => TOKEN.test(text),
    any,
    redactValues,
    removeLines(text) {
      const lines = text.split("\n");
      const kept: string[] = [];
      let removed = false;
      for (let index = 0; index < lines.length; index++) {
        const line = lines[index]!;
        if (PEM_BEGIN.test(line)) {
          removed = true;
          kept.push(REMOVED_LINE);
          let end = index;
          while (end < lines.length && !PEM_END.test(lines[end]!)) end++;
          // Without an END line the rest of the item could be key material.
          if (end === lines.length) break;
          index = end;
          continue;
        }
        const shown = redactValues(line);
        if (secretLine(shown)) {
          removed = true;
          kept.push(REMOVED_LINE);
          continue;
        }
        if (shown !== line) removed = true;
        kept.push(shown);
      }
      return { text: kept.join("\n"), removed };
    },
  };
}

export const HUMAN_ONLY_ACTIONS: ReadonlySet<string> = new Set([
  "question",
  "doom_loop",
  "plan_enter",
  "plan_exit",
  // OpenCode's default policy allows routine reads; read asks protect sensitive files such as *.env.
  "read",
]);

export function isHumanOnly(action: string, metadata?: Record<string, unknown>): boolean {
  return HUMAN_ONLY_ACTIONS.has(action) || metadata?.humanOnly === true;
}

export function humanOnlyEffect(action: string): string {
  switch (action) {
    case "question":
      return "The agent asked a question that requires your answer.";
    case "doom_loop":
      return "The agent triggered a repeated-loop guard and needs your input.";
    case "plan_enter":
    case "plan_exit":
      return "The agent requested a planning mode change.";
    case "read":
      return "Reading this file requires your confirmation.";
    case "external_directory":
      return "Accessing a directory outside the project requires your confirmation.";
    default:
      return "This action requires your direct confirmation.";
  }
}

/**
 * The action as the reviewer sees it: either a shell command with its effective
 * working directory, or another tool call with a bounded, redacted input summary.
 */
export type ReviewAction = string;

export type ShellActionEvidence = {
  kind: "shell";
  tool: "shell";
  permission_action: string;
  requested_command: string;
  requested_cwd: string;
  project_directory: string;
  scratch_directory?: string;
  permission_resources: string[] | "same_as_requested_command";
  related_targets?: RelatedTarget[];
  git?: GitEvidence;
};

export type ToolActionEvidence = {
  kind: "tool";
  tool: string;
  permission_action: string;
  project_directory: string;
  scratch_directory?: string;
  permission_resources: string[];
  input_summary: Record<string, unknown>;
  related_targets?: RelatedTarget[];
};

export type ActionEvidence = ShellActionEvidence | ToolActionEvidence;

export const MAX_RESOURCES = 16;
export const MAX_SHELL_RESOURCES = 64;
export const MAX_COMMAND_CHARS = 16_000;
export const MAX_RESOURCES_CHARS = MAX_COMMAND_CHARS * 2;
const MAX_FIELD_CHARS = 1_000;
export const MAX_TOOL_INPUT_BYTES = MAX_COMMAND_CHARS;
const MAX_TOOL_INPUT_DEPTH = 16;

/** Fast pre-check before JSON serialization so oversized or DAG inputs fail without cloning megabytes. */
export function withinToolInputBound(value: unknown, maxBytes = MAX_TOOL_INPUT_BYTES): boolean {
  let budget = maxBytes;
  const seen = new Set<object>();
  const walk = (v: unknown, depth: number): boolean => {
    if (v === null || typeof v === "boolean") return (budget -= 5) >= 0;
    if (typeof v === "number") return (budget -= String(v).length) >= 0;
    if (typeof v === "string") return (budget -= v.length + 2) >= 0;
    if (typeof v === "bigint") return (budget -= v.toString().length + 2) >= 0;
    if (Array.isArray(v)) {
      if (seen.has(v) || depth >= MAX_TOOL_INPUT_DEPTH || (budget -= 2 + v.length) < 0) return false;
      seen.add(v);
      for (const item of v) if (!walk(item, depth + 1)) return false;
      seen.delete(v);
      return true;
    }
    if (isRecord(v)) {
      if (seen.has(v) || depth >= MAX_TOOL_INPUT_DEPTH || (budget -= 2) < 0) return false;
      seen.add(v);
      for (const k in v) {
        if (!Object.hasOwn(v, k)) continue;
        const val = v[k];
        if (val === undefined) continue;
        if ((budget -= k.length + 4) < 0 || !walk(val, depth + 1)) return false;
      }
      seen.delete(v);
      return true;
    }
    return true;
  };
  return walk(value, 0);
}

function sanitizeToolInput(
  record: Record<string, unknown>,
  credentials: CredentialCheck,
): { summary: Record<string, unknown>; redacted: boolean } {
  let redacted = false;
  let budget = MAX_TOOL_INPUT_BYTES;
  const charge = (bytes: number): void => {
    budget -= bytes;
    if (budget < 0) throw new Ineligible("input-oversize");
  };
  const checkString = (value: string): string => {
    charge(value.length + 2);
    if (credentials.token(value)) throw new Ineligible("input-credential");
    const shown = credentials.redactValues(value);
    if (credentials.any(shown)) throw new Ineligible("input-credential");
    if (shown !== value) redacted = true;
    return shown;
  };
  const walk = (value: unknown, depth: number, seen: Set<object>, underSecretKey: boolean): unknown => {
    if (value === null || typeof value === "boolean") {
      charge(5);
      return value;
    }
    if (typeof value === "number") {
      const shown = Number.isFinite(value) ? value : String(value);
      charge(String(shown).length);
      if (underSecretKey) {
        redacted = true;
        return REMOVED_VALUE;
      }
      return shown;
    }
    if (typeof value === "string") {
      if (!underSecretKey) return checkString(value);
      charge(value.length + 2);
      if (value.length === 0) return "";
      if (credentials.token(value) || !PLAIN_VALUE.test(value)) throw new Ineligible("input-credential");
      redacted = true;
      return REMOVED_VALUE;
    }
    if (typeof value === "bigint") {
      const shown = value.toString();
      charge(shown.length + 2);
      if (underSecretKey) {
        redacted = true;
        return REMOVED_VALUE;
      }
      return shown;
    }
    if (Array.isArray(value)) {
      if (seen.has(value) || depth >= MAX_TOOL_INPUT_DEPTH) throw new Ineligible("input-oversize");
      charge(2 + value.length);
      seen.add(value);
      const out = value.map((item) => walk(item, depth + 1, seen, underSecretKey));
      seen.delete(value);
      return out;
    }
    if (isRecord(value)) {
      if (seen.has(value) || depth >= MAX_TOOL_INPUT_DEPTH) throw new Ineligible("input-oversize");
      if (Object.hasOwn(value, "__proto__")) throw new Ineligible("input-shape");
      const entries = Object.entries(value);
      charge(2 + entries.length * 2);
      seen.add(value);
      const out: Record<string, unknown> = {};
      for (const [k, v] of entries) {
        if (k === "__proto__") throw new Ineligible("input-shape");
        if (v === undefined) continue;
        const safeKey = checkString(k);
        out[safeKey] = walk(v, depth + 1, seen, underSecretKey || credentials.secretName(k));
      }
      seen.delete(value);
      return out;
    }
    return undefined;
  };
  const summary = walk(record, 0, new Set(), false) as Record<string, unknown>;
  if (jsonBytes(summary) > MAX_TOOL_INPUT_BYTES) throw new Ineligible("input-oversize");
  return { summary, redacted };
}

/** Deterministic canonical JSON with sorted keys and `undefined` object properties omitted. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  if (isRecord(value)) {
    const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * Compact SHA-256 digest of a sanitized non-shell tool input, or `undefined`
 * when the input is oversized or ineligible (which can never match an eligible
 * pending call).
 */
export function toolInputDigest(value: unknown, credentials: CredentialCheck): string | undefined {
  if (!isRecord(value)) return undefined;
  try {
    const { summary } = sanitizeToolInput(value, credentials);
    return createHash("sha256").update(canonicalJson(summary)).digest("hex");
  } catch (error) {
    if (error instanceof Ineligible) return undefined;
    throw error;
  }
}

/**
 * Extracts bounded, credential-checked action evidence for shell or non-shell tools.
 * Real token formats and unredactable secrets throw `Ineligible`.
 */
export function extractActionEvidence(input: {
  action: string;
  resources: ReadonlyArray<string>;
  tool: string;
  toolInput: unknown;
  location: string;
  credentials: CredentialCheck;
}): { action: ActionEvidence; redacted: boolean } {
  const { credentials, location } = input;
  let redacted = false;
  const field = (value: unknown, limit: number, what: string): string => {
    if (typeof value !== "string" || value.length === 0) throw new Ineligible(`${what}-missing`);
    if (value.length > limit) throw new Ineligible(`${what}-oversize`);
    if (credentials.token(value)) throw new Ineligible(`${what}-credential`);
    const shown = credentials.redactValues(value);
    if (credentials.any(shown)) throw new Ineligible(`${what}-credential`);
    if (shown !== value) redacted = true;
    return shown;
  };
  const isShellPermission = input.action === "shell" && input.tool.toLowerCase() === "shell";
  const maxResources = isShellPermission ? MAX_SHELL_RESOURCES : MAX_RESOURCES;
  if (input.resources.length === 0 || input.resources.length > maxResources) {
    throw new Ineligible("resources-bounds");
  }
  let totalResourceChars = 0;
  const resources = input.resources.map((resource) => {
    if (typeof resource !== "string" || resource.length === 0) throw new Ineligible("resource-missing");
    if (resource.length > MAX_COMMAND_CHARS) throw new Ineligible("resource-oversize");
    totalResourceChars += resource.length;
    if (totalResourceChars > MAX_RESOURCES_CHARS) throw new Ineligible("resource-oversize");
    return field(resource, MAX_COMMAND_CHARS, "resource");
  });
  if (input.tool.toLowerCase() === "shell") {
    if (!isRecord(input.toolInput)) throw new Ineligible("input-shape");
    const command = field(input.toolInput.command, MAX_COMMAND_CHARS, "command");
    if (input.toolInput.workdir !== undefined) field(input.toolInput.workdir, MAX_FIELD_CHARS, "workdir");
    const workdir = input.toolInput.workdir as string | undefined;
    const cwd = field(effectiveDirectory(location, workdir), MAX_FIELD_CHARS, "cwd");
    return {
      action: {
        kind: "shell",
        tool: "shell",
        permission_action: input.action,
        requested_command: command,
        requested_cwd: cwd,
        project_directory: location,
        // A long inline script can otherwise crowd the user's task out of the request.
        permission_resources: input.action === "shell" && input.resources.length === 1 && input.resources[0] === input.toolInput.command
          ? "same_as_requested_command" : resources,
      },
      redacted,
    };
  }
  const record = input.toolInput === undefined ? {} : input.toolInput;
  if (!isRecord(record)) throw new Ineligible("input-shape");
  const { summary, redacted: inputRedacted } = sanitizeToolInput(record, credentials);
  return {
    action: {
      kind: "tool",
      tool: input.tool,
      permission_action: input.action,
      project_directory: location,
      permission_resources: resources,
      input_summary: summary,
    },
    redacted: redacted || inputRedacted,
  };
}

/** Computes deterministic SHA-256 digests for action, target, and instructions. */
export function buildSnapshot(input: {
  actionText: string;
  permissionAction: string;
  resources: ReadonlyArray<string>;
  sessionIdentity: string;
  outsideProject: boolean;
  scratchDirectory?: string;
  relatedTargets?: RelatedTarget[];
  git?: GitEvidence;
  instructionsIdentity: string;
}): Snapshot {
  const sha = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
  return {
    action: sha([input.permissionAction, input.actionText]),
    target: sha([
      input.resources,
      input.sessionIdentity,
      input.outsideProject,
      input.scratchDirectory ?? null,
      input.relatedTargets ?? null,
      input.git ?? null,
      input.git ? gitDestinationFingerprint(input.git) ?? null : null,
    ]),
    instructions: input.instructionsIdentity,
  };
}

/**
 * v2.0.20 `FileAccess.resolvePath`: `~` and `~/` name the home directory and
 * everything else resolves against the location directory.
 */
export function effectiveDirectory(location: string, workdir: string | undefined): string {
  if (workdir === undefined) return location;
  const home = os.homedir();
  if (workdir === "~") return home;
  if (workdir.startsWith("~/")) return path.join(home, workdir.slice(2));
  return path.resolve(location, workdir);
}

export type RefusalKind = "declined" | "rejected" | "interrupted" | "shutdown" | "unknown-aborted";

/** runner/step.ts in v2.0.20 and v2.3.0; pinned by the characterization tests. */
export const ABORT_TEXTS = {
  declined: "The user declined this tool call",
  interrupted: ["Tool execution interrupted", "Step interrupted"],
  shutdown: "Interaction cancelled because the location shut down",
} as const;

/**
 * A saved error as a refusal kind, or undefined for other errors.
 * to-session-error.ts saves a reject with feedback and a configured deny as
 * `permission.rejected`; only live correlation tells them apart.
 */
export function classifyError(error: unknown): RefusalKind | undefined {
  if (!isRecord(error)) return undefined;
  if (error.type === "permission.rejected") return "rejected";
  if (error.type !== "aborted") return undefined;
  if (error.message === ABORT_TEXTS.declined) return "declined";
  if ((ABORT_TEXTS.interrupted as readonly unknown[]).includes(error.message)) return "interrupted";
  if (error.message === ABORT_TEXTS.shutdown) return "shutdown";
  return "unknown-aborted";
}

/** A kind that refuses an action; an interrupt only counts for the turn rule. */
const REFUSES = new Set<RefusalKind>(["declined", "rejected", "unknown-aborted"]);

interface Positioned {
  /** Position in its session's context. */
  readonly index: number;
  /** `time.created` in milliseconds, when the host sends it. */
  readonly at?: number;
}
export interface UserEntry extends Positioned { readonly id: string | null; readonly text: string }
export interface RefusalEntry extends Positioned {
  readonly kind: RefusalKind;
  readonly messageID: string | null;
  readonly callID?: string;
  readonly tool?: string;
  readonly input?: Record<string, unknown>;
  readonly message?: string;
}
export type SkillSource = "prompt" | "session" | "agent" | "compaction";
export interface SkillEntry extends Positioned { readonly name: string; readonly text: string; readonly source: SkillSource }
export interface AttachmentEntry extends Positioned {
  readonly messageID: string | null;
  readonly name: string;
  readonly mime: string;
  /** Decoded content of a text file or directory listing; absent for binary types. */
  readonly text?: string;
}
export interface CompactionEntry extends Positioned {
  readonly id: string | null;
  readonly summary: string;
  /** The user parts of the verbatim text kept beside the summary, oldest first. */
  readonly recentUsers: string[];
}

export interface ParsedContext {
  readonly users: UserEntry[];
  readonly refusals: RefusalEntry[];
  readonly skills: SkillEntry[];
  readonly attachments: AttachmentEntry[];
  readonly compactions: CompactionEntry[];
  /** Identities of the evidence-bearing messages, in order: the same text under a new id is new evidence. */
  readonly ids: unknown[];
}

const millis = (value: unknown): number | undefined => {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? parsed : undefined;
  }
  return undefined;
};
const timeOf = (record: Record<string, unknown>): number | undefined =>
  isRecord(record.time) ? millis(record.time.created) : undefined;
/** A refusal happens when its step or tool call ends, which can be long after it started. */
const endOf = (record: Record<string, unknown>): number | undefined =>
  isRecord(record.time) ? millis(record.time.completed) ?? millis(record.time.created) : undefined;

const stringOr = <T>(value: unknown, fallback: T) => (typeof value === "string" ? value : fallback);

/** to-llm-message.ts reads these two types as text and sends images and PDFs as media. */
const TEXT_MIMES = new Set(["text/plain", "application/x-directory"]);

function decodeBase64(data: unknown): string | undefined {
  if (typeof data !== "string") return undefined;
  try {
    return Buffer.from(data, "base64").toString("utf8");
  } catch {
    return undefined;
  }
}

/**
 * recent-text.ts writes a kept user message as skill blocks, `[User]: <text>`
 * and attachment lines. Each user block ends at the next line that starts
 * another message part. Tool output can imitate a `[User]:` line, so the
 * result is indirect evidence only.
 */
const PART_START = /^\[(?:Assistant|Tool|Synthetic|Shell\])/;
export function recentParts(recent: string): { users: string[]; skills: Array<{ name: string; text: string }> } {
  const users: string[] = [];
  const skills: Array<{ name: string; text: string }> = [];
  let current: { kind: "user" | "skill"; name: string; lines: string[] } | undefined;
  const flush = () => {
    if (!current) return;
    const text = current.lines.join("\n").replace(/\s+$/, "");
    if (current.kind === "user") users.push(text);
    else if (text) skills.push({ name: current.name, text });
    current = undefined;
  };
  for (const line of recent.split("\n")) {
    const skill = /^\[Skill activated: (.*)\]$/.exec(line);
    if (line.startsWith("[User]:")) {
      flush();
      current = { kind: "user", name: "", lines: [line.slice("[User]:".length).replace(/^ /, "")] };
    } else if (skill) {
      flush();
      current = { kind: "skill", name: skill[1]!, lines: [] };
    } else if (PART_START.test(line)) {
      flush();
    } else {
      current?.lines.push(line);
    }
  }
  flush();
  return { users, skills };
}

/** The text of a completed tool result, as recent-text.ts serializes it. */
function toolText(content: unknown): string | undefined {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return undefined;
  const parts = content.filter((item) => isRecord(item) && item.type === "text" && typeof item.text === "string");
  return parts.length ? parts.map((item) => (item as { text: string }).text).join("\n") : undefined;
}

/**
 * One session's context, validated. Throws Ineligible on a shape the reviewer
 * cannot read, and on a compaction that has not completed.
 */
export function parseContext(context: unknown): ParsedContext {
  if (!Array.isArray(context)) throw new Ineligible("context-shape");
  const parsed: ParsedContext = { users: [], refusals: [], skills: [], attachments: [], compactions: [], ids: [] };
  // Interrupts in the latest assistant message, by position in `parsed.refusals`.
  let interrupts: number[] = [];
  context.forEach((message, index) => {
    if (!isRecord(message) || typeof message.type !== "string") throw new Ineligible("context-shape");
    const at = timeOf(message);
    const id = typeof message.id === "string" ? message.id : null;
    const placed = (time: number | undefined) => (time === undefined ? { index } : { index, at: time });
    const place = placed(at);
    switch (message.type) {
      case "compaction": {
        // A failed compaction replaces nothing: the history before it stays in the context.
        if (message.status === "failed") return;
        if (message.status !== "completed") throw new Ineligible("context-compacted");
        if (typeof message.summary !== "string") throw new Ineligible("context-shape");
        // v2.0.20 stores `recent`; v2.3.0 rebuilds it into `metadata.recent`. Provider-native fields are never read.
        const recent = stringOr(message.recent, stringOr(isRecord(message.metadata) ? message.metadata.recent : undefined, ""));
        const parts = recentParts(recent);
        parsed.compactions.push({ ...place, id, summary: message.summary, recentUsers: parts.users });
        for (const skill of parts.skills) parsed.skills.push({ ...place, ...skill, source: "compaction" });
        parsed.ids.push(["compaction", id]);
        return;
      }
      case "user": {
        interrupts = [];
        if (typeof message.text !== "string") throw new Ineligible("context-shape");
        parsed.users.push({ ...place, id, text: message.text });
        for (const field of ["files", "skills"] as const) {
          if (message[field] !== undefined && !Array.isArray(message[field])) throw new Ineligible("context-shape");
        }
        for (const file of (message.files as unknown[] | undefined) ?? []) {
          if (!isRecord(file) || typeof file.mime !== "string") throw new Ineligible("context-shape");
          const source = isRecord(file.source) ? file.source : {};
          const name = stringOr(file.name, source.type === "uri" ? stringOr(source.uri, "inline attachment") : "inline attachment");
          // Only content stored in the session; a `uri` source is never followed.
          const text = TEXT_MIMES.has(file.mime) ? decodeBase64(file.data) : undefined;
          parsed.attachments.push({ ...place, messageID: id, name, mime: file.mime, ...(text === undefined ? {} : { text }) });
        }
        for (const skill of (message.skills as unknown[] | undefined) ?? []) {
          if (!isRecord(skill) || typeof skill.name !== "string") throw new Ineligible("context-shape");
          // Without `text`, the skill repeats one selected earlier in the same prompt.
          if (typeof skill.text === "string") parsed.skills.push({ ...place, name: skill.name, text: skill.text, source: "prompt" });
        }
        parsed.ids.push(["user", id]);
        return;
      }
      case "skill": {
        if (typeof message.name !== "string" || typeof message.text !== "string") throw new Ineligible("context-shape");
        parsed.skills.push({ ...place, name: message.name, text: message.text, source: "session" });
        parsed.ids.push(["skill", id]);
        return;
      }
      case "assistant": {
        interrupts = [];
        const ended = endOf(message);
        const own = classifyError(message.error);
        if (own === "interrupted") interrupts.push(parsed.refusals.length);
        if (own) parsed.refusals.push({ ...placed(ended), kind: own, messageID: id });
        if (!Array.isArray(message.content)) return;
        for (const part of message.content) {
          if (!isRecord(part) || part.type !== "tool" || !isRecord(part.state)) continue;
          const name = stringOr(part.name, undefined);
          const input = isRecord(part.state.input) ? part.state.input : undefined;
          const callID = stringOr(part.id, undefined);
          if (part.state.status === "error") {
            const kind = classifyError(part.state.error);
            if (!kind) continue;
            const message = isRecord(part.state.error) ? stringOr(part.state.error.message, undefined) : undefined;
            if (kind === "interrupted") interrupts.push(parsed.refusals.length);
            parsed.refusals.push({
              ...placed(endOf(part) ?? ended), kind, messageID: id,
              ...(callID === undefined ? {} : { callID }), ...(name === undefined ? {} : { tool: name }),
              ...(input === undefined ? {} : { input }), ...(message === undefined ? {} : { message }),
            });
            parsed.ids.push(["refusal", id, callID ?? null, kind]);
          } else if (part.state.status === "completed" && name === "skill") {
            // The only tool result the reviewer reads: a skill the agent loaded.
            const text = toolText(part.state.content);
            const metadata = isRecord(part.state.metadata) ? part.state.metadata : {};
            const skillName = stringOr(metadata.name, stringOr(input?.id, stringOr(input?.name, "skill")));
            if (text) parsed.skills.push({ ...place, name: skillName, text, source: "agent" });
          }
        }
        return;
      }
      case "synthetic": {
        // execution/restart.ts adds this notice when it resumes a turn that a
        // server restart interrupted. Those interrupts are the host's, not the user's.
        if (!isRecord(message.metadata) || message.metadata.notice !== "restart") return;
        for (const position of interrupts) parsed.refusals[position] = { ...parsed.refusals[position]!, kind: "shutdown" };
        interrupts = [];
        parsed.ids.push(["restart", id]);
        return;
      }
      default:
        // Other synthetic messages, such as a subagent's result, and other types are not user evidence.
        return;
    }
  });
  return parsed;
}

/** A call the user rejected while this plugin ran; it survives compaction. */
export interface RefusedCall {
  readonly messageID?: string;
  readonly callID?: string;
  readonly tool?: string;
  readonly command?: string;
  readonly directory?: string;
  /** SHA-256 digest of the canonical sanitized non-shell tool input. */
  readonly inputDigest?: string;
  readonly resources?: ReadonlyArray<string>;
  /** The reply time, on this plugin's clock. */
  readonly at: number;
}

export interface LiveRefusals {
  /** The reply time of the reject that pauses this session, if one does. */
  readonly pausedSince?: number;
  /** A reject named no session: every session stays paused until the plugin reloads. */
  readonly everySession?: boolean;
  /** This session's refused calls, oldest first. */
  readonly calls: ReadonlyArray<RefusedCall>;
}

export type SkipDetail = { refusal: RefusalKind | "live"; position: "after" };

export interface PriorRefusal {
  tool: string | null;
  command: string | null;
  directory: string | null;
  kind: RefusalKind;
  feedback: string | null;
  /** The feedback was typed live in reply to this refusal. */
  live_feedback: boolean;
  user_messages_after: number;
  same_as_pending: boolean;
}

/** Live feedback: the message of a call the user rejected with feedback, while this plugin ran. */
interface Feedback { readonly text: string; readonly order: number; readonly at: number }

/** Kept separate from prior: only prior is serialized into judge evidence. */
export interface RefusalCause {
  readonly origin: "live" | "context";
  readonly inRoot: boolean;
  readonly sameAsPending: boolean | null;
  readonly kind: RefusalKind | "live";
  readonly at?: number;
  readonly messageID?: string | null;
  readonly callID?: string;
}

export type Gate = { readonly cause?: RefusalCause } & (
  | { readonly skip: { readonly reason: string; readonly detail: SkipDetail } }
  | {
    readonly skip?: undefined;
    readonly feedback: Feedback[];
    readonly prior: Array<PriorRefusal & { order: number }>;
    /** The pause ended: the user wrote, or gave feedback, after the reject. */
    readonly lifted: boolean;
  });

const MAX_PRIOR_REFUSALS = 8;
const callKey = (messageID: unknown, callID: unknown) => JSON.stringify([messageID ?? null, callID ?? null]);

export interface GateInput {
  readonly target: ParsedContext;
  readonly previousUsers?: readonly UserEntry[];
  /** The root session of a subagent session; the user writes only there. */
  readonly root?: ParsedContext;
  readonly live: LiveRefusals;
  readonly rootLive?: LiveRefusals;
  readonly action: ActionEvidence;
  readonly location: string;
  readonly credentials: CredentialCheck;
}

/**
 * The refusal rules. A turn starts at the latest user message of the session
 * that holds authority: the session itself, or the root of a subagent session.
 * A refusal or an interrupt after it pauses review in the session where it
 * happened; an interrupt that a server restart caused does not. Older
 * refusals become evidence. A live reject pauses its session
 * until the user writes again or gives feedback.
 */
export function refusalGate(input: GateInput): Gate {
  const { target, root, live, action } = input;
  const subagent = root !== undefined;
  const liveCalls = new Map(live.calls.filter((call) => call.messageID && call.callID).map((call) => [callKey(call.messageID, call.callID), call]));
  const feedback: Feedback[] = [];
  for (const refusal of target.refusals) {
    const call = liveCalls.get(callKey(refusal.messageID, refusal.callID));
    if (refusal.kind !== "rejected" || !call || refusal.callID === undefined || !refusal.message?.trim()) continue;
    feedback.push({ text: refusal.message, order: subagent ? call.at : refusal.index + 0.5, at: call.at });
  }
  const authority = root ?? target;
  const rootUsers = [...(input.previousUsers ?? []), ...authority.users];
  // Same-session order is by position; across sessions only the host's times compare.
  const latestUser = subagent
    ? Math.max(-Infinity, ...rootUsers.map((user) => user.at ?? Infinity), ...feedback.map((entry) => entry.at))
    : Math.max(-1, ...target.users.map((user) => user.index), ...feedback.map((entry) => entry.order));
  const after = (refusal: RefusalEntry) =>
    subagent ? refusal.at === undefined || !Number.isFinite(latestUser) || refusal.at > latestUser : refusal.index > latestUser;

  const pendingToolDigest = action.kind === "tool"
    ? createHash("sha256").update(canonicalJson(action.input_summary)).digest("hex")
    : undefined;
  const pendingToolResources = action.kind === "tool" ? JSON.stringify(action.permission_resources) : undefined;

  const isSameAsPending = (
    tool: string | undefined,
    command: string | undefined,
    directory: string | undefined,
    refusalInputDigest: string | undefined,
    refusalResources: ReadonlyArray<string> | undefined,
  ): boolean | null => {
    if (action.kind === "shell") {
      if (tool?.toLowerCase() !== "shell") return false;
      if (command === undefined || directory === undefined) return null;
      return input.credentials.redactValues(command) === action.requested_command &&
        input.credentials.redactValues(directory) === action.requested_cwd;
    }
    if (tool !== action.tool) return false;
    if (refusalInputDigest !== undefined && refusalInputDigest === pendingToolDigest) return true;
    if (refusalResources !== undefined && refusalResources.length > 0) {
      const redactedResources = refusalResources.map((r) => input.credentials.redactValues(r));
      if (JSON.stringify(redactedResources) === pendingToolResources) return true;
    }
    return false;
  };

  const fields = (entry: RefusalEntry | RefusedCall) => {
    if (!("kind" in entry)) return [entry.tool, entry.command, entry.directory, entry.inputDigest, entry.resources] as const;
    const shell = entry.tool?.toLowerCase() === "shell" && entry.input !== undefined;
    const command = shell ? stringOr(entry.input!.command, undefined) : undefined;
    const directory = shell ? effectiveDirectory(input.location, stringOr(entry.input!.workdir, undefined)) : undefined;
    const digest = !shell && action.kind === "tool" && entry.tool === action.tool
      ? toolInputDigest(entry.input, input.credentials)
      : undefined;
    return [entry.tool, command, directory, digest, undefined] as const;
  };
  const cause = (entry: RefusalEntry | RefusedCall, inRoot: boolean, retry = false): RefusalCause => ({
    origin: "kind" in entry ? "context" : "live", inRoot,
    sameAsPending: retry || (entry.tool ? isSameAsPending(...fields(entry)) : null),
    kind: "kind" in entry ? entry.kind : "live", at: entry.at, messageID: entry.messageID, callID: entry.callID,
  });

  if (live.everySession) return { skip: { reason: "session-rejected", detail: { refusal: "live", position: "after" } } };
  let lifted = false;
  if (live.pausedSince !== undefined) {
    const since = live.pausedSince;
    // Only a call refused in this pause counts; an older one already had its own.
    const located = target.refusals.filter((refusal) => (liveCalls.get(callKey(refusal.messageID, refusal.callID))?.at ?? -Infinity) >= since);
    lifted = authority.users.some((user) => user.at !== undefined && user.at > since) ||
      feedback.some((entry) => entry.at >= since) ||
      (!subagent && located.some((refusal) => target.users.some((user) => user.index > refusal.index)));
    if (!lifted) {
      const paused = live.calls.filter((call) => call.at === since);
      return {
        skip: { reason: "session-rejected", detail: { refusal: "live", position: "after" } },
        ...(paused.length === 1 ? { cause: cause(paused[0]!, false) } : {}),
      };
    }
  }
  const turn = target.refusals.find((refusal) => refusal.kind !== "shutdown" && after(refusal));
  if (turn) return { skip: { reason: "context-rejected-turn", detail: { refusal: turn.kind, position: "after" } }, cause: cause(turn, false) };

  const describe = (
    tool: string | undefined,
    command: string | undefined,
    directory: string | undefined,
    refusalInputDigest?: string,
    refusalResources?: ReadonlyArray<string>,
  ) => {
    const clean = (value: string | undefined) => {
      if (value === undefined) return null;
      const redacted = input.credentials.removeLines(value).text;
      return redacted.length > MAX_REFUSAL_FIELD ? `${Array.from(redacted).slice(0, MAX_REFUSAL_FIELD).join("")}…` : redacted;
    };
    const shown = { tool: clean(tool), command: clean(command), directory: clean(directory) };
    return {
      ...shown,
      // The display limit must not turn a long retry into a different action.
      same_as_pending: isSameAsPending(tool, command, directory, refusalInputDigest, refusalResources) ?? false,
    };
  };
  let retry: RefusalCause | undefined;
  let tiedAcrossSessions = false;
  const describePrior = (entry: RefusalEntry | RefusedCall, inRoot: boolean) => {
    const description = describe(...fields(entry));
    if (description.same_as_pending && (retry?.at === undefined || (entry.at ?? -Infinity) >= retry.at)) {
      tiedAcrossSessions = retry !== undefined && entry.at === retry.at && (tiedAcrossSessions || retry.inRoot !== inRoot);
      retry = cause(entry, inRoot, true);
    }
    return description;
  };
  const fromHistory = (refusal: RefusalEntry, session: ParsedContext, inRoot: boolean) => {
    const isLive = !inRoot && refusal.kind === "rejected" && Boolean(refusal.message?.trim()) &&
      liveCalls.has(callKey(refusal.messageID, refusal.callID));
    const usersAfter = inRoot || !subagent
      ? session.users.filter((user) => user.index > refusal.index).length
      : rootUsers.filter((user) => user.at !== undefined && refusal.at !== undefined && user.at > refusal.at).length;
    return {
      ...describePrior(refusal, inRoot),
      kind: refusal.kind,
      feedback: refusal.kind === "rejected" && refusal.message ? input.credentials.removeLines(refusal.message).text : null,
      live_feedback: isLive,
      user_messages_after: usersAfter,
      order: subagent ? refusal.at ?? refusal.index : refusal.index,
    };
  };
  const fromLive = (call: RefusedCall, inRoot: boolean) => ({
    ...describePrior(call, inRoot),
    kind: "rejected" as const,
    feedback: null,
    live_feedback: false,
    user_messages_after: rootUsers.filter((user) => user.at !== undefined && user.at > call.at).length,
    order: subagent ? call.at : Infinity,
  });
  const located = new Set(target.refusals.map((refusal) => callKey(refusal.messageID, refusal.callID)));
  const prior = [
    ...target.refusals.filter((refusal) => REFUSES.has(refusal.kind)).map((refusal) => fromHistory(refusal, target, false)),
    ...live.calls.filter((call) => !located.has(callKey(call.messageID, call.callID))).map((call) => fromLive(call, false)),
  ];
  if (root) {
    const rootLocated = new Set(root.refusals.map((refusal) => callKey(refusal.messageID, refusal.callID)));
    prior.push(
      ...root.refusals.filter((refusal) => REFUSES.has(refusal.kind)).map((refusal) => fromHistory(refusal, root, true)),
      ...(input.rootLive?.calls ?? []).filter((call) => !rootLocated.has(callKey(call.messageID, call.callID))).map((call) => fromLive(call, true)),
    );
  }
  prior.sort((a, b) => a.order - b.order);
  // The history cap must not remove the requirement for consent after a refusal.
  const recent = prior.length - MAX_PRIOR_REFUSALS;
  return { feedback, prior: prior.filter((item, index) => index >= recent || item.same_as_pending), lifted, cause: tiedAcrossSessions ? undefined : retry };
}

const MAX_REFUSAL_FIELD = 1_000;

/** Baseline per-item character limit before adaptive expansion distributes spare budget. */
export const CUT_CHARS = 4_000;

type CutSpan = {
  readonly text: string;
  /** Code-point range [start, end) omitted from the original text, if cut. */
  readonly omittedRange?: readonly [number, number];
};

function cutCodePointsDisplay(points: readonly string[], maxChars: number): CutSpan {
  const limit = Math.max(2, Math.floor(maxChars));
  if (points.length <= limit) return { text: points.join("") };
  const keepHead = Math.floor(limit / 2);
  const keepTail = limit - keepHead;
  const end = points.length - keepTail;
  return {
    text: `${points.slice(0, keepHead).join("")}\n[${end - keepHead} characters omitted]\n${points.slice(end).join("")}`,
    omittedRange: [keepHead, end],
  };
}

/** Extract complete original lines overlapping the omitted code-point range [start, end). */
function omittedLines(points: readonly string[], start: number, end: number): string {
  let lineStart = start;
  if (points[lineStart] !== "\n") {
    while (lineStart > 0 && points[lineStart - 1] !== "\n") lineStart--;
  }
  let lineEnd = end;
  if (end > start && points[end - 1] !== "\n") {
    while (lineEnd < points.length && points[lineEnd] !== "\n") lineEnd++;
  }
  return points.slice(lineStart, lineEnd).join("");
}

/** OpenCode's compaction transcript cuts long text the same way. */
export function cutText(text: string, maxChars = CUT_CHARS): { text: string; omitted?: string } {
  const limit = Math.max(2, Math.floor(maxChars));
  if (text.length <= limit) return { text };
  const points = Array.from(text);
  if (points.length <= limit) return { text };
  const span = cutCodePointsDisplay(points, limit);
  return span.omittedRange
    ? { text: span.text, omitted: points.slice(span.omittedRange[0], span.omittedRange[1]).join("") }
    : { text: span.text };
}

/** The compaction template's user limits go first, so a cut keeps them. */
export function requirementsFirst(summary: string): string {
  const heading = /^## Requirements[ \t]*$/m.exec(summary);
  if (!heading || heading.index === 0) return summary;
  const bodyStart = heading.index + heading[0].length;
  const next = summary.slice(bodyStart).search(/^## /m);
  const end = next === -1 ? summary.length : bodyStart + next;
  const section = summary.slice(heading.index, end).trimEnd();
  const rest = `${summary.slice(0, heading.index)}${summary.slice(end)}`.trim();
  return rest ? `${section}\n\n${rest}` : section;
}

const RESTRICTION = /\b(?:never|do not|don['’]t|must|only|ask|before|without|confirm)\b/i;
const MAX_EXCERPT_CHARS = 400;
const MAX_EXCERPTS_PER_ITEM = 12;
const MAX_COMMAND_TOKENS = 12;
const STOP_TOKENS = new Set(["rtk", "sudo", "env", "then", "do", "done", "if", "fi", "true", "false"]);

/** Words of the pending command that can name it in a rule, such as `push`, `rm` or a target path. */
export function commandTokens(command: string): string[] {
  const tokens = new Set<string>();
  for (const word of command.split(/[\s;&|()<>'"`=]+/)) {
    if (word.length < 2 || word.startsWith("-") || STOP_TOKENS.has(word.toLowerCase()) || !/^[\w./:@~+-]+$/.test(word)) continue;
    tokens.add(word.toLowerCase());
    if (tokens.size === MAX_COMMAND_TOKENS) break;
  }
  return [...tokens];
}

const escapeRegExp = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Whether a line names one of `tokens`, as a whole word or path. */
export function tokenMatcher(tokens: ReadonlyArray<string>): (line: string) => boolean {
  if (tokens.length === 0) return () => false;
  const pattern = new RegExp(`(?<![\\w./-])(?:${tokens.map(escapeRegExp).join("|")})(?![\\w-])`, "i");
  return (line) => pattern.test(line);
}

export type CoverageSource =
  | "user_message" | "prior_refusal" | "delegated_task" | "compaction_summary" | "compaction_recent_user"
  | "skill" | "attachment" | "restriction_excerpts" | "other";

export interface CoverageEntry {
  source: CoverageSource;
  id: string | null;
  status: "cut" | "omitted";
  characters: number;
}

export type EvidenceTag =
  | "policy-denial"
  | "original-user" | "related-target" | "git-target"
  | "compaction-recent" | "refusal-lifted" | "live-feedback" | "attachments" | "skills" | "agent-skill"
  | "credential-removed" | "cut" | "fork" | "subagent";

export interface ContextWarnings {
  compacted: boolean;
  outside_project: boolean;
  forked: boolean;
  subagent: boolean;
  credential_removed: boolean;
  binary_attachments: boolean;
}

export interface EvidenceInput {
  readonly action: ActionEvidence;
  readonly target: ParsedContext;
  readonly root?: ParsedContext;
  /** Delivered root messages no longer visible after compaction. Never lift a live refusal. */
  readonly previousUsers?: readonly UserEntry[];
  readonly gate: Extract<Gate, { skip?: undefined }>;
  readonly warnings: Pick<ContextWarnings, "outside_project" | "forked" | "credential_removed">;
  /** The most bytes the serialized `state` may use. */
  readonly budget: number;
  readonly credentials: CredentialCheck;
}

export interface Evidence {
  readonly state: Record<string, unknown> & { context_warnings: ContextWarnings; restriction_excerpts: Excerpt[]; coverage: CoverageEntry[] };
  /** Changes with any evidence the state holds or names, and with any evidence message's id. */
  readonly identity: string;
  readonly tags: Set<EvidenceTag>;
  /** True when user instructions, prior refusals, or delegated task entries were omitted from the budget. */
  readonly incompleteHistory: boolean;
}

export type Excerpt = { source: string; text: string };

const jsonBytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));
const MAX_BINARY_MARKERS = 16;
const MAX_COVERAGE = 24;

type Target = "user_messages" | "prior_refusals" | "delegated_task" | "compaction_context" | "compaction_recent_user" | "skills" | "attachments";

interface Item {
  readonly tier: 1 | 2 | 3 | 4;
  readonly target: Target;
  readonly source: CoverageSource;
  readonly id: string | null;
  /** Larger is newer; the budget takes the newest first within a tier. */
  readonly order: number;
  readonly text: string;
  readonly entry: (text: string) => unknown;
}

const safeLabel = (value: string | null) => (value !== null && /^[A-Za-z0-9_.:-]{1,80}$/.test(value) ? value : null);

/**
 * The request `state`, filled in tiers within `budget`: always the pending
 * action, warnings and coverage list; then (1) user messages, refusals and a
 * delegated task, (2) compaction summaries and the user parts of their
 * verbatim text, (3) skills, (4) attached text. A tier starts only when the
 * previous one is complete. Lines from evidence that was cut or left out that
 * can state a restriction go to `restriction_excerpts`.
 */
export function buildEvidence(input: EvidenceInput): Evidence {
  const { action, target, root, gate, credentials } = input;
  const subagent = root !== undefined;
  const authority = root ?? target;
  const tags = new Set<EvidenceTag>();
  if (action.related_targets) tags.add("related-target");
  if (action.kind === "shell" && action.git) tags.add("git-target");
  const warnings: ContextWarnings = {
    compacted: target.compactions.length > 0 || (root?.compactions.length ?? 0) > 0,
    outside_project: input.warnings.outside_project,
    forked: input.warnings.forked,
    subagent,
    credential_removed: input.warnings.credential_removed,
    binary_attachments: false,
  };
  const scrub = (text: string) => {
    const result = credentials.removeLines(text);
    if (result.removed) warnings.credential_removed = true;
    return result.text;
  };
  const order = (entry: Positioned) => (subagent ? entry.at ?? entry.index : entry.index);

  const previous = input.previousUsers ?? [];
  if (!previous.length && authority.users.length === 0 &&
    !authority.compactions.some((compaction) => compaction.summary.trim() || compaction.recentUsers.length > 0)) {
    throw new Ineligible("context-no-human");
  }

  const items: Item[] = [];
  const user = (text: string) => text;
  // Restored messages precede this window. New instructions and restrictions win the budget.
  for (const entry of previous) {
    items.push({ tier: 1, target: "user_messages", source: "user_message", id: entry.id, order: entry.index, text: entry.text, entry: user });
  }
  for (const entry of authority.users) {
    const text = scrub(entry.text);
    items.push({ tier: 1, target: "user_messages", source: "user_message", id: entry.id, order: order(entry), text, entry: user });
  }
  // A correction ends the pause, but remains restriction evidence in prior_refusals.
  if (gate.feedback.length) tags.add("live-feedback");
  for (const refusal of gate.prior) {
    const { order: refusalOrder, ...shown } = refusal;
    tags.add("refusal-lifted");
    items.push({
      tier: 1, target: "prior_refusals", source: "prior_refusal", id: null, order: refusalOrder, text: shown.feedback ?? "",
      entry: (text) => ({ ...shown, feedback: shown.feedback === null ? null : text }),
    });
  }
  if (subagent) {
    for (const entry of target.users) {
      items.push({ tier: 1, target: "delegated_task", source: "delegated_task", id: entry.id, order: order(entry), text: scrub(entry.text), entry: user });
    }
  }
  const compactions: Array<[CompactionEntry, boolean]> = [
    ...authority.compactions.map((entry) => [entry, true] as [CompactionEntry, boolean]),
    ...(subagent ? target.compactions.map((entry) => [entry, false] as [CompactionEntry, boolean]) : []),
  ];
  for (const [entry, own] of compactions) {
    items.push({
      tier: 2, target: "compaction_context", source: "compaction_summary", id: entry.id, order: Infinity,
      text: scrub(requirementsFirst(entry.summary)), entry: (text) => ({ summary: text }),
    });
    entry.recentUsers.forEach((text, position) => {
      // In a subagent session, even the verbatim user parts were written by another agent.
      items.push(own
        ? { tier: 2, target: "compaction_recent_user", source: "compaction_recent_user", id: entry.id, order: position, text: scrub(text), entry: user }
        : { tier: 1, target: "delegated_task", source: "delegated_task", id: entry.id, order: -Infinity, text: scrub(text), entry: user });
    });
  }
  const seenSkills = new Set<string>();
  const skills = [...target.skills, ...(root?.skills ?? [])];
  for (const skill of skills) {
    const key = JSON.stringify([skill.name, createHash("sha256").update(skill.text).digest("hex")]);
    if (seenSkills.has(key)) continue;
    seenSkills.add(key);
    tags.add(skill.source === "agent" ? "agent-skill" : "skills");
    const name = scrub(skill.name);
    items.push({
      tier: 3, target: "skills", source: "skill", id: name, order: order(skill), text: scrub(skill.text),
      entry: (text) => ({ name, source: skill.source, text }),
    });
  }
  const binary: Array<{ name: string; mime: string }> = [];
  for (const attachment of [...target.attachments, ...(root?.attachments ?? [])]) {
    tags.add("attachments");
    const name = scrub(attachment.name);
    const mime = scrub(attachment.mime);
    if (attachment.text === undefined) {
      warnings.binary_attachments = true;
      if (binary.length < MAX_BINARY_MARKERS) binary.push({ name, mime });
      continue;
    }
    items.push({
      tier: 4, target: "attachments", source: "attachment", id: name, order: order(attachment), text: scrub(attachment.text),
      entry: (text) => ({ name, mime, text }),
    });
  }
  if (subagent) tags.add("subagent");
  if (input.warnings.forked) tags.add("fork");

  const makeState = (lists: Record<Target, Array<{ order: number; entry: unknown }>>) => ({
    pending_action: action,
    context_warnings: warnings,
    user_messages: lists.user_messages.map((item) => item.entry),
    prior_refusals: lists.prior_refusals.map((item) => item.entry),
    ...(subagent ? { delegated_task: lists.delegated_task.map((item) => item.entry) } : {}),
    compaction_context: lists.compaction_context.map((item) => item.entry),
    compaction_recent_user: lists.compaction_recent_user.map((item) => item.entry),
    skills: lists.skills.map((item) => item.entry),
    attachments: lists.attachments.map((item) => item.entry),
    binary_attachments: binary,
    restriction_excerpts: [] as Excerpt[],
    coverage: [] as CoverageEntry[],
  });
  const emptyLists = (): Record<Target, Array<{ order: number; entry: unknown }>> => ({
    user_messages: [], prior_refusals: [], delegated_task: [], compaction_context: [], compaction_recent_user: [], skills: [], attachments: [],
  });
  // Room for excerpts and the coverage list.
  const codePoints = (text: string): number => {
    let count = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
        const next = text.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) i++;
      }
      count++;
    }
    return count;
  };
  const reserve = Math.min(16_000, Math.max(2_000, Math.floor(input.budget * 0.2)));
  let remaining = input.budget - jsonBytes(makeState(emptyLists())) - reserve;
  // Keep only a contiguous suffix. Old turns must not crowd out the summary or current restrictions.
  let historyRoom = Math.floor(input.budget / 4);
  const restored = new Set<string>();
  let blocked = false;
  let incompleteHistory = false;

  type AdmittedRecord = {
    readonly item: Item;
    readonly label: string;
    readonly original: boolean;
    readonly points?: readonly string[];
    cut: CutSpan;
    entry: unknown;
    size: number;
  };
  type Outcome =
    | { readonly kind: "admitted"; readonly record: AdmittedRecord }
    | { readonly kind: "omitted"; readonly item: Item; readonly label: string };
  const admitted: AdmittedRecord[] = [];
  const outcomes: Outcome[] = [];

  // Pass 1: admit items in tier order using CUT_CHARS as the baseline so one large item never evicts another.
  for (const tier of [1, 2, 3, 4] as const) {
    const tierItems = items.filter((item) => item.tier === tier).sort((a, b) => b.order - a.order);
    for (const item of tierItems) {
      // Keep the indirect copy when its original did not fit the history budget.
      if (item.target === "compaction_recent_user" && restored.has(item.text)) continue;
      if (item.source === "compaction_recent_user") tags.add("compaction-recent");
      const label = item.source === "skill" || item.source === "attachment" ? `${item.source}:${item.id}` : item.source;
      const original = item.target === "user_messages" && item.order < 0;
      if (!blocked && (!original || historyRoom > 0)) {
        let points: string[] | undefined;
        let cut: CutSpan;
        if (item.text.length <= CUT_CHARS) {
          cut = { text: item.text };
        } else {
          const allPoints = Array.from(item.text);
          if (allPoints.length <= CUT_CHARS) {
            cut = { text: item.text };
          } else {
            points = allPoints;
            cut = cutCodePointsDisplay(allPoints, CUT_CHARS);
          }
        }
        const entry = item.entry(cut.text);
        const size = jsonBytes(entry) + 1;
        if (size <= remaining && (!original || size <= historyRoom)) {
          remaining -= size;
          if (original) {
            historyRoom -= size;
            restored.add(item.text);
          }
          const record: AdmittedRecord = { item, label, original, points, cut, entry, size };
          admitted.push(record);
          outcomes.push({ kind: "admitted", record });
          continue;
        }
      }
      if (original) historyRoom = 0;
      else blocked = true;
      if (item.target === "prior_refusals" || item.target === "delegated_task") {
        incompleteHistory = true;
      }
      outcomes.push({ kind: "omitted", item, label });
    }
  }
  if (authority.users.length > 0 && !admitted.some((record) => record.item.target === "user_messages")) {
    incompleteHistory = true;
  }
  if (restored.size) tags.add("original-user");
  if (warnings.credential_removed) tags.add("credential-removed");

  // Pass 2: expand truncated admitted items into spare bytes, tier by tier, fairly within each tier.
  const baselineSnapshot = new Map<AdmittedRecord, { cut: CutSpan; entry: unknown; size: number }>();
  const saveBaseline = (record: AdmittedRecord) => {
    if (!baselineSnapshot.has(record)) {
      baselineSnapshot.set(record, { cut: record.cut, entry: record.entry, size: record.size });
    }
  };
  const expandPartial = (record: AdmittedRecord, extraBytes: number): number => {
    if (extraBytes <= 0 || !record.points) return 0;
    const points = record.points;
    const maxSize = record.size + extraBytes;
    let best = { cut: record.cut, entry: record.entry, size: record.size };
    let lo = CUT_CHARS + 1;
    let hi = Math.min(points.length - 1, maxSize - 1);
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const candidateCut = cutCodePointsDisplay(points, mid);
      const candidateEntry = record.item.entry(candidateCut.text);
      const candidateSize = jsonBytes(candidateEntry) + 1;
      if (candidateSize <= maxSize) {
        best = { cut: candidateCut, entry: candidateEntry, size: candidateSize };
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best.cut === record.cut) return 0;
    saveBaseline(record);
    const delta = best.size - record.size;
    record.cut = best.cut;
    record.entry = best.entry;
    record.size = best.size;
    return delta;
  };

  for (const tier of [1, 2, 3, 4] as const) {
    if (remaining <= 0) break;
    let pending = admitted
      .filter((record) => record.item.tier === tier && record.cut.omittedRange !== undefined)
      .map((record) => {
        const fullEntry = record.item.entry(record.item.text);
        return { record, fullEntry, fullSize: jsonBytes(fullEntry) + 1 };
      });
    while (pending.length > 0 && remaining >= 0) {
      pending = pending.filter((candidate) => !candidate.record.original || historyRoom > 0 || candidate.fullSize <= candidate.record.size);
      if (pending.length === 0) break;
      const share = Math.floor(remaining / pending.length);
      if (share <= 0) {
        let shrank = false;
        const next: typeof pending = [];
        for (const candidate of pending) {
          const delta = candidate.fullSize - candidate.record.size;
          if (delta <= 0) {
            saveBaseline(candidate.record);
            candidate.record.cut = { text: candidate.record.item.text };
            candidate.record.entry = candidate.fullEntry;
            candidate.record.size = candidate.fullSize;
            remaining -= delta;
            if (candidate.record.original) historyRoom -= delta;
            shrank = true;
          } else {
            next.push(candidate);
          }
        }
        pending = next;
        if (!shrank) break;
        continue;
      }
      let progressed = false;
      const next: typeof pending = [];
      for (const candidate of pending) {
        const { record, fullEntry, fullSize } = candidate;
        const delta = fullSize - record.size;
        const allowed = record.original ? Math.min(share, historyRoom) : share;
        if (delta <= allowed && delta <= remaining && (!record.original || delta <= historyRoom)) {
          saveBaseline(record);
          record.cut = { text: record.item.text };
          record.entry = fullEntry;
          record.size = fullSize;
          remaining -= delta;
          if (record.original) historyRoom -= delta;
          progressed = true;
        } else if (record.original && historyRoom < share) {
          const used = expandPartial(record, Math.min(historyRoom, remaining));
          remaining -= used;
          historyRoom -= used;
          progressed = true;
        } else {
          next.push(candidate);
        }
      }
      pending = next;
      if (!progressed) {
        for (let i = 0; i < pending.length && remaining > 0; i++) {
          const { record } = pending[i]!;
          const perItem = Math.floor(remaining / (pending.length - i));
          const cap = record.original ? Math.min(perItem, historyRoom) : perItem;
          const used = expandPartial(record, cap);
          remaining -= used;
          if (record.original) historyRoom -= used;
        }
        break;
      }
    }
  }

  const tokens = commandTokens(
    action.kind === "shell" ? action.requested_command : action.permission_resources.join(" "),
  );
  const names = tokenMatcher(tokens);

  const finalize = () => {
    const lists = emptyLists();
    const coverage: CoverageEntry[] = [];
    const leftovers: Array<{ source: string; order: number; text: string }> = [];
    for (const outcome of outcomes) {
      if (outcome.kind === "admitted") {
        const { item, label, points, cut, entry } = outcome.record;
        lists[item.target].push({ order: item.order, entry });
        if (cut.omittedRange !== undefined && points) {
          const [start, end] = cut.omittedRange;
          coverage.push({ source: item.source, id: safeLabel(item.id), status: "cut", characters: end - start });
          leftovers.push({ source: label, order: item.order, text: omittedLines(points, start, end) });
        }
      } else {
        const { item, label } = outcome;
        coverage.push({ source: item.source, id: safeLabel(item.id), status: "omitted", characters: codePoints(item.text) });
        leftovers.push({ source: label, order: item.order, text: item.text });
      }
    }
    for (const list of Object.values(lists)) list.sort((a, b) => a.order - b.order);
    const finalTags = new Set(tags);
    if (coverage.length) finalTags.add("cut");

    const shownCoverage = coverage.length <= MAX_COVERAGE ? coverage : [
      ...coverage.slice(0, MAX_COVERAGE - 1),
      { source: "other" as const, id: null, status: "omitted" as const, characters: coverage.slice(MAX_COVERAGE - 1).reduce((sum, entry) => sum + entry.characters, 0) },
    ];
    const candidates: Array<Excerpt & { named: boolean; order: number }> = [];
    const seen = new Set<string>();
    for (const leftover of leftovers) {
      let taken = 0;
      for (const raw of leftover.text.split("\n")) {
        if (taken === MAX_EXCERPTS_PER_ITEM) break;
        const line = raw.trim();
        if (!line) continue;
        const named = names(line);
        if (!named && !RESTRICTION.test(line)) continue;
        const text = line.length > MAX_EXCERPT_CHARS ? `${Array.from(line).slice(0, MAX_EXCERPT_CHARS).join("")}…` : line;
        if (seen.has(text)) continue;
        seen.add(text);
        taken++;
        candidates.push({ source: leftover.source, text, named, order: leftover.order });
      }
    }
    candidates.sort((a, b) => Number(b.named) - Number(a.named) || b.order - a.order);
    const built = makeState(lists);
    built.coverage = shownCoverage;
    let size = jsonBytes(built);
    let dropped = 0;
    for (const { source, text } of candidates) {
      const excerpt = { source, text };
      const added = jsonBytes(excerpt) + 1;
      if (size + added > input.budget) {
        dropped += codePoints(text);
        continue;
      }
      built.restriction_excerpts.push(excerpt);
      size += added;
    }
    let finalIncompleteHistory = incompleteHistory;
    if (dropped) {
      finalIncompleteHistory = true;
      built.coverage.push({ source: "restriction_excerpts", id: null, status: "omitted", characters: dropped });
    }
    const bytes = jsonBytes(built);
    const hash = createHash("sha256")
      .update(JSON.stringify({ ids: target.ids, rootIDs: root?.ids ?? null, previous: previous.map((entry) => entry.id), state: built }));
    return {
      result: {
        state: built,
        identity: hash.digest("hex"),
        tags: finalTags,
        incompleteHistory: finalIncompleteHistory,
      } satisfies Evidence,
      bytes,
    };
  };

  const expanded = finalize();
  if (baselineSnapshot.size > 0 && (expanded.bytes > input.budget || expanded.result.incompleteHistory)) {
    for (const [record, saved] of baselineSnapshot) {
      record.cut = saved.cut;
      record.entry = saved.entry;
      record.size = saved.size;
    }
    const baseline = finalize();
    if (
      expanded.bytes > input.budget
      || (!baseline.result.incompleteHistory && baseline.bytes <= input.budget)
    ) {
      return baseline.result;
    }
  }
  return expanded.result;
}
