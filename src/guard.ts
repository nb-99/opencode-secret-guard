/**
 * The shared tool-call policy verdict used by the OpenCode V2 adapter.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { findSecretPrinting } from "./command-policy.ts";
import type { GuardConfig } from "./policy.ts";
import { fileChecks, resolveTarget } from "./predicate.ts";
import type { FileOperation } from "./predicate.ts";
import { refusalMessage } from "./shell.ts";

/** Written to stderr when the guard starts in `files-only` mode. */
export const FILES_ONLY_WARNING =
  'secret-guard: running in "files-only" mode — file tools are guarded, ' +
  "shell commands are NOT. Any command can read any secret.\n";

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * The directory the host runs tools in, which relative tool paths are relative
 * to; undefined when the host gave none. The plugin still starts in that case,
 * because a plugin that fails to load guards no file tool at all. What it loses
 * is relative paths: `resolveTarget` refuses them, and so does every search
 * result, since neither can be classified without knowing where they point.
 */
export function hostDirectory(value: unknown): string | undefined {
  if (typeof value === "string" && path.isAbsolute(value)) return value;
  process.stderr.write(
    "secret-guard: OpenCode did not provide an absolute project directory, " +
      "so relative paths and search results will be refused.\n",
  );
  return undefined;
}

/** Argument names under which file tools accept a path. */
const FILE_PATH_ARGS = ["filePath", "path", "file"] as const;

/** Patch tools (`patch`, and the `apply_patch` alias if ever invoked). */
const PATCH_TOOLS = new Set(["patch", "apply_patch"]);

/**
 * Tools whose path argument is optional: a search defaults to the working
 * directory, and `lsp` operations need no file.
 */
const OPTIONAL_PATH_TOOLS = new Set(["list", "glob", "grep", "lsp"]);

/**
 * Browser tools that open a server-local file outside the sandbox:
 * `files.upload` and `files.drop` hand the bytes of every entry in `paths` to a
 * web page, where `browser.evaluate` can read them back, and `preview` shows
 * `path` to the user. OpenCode V2 names a namespaced tool with its dots replaced by `_`.
 */
const BROWSER_FILE_TOOLS = new Set(["browser_files_upload", "browser_files_drop", "browser_preview"]);

const FILE_TOOLS = new Set(["read", "write", "edit", ...OPTIONAL_PATH_TOOLS, ...PATCH_TOOLS, ...BROWSER_FILE_TOOLS]);

/** Whether `checkToolCall` inspects this tool's arguments at all. */
export function guardsTool(tool: unknown): boolean {
  const name = String(tool ?? "").toLowerCase();
  return name === "bash" || name === "shell" || FILE_TOOLS.has(name);
}

/**
 * The refusal every guarded tool gets when the plugin could not start.
 * OpenCode loads past a plugin that throws during startup, so rethrowing would
 * leave the file tools unguarded; refusing them instead makes a broken policy
 * visible at the first tool call.
 */
export function startupFailure(error: unknown): string {
  const reason = (error instanceof Error ? error.message : String(error)).replace(/^secret-guard: /, "");
  const message = `secret-guard: file and shell tools are refused because the guard could not start: ${reason}`;
  process.stderr.write(`${message}\n`);
  return message;
}

/** Tools whose path argument names something they will change. */
const WRITE_TOOLS = new Set(["write", "edit", ...PATCH_TOOLS]);

const PATCH_HEADERS = ["*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:"];

/**
 * Every path a patch names, from its `Add File`, `Update File`, `Delete File`
 * and `Move to` headers. OpenCode's parser splits on `\n` and takes the header
 * text with `trim()`, so a path may hold any other character, including line
 * separators that a regex `.` would not match. Every line is tested rather than
 * only those the parser would accept as headers, so this set can only be
 * larger than what a patch really touches, and never miss a path it writes.
 */
export function patchPaths(patchText: string): string[] {
  return patchText.split("\n").flatMap((line) => {
    const header = line.trim();
    const prefix = PATCH_HEADERS.find((candidate) => header.startsWith(candidate));
    const target = prefix ? header.slice(prefix.length).trim() : "";
    return target ? [target] : [];
  });
}

/** How OpenCode's `read` compares names when it looks for a file the model misspelled. */
export const canonicalName = (name: string) =>
  name
    .normalize("NFC")
    .replace(/[\u00a0\u202f]/g, " ")
    .replace(/[\u2018\u2019]/g, "'");

/**
 * The files OpenCode's `read` may open instead of `target` when `target` does
 * not exist: the siblings whose canonical name equals the requested one.
 * OpenCode authorizes only the substitute, so the guard must classify it as
 * well or a misspelled name would reach a secret the correct one cannot.
 */
function readSubstitutes(target: string): string[] {
  if (fs.existsSync(target)) return [];
  const directory = path.dirname(target);
  const wanted = canonicalName(path.basename(target));
  try {
    return fs
      .readdirSync(directory)
      .filter((name) => canonicalName(name) === wanted)
      .map((name) => path.join(directory, name));
  } catch {
    return [];
  }
}

/**
 * Every file a tool might open for a path argument. OpenCode expands a leading
 * `~`, and we also classify the literal path defensively in case a tool leaves
 * it unexpanded. A `read` of a missing name also names the sibling OpenCode
 * would substitute.
 */
function candidateTargets(name: string, value: string, base: string | undefined): string[] {
  const target = resolveTarget(value, base);
  const literal = base !== undefined && value.startsWith("~") ? [path.resolve(base, value)] : [];
  const substitutes = name === "read" ? readSubstitutes(target) : [];
  return [target, ...literal, ...substitutes];
}

export class GuardRefusal extends Error {
  constructor(readonly reason: "command-policy" | "file-policy" | "invalid-input", message: string) {
    super(message);
  }
}

/**
 * Throws when the call must not run. Relative paths resolve against
 * `baseDirectory`, the working directory the host runs the tool in; without
 * one they are refused.
 *
 * A file tool whose arguments carry no readable path is refused, not allowed:
 * the tool would reject such a call itself, so refusing costs nothing, while a
 * host that renamed an argument would otherwise leave every file tool unguarded
 * without any sign of it.
 */
export function checkToolCall(
  tool: unknown,
  args: unknown,
  config: GuardConfig,
  baseDirectory: string | undefined,
): void {
  const name = String(tool ?? "").toLowerCase();

  // The configured shell refuses these too; rejecting here as well gives a
  // clear error before anything runs, and covers files-only mode.
  if ((name === "bash" || name === "shell") && isRecord(args) && typeof args.command === "string") {
    const refusal = findSecretPrinting(args.command, config.secretPrintingCommands);
    if (refusal) throw new GuardRefusal("command-policy", `secret-guard: ${refusalMessage(refusal)}`);
    return;
  }

  if (!FILE_TOOLS.has(name)) return;
  if (!isRecord(args)) {
    throw new GuardRefusal("invalid-input", `secret-guard: ${name} was called with arguments the guard cannot read.`);
  }

  const operation: FileOperation = WRITE_TOOLS.has(name) ? "write" : "read";
  const patched = PATCH_TOOLS.has(name) && typeof args.patchText === "string" ? patchPaths(args.patchText) : [];
  const listed = Array.isArray(args.paths) ? args.paths : [];
  const named = [...FILE_PATH_ARGS.map((key) => args[key]), ...patched, ...listed].filter(
    (value): value is string => typeof value === "string" && value !== "",
  );
  if (named.length === 0 && !OPTIONAL_PATH_TOOLS.has(name)) {
    throw new GuardRefusal("invalid-input", `secret-guard: ${name} named no path the guard can read.`);
  }

  const check = fileChecks(config);
  for (const value of named) {
    for (const candidate of candidateTargets(name, value, baseDirectory)) {
      let hint = "";
      const verdict = check(candidate, operation, (key, relative, file) => {
        const kind = key === "artifactAllowlist" ? "generated non-secret output" : "non-secret source code";
        hint = ` If this is ${kind}, show the user how to merge ${JSON.stringify({ [key]: [relative] })} ` +
          `into ${file} with \`secret-guard policy-edit\` in this repository from their own terminal. Retry after they save.`;
      });
      if (verdict === "allow") continue;
      const why = operation === "write"
        ? "it matches a secret or ignored path, or is part of the guard OpenCode runs"
        : "it matches a secret or ignored path";
      throw new GuardRefusal("file-policy", `secret-guard: ${operation} access to ${value} is blocked because ${why}.${hint}`);
    }
  }
}
