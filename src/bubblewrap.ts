/**
 * The Linux backend: bubblewrap with a seccomp filter, set up by
 * native/secret-guard-launch.c.
 *
 * Linux has no path-matching sandbox like SBPL, so this module expands the
 * access plan into concrete paths on every command: a native scan finds the
 * files that may match a secret pattern, and the plan decides each one. A
 * denied file is covered by an empty read-only file, a denied directory by an
 * empty read-only directory, and an entry no command may change is pinned as a
 * mount on itself. The launcher receives the layout in a specification file
 * and applies it.
 */
import * as childProcess from "node:child_process";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import type { Access, AccessPlan } from "./access-plan.ts";
import { accessEvaluator, buildAccessPlan } from "./access-plan.ts";
import type { GitignoreRules } from "./gitignore.ts";
import { findRepoRoot, gitignoreRules, IGNORED_DIRECTORY_LIMIT } from "./gitignore.ts";
import { isInside, realpath } from "./paths.ts";
import type { GuardConfig } from "./policy.ts";
import { cacheDirectory, expandHome } from "./policy.ts";
import type { Availability, DeletionConfinement, SandboxBackend, ShellConfinement, ShellLaunch } from "./sandbox.ts";
import { checkProtectedAncestors, protectedNodes, readOnlyTargets, zshStartupFiles } from "./tamper.ts";

export const LAUNCHER = fileURLToPath(new URL("../bin/secret-guard-launch", import.meta.url));

/** Keep in sync with native/secret-guard-launch.c. */
const SPEC_HEADER = "secret-guard-spec 2";
const MAX_SPEC_BYTES = 64 * 1024 * 1024;
/** The file each hidden directory holds, explaining why it looks empty. */
export const HIDDEN_MARKER = ".secret-guard-hidden";
/** A specification the launcher never consumed is removed after this long. */
const STALE_SPEC_MS = 24 * 60 * 60 * 1000;
/** How many entries of ignored directories that lead to an allowed file are covered one by one. */
const PARTIAL_COVER_LIMIT = 4096;
/** How many bind mounts in a chain the layout follows from a path before it gives up. */
const MAX_BIND_CHAIN = 4;
/** The kernel's default fs.mount-max. */
const DEFAULT_MOUNT_MAX = 100_000;
/** Mounts left for bubblewrap's own, such as /dev, /proc and the service sockets. */
const MOUNT_MARGIN = 1000;

// ---- the scan prefilter ----------------------------------------------------

export type ScanLiteral = { kind: "contains" | "starts" | "ends"; text: string };

/**
 * Literal substrings every path matching `source` must contain, and whether
 * every extension of a matching path matches as well. The launcher's scan uses
 * the literals to skip paths no pattern can match; the real regex decides the
 * rest. Anything this parser does not understand yields fewer literals, never
 * a wrong one.
 */
export function scanLiterals(source: string): { literals: ScanLiteral[]; prefixClosed: boolean } {
  type Atom = { text: string | null; quantifier: "one" | "optional" | "repeat" };
  const atoms: Atom[] = [];
  let startAnchor = false;
  let endAnchor = false;
  let prefixClosed = true;
  let alternation = false;

  /** The index after the character class starting at `start`; in JavaScript, `[]` and `[^]` are complete classes. */
  const skipClass = (start: number): number => {
    let index = start + 1;
    if (source[index] === "^") index++;
    while (index < source.length && source[index] !== "]") index += source[index] === "\\" ? 2 : 1;
    return index + 1;
  };

  for (let index = 0; index < source.length;) {
    const character = source[index]!;
    if (character === "\\") {
      const next = source[index + 1];
      index += 2;
      if (next === "b" || next === "B") {
        prefixClosed = false;
        atoms.push({ text: null, quantifier: "one" });
      } else if (next !== undefined && "dDwWsS".includes(next)) {
        atoms.push({ text: null, quantifier: "one" });
      } else if (next === undefined || /[A-Za-z0-9]/.test(next)) {
        // Backreferences, octal, hex, Unicode and control escapes span a length
        // that depends on what follows them, so the regex alone decides.
        return { literals: [], prefixClosed: false };
      } else {
        atoms.push({ text: next, quantifier: "one" });
      }
      continue;
    }
    if (character === "[") {
      index = skipClass(index);
      atoms.push({ text: null, quantifier: "one" });
      continue;
    }
    if (character === "(") {
      let depth = 0;
      for (; index < source.length; index++) {
        const inner = source[index]!;
        if (inner === "\\") {
          if (source[index + 1] === "b" || source[index + 1] === "B") prefixClosed = false;
          index++;
        } else if (inner === "[") {
          index = skipClass(index) - 1;
        } else if (inner === "$") {
          prefixClosed = false;
        } else if (inner === "(") {
          // A lookaround at any depth can reject a longer path that shares the prefix.
          if (/^\(\?<?[=!]/.test(source.slice(index))) prefixClosed = false;
          depth++;
        } else if (inner === ")" && --depth === 0) {
          index++;
          break;
        }
      }
      atoms.push({ text: null, quantifier: "one" });
      continue;
    }
    index++;
    if (character === "|") {
      alternation = true;
    } else if (character === ".") {
      atoms.push({ text: null, quantifier: "one" });
    } else if (character === "^") {
      if (index === 1) startAnchor = true;
      else atoms.push({ text: null, quantifier: "one" });
    } else if (character === "$") {
      prefixClosed = false;
      if (index === source.length) endAnchor = true;
      else atoms.push({ text: null, quantifier: "one" });
    } else if (character === "?" || character === "*" || character === "+") {
      const last = atoms.at(-1);
      // A "?" after another quantifier makes it lazy and changes nothing here.
      if (last && last.quantifier === "one") last.quantifier = character === "+" ? "repeat" : "optional";
    } else if (character === "{" && /^\d+(,\d*)?\}/.test(source.slice(index))) {
      const quantifier = /^(\d+)(,\d*)?\}/.exec(source.slice(index))!;
      index += quantifier[0].length;
      const last = atoms.at(-1);
      if (last && last.quantifier === "one") last.quantifier = Number(quantifier[1]) === 0 ? "optional" : "repeat";
    } else {
      atoms.push({ text: character, quantifier: "one" });
    }
  }
  if (alternation) return { literals: [], prefixClosed };

  const literals: ScanLiteral[] = [];
  let run = "";
  let first = 0;
  const flush = (last: number, repeated = false) => {
    if (run) {
      const starts = startAnchor && first === 0;
      // A repeated last atom can match more copies of itself before the end.
      const ends = endAnchor && last === atoms.length - 1 && !repeated;
      if (starts) literals.push({ kind: "starts", text: run });
      if (ends) literals.push({ kind: "ends", text: run });
      if (!starts && !ends) literals.push({ kind: "contains", text: run });
    }
    run = "";
  };
  for (const [index, atom] of atoms.entries()) {
    if (atom.text === null || atom.quantifier === "optional") {
      flush(index - 1);
      first = index + 1;
      continue;
    }
    if (!run) first = index;
    run += atom.text;
    if (atom.quantifier === "repeat") {
      flush(index, true);
      first = index + 1;
    }
  }
  flush(atoms.length - 1);
  return { literals, prefixClosed };
}

// ---- the scan --------------------------------------------------------------

export interface ScanRequest {
  roots: string[];
  excluded: string[];
  patterns: string[];
  /** Patterns whose match on a directory, written with a trailing slash, covers everything beneath it. */
  pruning: string[];
}

export interface ScanResult {
  files: string[];
  directories: string[];
  pruned: string[];
  unreadable: string[];
  insensitive: string[];
  unknown: { path: string; magic: string }[];
  /** "<device> <inode>" of each file and pruned directory, as the scan found it. */
  identities?: Map<string, string>;
}

function encodeScanRequest(request: ScanRequest): Buffer {
  const records: string[] = [
    ...request.roots.map((root) => `R${root}`),
    ...request.excluded.map((root) => `X${root}`),
  ];
  const tags = { contains: "c", starts: "s", ends: "e" } as const;
  for (const pattern of request.patterns) {
    const { literals, prefixClosed } = scanLiterals(pattern);
    records.push(`p${prefixClosed && request.pruning.includes(pattern) ? 1 : 0}`);
    for (const literal of literals) records.push(`${tags[literal.kind]}${literal.text}`);
  }
  return Buffer.from(records.map((record) => `${record}\0`).join(""));
}

export function scan(request: ScanRequest, launcher = LAUNCHER): ScanResult {
  const result = childProcess.spawnSync(launcher, ["--scan"], {
    input: encodeScanRequest(request),
    maxBuffer: 1024 * 1024 * 1024,
    timeout: 120_000,
  });
  if (result.error) throw new Error(`secret-guard: cannot scan for secret files: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`secret-guard: cannot scan for secret files: ${result.stderr.toString().trim() || `exit status ${result.status}`}`);
  }
  const found: ScanResult = {
    files: [], directories: [], pruned: [], unreadable: [], insensitive: [], unknown: [], identities: new Map(),
  };
  const identified = (value: string): string => {
    const tab = value.indexOf("\t");
    found.identities!.set(value.slice(tab + 1), value.slice(0, tab));
    return value.slice(tab + 1);
  };
  for (const record of result.stdout.toString("utf8").split("\0")) {
    if (!record) continue;
    const value = record.slice(1);
    switch (record[0]) {
      case "F":
      case "O":
        found.files.push(identified(value));
        break;
      case "D":
        found.directories.push(value);
        break;
      case "P":
        found.pruned.push(identified(value));
        break;
      case "H":
        found.unreadable.push(value);
        break;
      case "I":
        found.insensitive.push(value);
        break;
      case "U": {
        const tab = value.indexOf("\t");
        found.unknown.push({ magic: value.slice(0, tab), path: value.slice(tab + 1) });
        break;
      }
      default:
        throw new Error(`secret-guard: the scan returned an unknown record ${JSON.stringify(record[0])}`);
    }
  }
  return found;
}

// ---- the file layout -------------------------------------------------------

export type HiddenReason = "ignored" | "secret" | "denied" | "unscanned" | "lookup" | "windows" | "socket" | "alias";

const MARKER_TEXT: Record<HiddenReason, string> = {
  ignored: "Git ignores this directory. The secret-guard sandbox shows it empty and read-only, so a guarded " +
    "command can neither read nor write its files. For non-secret generated output, show the user the " +
    "worktree-relative artifactAllowlist entry to merge with `secret-guard policy-edit` in their terminal. " +
    "If a listed output is missing under a large ignored directory, create the output in a plain terminal first.",
  secret: "This directory matches a secret pattern of the secret-guard policy. The sandbox shows it empty and " +
    "read-only. For verified non-secret source under secrets/, show the user the exact trackedSourceFiles " +
    "entry to merge with `secret-guard policy-edit`. Only tracked, non-ignored regular files qualify for reads.",
  denied: "This directory is a \"denyRoots\" entry of the secret-guard policy. The sandbox shows it empty and read-only.",
  unscanned: "secret-guard could not list this directory, so it cannot tell which of its files are secret. " +
    "The sandbox shows it empty and read-only.",
  lookup: "This directory is on a file system that may match names regardless of case, so a secret file could be " +
    "opened under another spelling. The sandbox shows it empty and read-only.",
  windows: "This is a Windows drive. secret-guard cannot scan it for secret files, so the sandbox shows it empty and " +
    "read-only. Copy what a command needs to a Linux file system, or use \"mode\": \"files-only\".",
  socket: "secret-guard hides the services listening here. A relaxation group may name a socket in \"allowSockets\".",
  alias: "This is a second mount of files that secret-guard protects at their usual path, such as WSLg's " +
    "/mnt/wslg/distro. The sandbox covers only the usual path, so it shows this one empty and read-only.",
};

/** An empty read-only directory mounted over `path`, with `restore` mounted back inside it. */
export interface Hidden {
  path: string;
  reason: HiddenReason;
  restore: string[];
}

export interface FileLayout {
  hidden: Hidden[];
  /** Files covered by an empty read-only file. */
  masks: string[];
  /** Entries mounted on themselves: "n" keeps the entry in place, "r" also makes it read-only. */
  pins: { kind: "n" | "r"; path: string }[];
  /** Missing paths no command may create; the launcher creates a placeholder there for the command's duration. */
  placeholders: string[];
  /**
   * Missing paths in the repository no command may create. A placeholder there
   * would show up in `git status`, so the launcher moves aside whatever the
   * command created there instead.
   */
  watches: string[];
  /** "<device> <inode>" of the masks and hidden directories the scan found. */
  identities: Map<string, string>;
}

function lstat(target: string): fs.Stats | null {
  try {
    return fs.lstatSync(target);
  } catch {
    return null;
  }
}

function depth(target: string): number {
  return target === "/" ? 0 : target.split("/").length - 1;
}

function byDepth<T>(key: (item: T) => string): (left: T, right: T) => number {
  return (left, right) => depth(key(left)) - depth(key(right)) || (key(left) < key(right) ? -1 : key(left) > key(right) ? 1 : 0);
}

/**
 * Entries with an allowlisted name inside an ignored tree, found by walking
 * its directories breadth first. The walk shares one budget across all trees;
 * whatever lies beyond it stays hidden.
 */
export function allowlistedDescendants(root: string, allowed: Set<string>, budget: { directories: number }): string[] {
  const found: string[] = [];
  const queue = [root];
  while (queue.length > 0 && budget.directories > 0) {
    const current = queue.shift()!;
    budget.directories--;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const child = path.join(current, entry.name);
      if (allowed.has(entry.name)) found.push(child);
      else if (entry.isDirectory()) queue.push(child);
    }
  }
  return found;
}

/** Keep in sync with PLACEHOLDER_TARGET in native/secret-guard-launch.c. */
export const PLACEHOLDER_TARGET = "/proc/secret-guard-placeholder";

/** Whether `target` is a placeholder some launcher created and may remove at any time. */
function isPlaceholder(target: string, stats: fs.Stats): boolean {
  if (!stats.isSymbolicLink()) return false;
  try {
    return fs.readlinkSync(target) === PLACEHOLDER_TARGET;
  } catch {
    return false;
  }
}

/**
 * The paths beneath `home` that a secret pattern names literally: a pattern
 * that starts with a slash, holds only literal characters and at most one
 * group of literal alternatives, and ends with `$` for a file or `/` for a
 * directory. `/\.docker/config\.json$` names `~/.docker/config.json`. Tools
 * outside the sandbox write credentials to such fixed places, so a command
 * must not plant anything there. Only paths that start with a dot-file or
 * dot-directory of the home directory count: there tools keep their
 * configuration, while a name such as `/id_rsa$` marks a secret wherever it
 * lies.
 */
export function literalSecretPaths(patterns: string[], home: string): string[] {
  const found = new Set<string>();
  for (const pattern of patterns) {
    const shape = LITERAL_PATH.exec(pattern);
    if (!shape) continue;
    const [, before = "", choices, after = ""] = shape;
    for (const choice of choices === undefined ? [""] : choices.split("|")) {
      const relative = `${before}${choice}${after}`.replace(/\\(.)/g, "$1");
      if (!relative.startsWith(".") || relative.split("/").some((part) => part === "" || part === "." || part === "..")) {
        continue;
      }
      found.add(path.join(home, relative));
    }
  }
  return [...found].sort();
}

/** A character a regex matches only literally, escaped or not. */
const LITERAL = String.raw`(?:\\[^A-Za-z0-9]|[^\\.*+?^$()[\]{}|])`;
const LITERAL_PATH = new RegExp(String.raw`^/(${LITERAL}*)(?:\((${LITERAL}+(?:\|${LITERAL}+)*)\)(${LITERAL}*))?[$/]$`);

/** The first component of `target` that does not exist, or null when it exists or cannot be created. */
export function firstMissing(target: string): string | null {
  let current = "/";
  for (const name of target.split("/").filter(Boolean)) {
    const next = path.join(current, name);
    const stats = lstat(next);
    if (!stats || isPlaceholder(next, stats)) return lstat(current)?.isDirectory() ? next : null;
    if (!stats.isDirectory()) return null;
    current = next;
  }
  return null;
}

/** Whether `target` lies in a hidden directory without being restored there. */
function concealed(target: string, hidden: Hidden[]): boolean {
  return hidden.some((entry) =>
    isInside(target, entry.path) && !entry.restore.some((restored) => isInside(target, restored)));
}

/** Keeps the hidden directories that are visible themselves, parents first. */
function effectiveHidden(candidates: Hidden[]): Hidden[] {
  const merged = new Map<string, Hidden>();
  for (const candidate of candidates) {
    const existing = merged.get(candidate.path);
    if (existing) existing.restore.push(...candidate.restore);
    else merged.set(candidate.path, { ...candidate, restore: [...candidate.restore] });
  }
  const kept: Hidden[] = [];
  for (const candidate of [...merged.values()].sort(byDepth((entry) => entry.path))) {
    if (concealed(candidate.path, kept)) continue;
    candidate.restore = [...new Set(candidate.restore)].filter((restored) => restored !== candidate.path).sort();
    kept.push(candidate);
  }
  return kept;
}

/**
 * The access a plan gives everything beneath a directory, as far as rules on
 * whole trees decide it: a tree target at the directory or above it, or a
 * pattern that matches the directory with a trailing slash and every
 * extension of that. Any other pattern can decide single entries only, which
 * the scan finds one by one.
 */
function treeEvaluator(plan: AccessPlan): (directory: string) => Access {
  const trimmed = (target: string) => target.length > 1 ? target.replace(/\/$/, "") : "/";
  const rules = plan.map((rule) => ({
    rule,
    trees: new Set(rule.targets.flatMap((target) =>
      target.kind === "subpath" || target.kind === "beneath" ? [trimmed(target.path)] : [])),
    patterns: rule.targets.flatMap((target) =>
      target.kind === "pattern" && scanLiterals(target.regex).prefixClosed ? [new RegExp(target.regex)] : []),
  }));
  const found = new Map<string, Access>();
  return (directory) => {
    let access = found.get(directory);
    if (access) return access;
    const ancestors: string[] = [];
    for (let current = directory; ; current = path.dirname(current)) {
      ancestors.push(current);
      if (current === path.dirname(current)) break;
    }
    access = { read: true, write: true };
    for (const { rule, trees, patterns } of rules) {
      const matches = ancestors.some((ancestor) => trees.has(ancestor)) ||
        patterns.some((pattern) => pattern.test(`${trimmed(directory)}/`));
      if (!matches) continue;
      for (const operation of rule.operations) access[operation] = rule.effect === "allow";
    }
    found.set(directory, access);
    return access;
  };
}

export interface LayoutInput {
  config: GuardConfig;
  home: string;
  cwd: string;
  group: string | null;
  gitignore: GitignoreRules;
  tamper: { literals: string[]; subpaths: string[] };
  plan: AccessPlan;
  /** Temporary directories to scan besides the repository and home. */
  temporary?: string[];
  /** Windows drive mounts; by default those of this host. */
  drives?: string[];
  /** The mount table that reveals second mounts of protected trees; by default this host's. */
  mountinfo?: string;
  /** Directories of host service sockets, hidden at every mount of their file system. */
  services?: string[];
  /** Host service sockets outside those directories that the command may not reach, masked at every other path too. */
  serviceSockets?: string[];
  /** The kernel's fs.mount-max; by default this host's. */
  mountMax?: number;
  scanner?: (request: ScanRequest) => ScanResult;
}

/**
 * Expands the access plan into the mounts that enforce it. Throws when the
 * layout cannot protect the working directory, naming the path and a remedy.
 */
export function fileLayout(input: LayoutInput): FileLayout {
  const { config, home, cwd, group, gitignore, tamper, plan } = input;
  const mountinfo = input.mountinfo ?? readMountinfo();
  const evaluate = accessEvaluator(plan);
  const access = new Map<string, Access>();
  const decide = (target: string): Access => {
    let found = access.get(target);
    if (!found) access.set(target, found = evaluate(target));
    return found;
  };
  /** Everything beneath a directory, as far as rules on whole trees decide it. */
  const beneath = treeEvaluator(plan);

  const canonicalHome = realpath(home);
  const canonicalCwd = realpath(cwd);
  const repoRoot = gitignore.repoRoot;
  const relaxation = group ? config.relaxationGroups[group] : undefined;
  const openRoots = [
    ...(relaxation?.allowPaths ?? []).map((entry) => realpath(path.join(home, entry))),
    ...config.exemptRoots.map(realpath),
  ];
  const relativeArtifacts = repoRoot ? config.artifactAllowlist.filter((part) => part.includes("/"))
    .map((part) => path.join(repoRoot, part)).filter((entry) => realpath(entry) === entry) : [];
  const restoredInside = (directory: string): string[] =>
    openRoots.filter((root) => root !== directory && isInside(root, directory) && lstat(root) && decide(root).read);

  const hidden: Hidden[] = [];
  const masks = new Set<string>();
  const pins = new Map<string, "n" | "r">();
  const placeholders = new Set<string>();
  const pin = (target: string, kind: "n" | "r") => {
    if (pins.get(target) !== "r") pins.set(target, kind);
  };

  const allowed = new Set(config.artifactAllowlist);
  const budget = { directories: IGNORED_DIRECTORY_LIMIT, covered: PARTIAL_COVER_LIMIT, creation: PARTIAL_COVER_LIMIT };
  /**
   * Hides an ignored directory with `restore` brought back inside it. A
   * restored file must stay replaceable by a rename, which needs its real
   * parent, so each directory that leads to one stays in place, and only its
   * other entries are covered, as far as the budget allows. A directory that
   * covers something is pinned, so that no rename can unignore what it covers.
   * Returns whether `directory` covers or hides anything.
   */
  const coverIgnored = (directory: string, restore: string[]): boolean => {
    const leadsToFile = restore.some((entry) => isInside(entry, directory) && !lstat(entry)?.isDirectory());
    let names: string[] | null = null;
    try {
      if (leadsToFile) names = fs.readdirSync(directory);
    } catch {
      names = null;
    }
    // Reserve one extra bounded allowance for missing explicit outputs. They
    // need their real parent because there is nothing to bind back yet.
    const needsParent = restore.some((entry) => !lstat(entry));
    if (!names || names.length > budget.covered + (needsParent ? budget.creation : 0)) {
      hidden.push({ path: directory, reason: "ignored", restore: restore.filter((entry) => lstat(entry)) });
      return true;
    }
    const reserved = needsParent ? Math.min(budget.creation, names.length) : 0;
    budget.creation -= reserved;
    budget.covered -= names.length - reserved;
    const restored = new Set(restore);
    let covering = false;
    for (const name of names) {
      const child = path.join(directory, name);
      const stats = lstat(child);
      if (!stats || restored.has(child)) continue;
      if (stats.isDirectory()) {
        if (!beneath(child).read && coverIgnored(child, restore.filter((entry) => entry !== child && isInside(entry, child)))) {
          covering = true;
        }
      } else if (!decide(child).read) {
        if (stats.isSymbolicLink()) pin(child, "r");
        else masks.add(child);
        covering = true;
      }
    }
    if (covering) pin(directory, "n");
    return covering;
  };
  const hideIgnored = (directory: string) => {
    if (beneath(directory).read) return;
    const restore = allowlistedDescendants(directory, allowed, budget).filter((entry) => decide(entry).read);
    const nested = relativeArtifacts.filter((file) => isInside(file, directory) && decide(file).read);
    coverIgnored(directory, [...new Set([...restore, ...nested, ...restoredInside(directory)])]);
  };
  for (const directory of gitignore.subpaths) {
    if (lstat(directory)?.isDirectory()) hideIgnored(directory);
  }
  for (const file of gitignore.literals) {
    const stats = lstat(file);
    if (stats?.isDirectory()) hideIgnored(file);
    // A mount cannot cover a symlink; pinned, it keeps pointing where it did.
    else if (stats?.isSymbolicLink() && !decide(file).read) pin(file, "r");
    else if (stats && !decide(file).read) masks.add(file);
  }

  for (const root of config.denyRoots.map(realpath)) {
    const stats = lstat(root);
    if (stats?.isDirectory()) hidden.push({ path: root, reason: "denied", restore: restoredInside(root) });
    // Another launcher's placeholder is left to `protect`, which treats it as missing.
    else if (!stats || isPlaceholder(root, stats)) continue;
    else if (stats.isSymbolicLink()) pin(root, "r");
    else masks.add(root);
  }
  for (const drive of input.drives ?? windowsDrives(mountinfo)) {
    hidden.push({ path: drive, reason: "windows", restore: restoredInside(drive) });
  }

  // Scan roots, without duplicates; a root inside another is skipped by the outer walk.
  const workRoot = repoRoot ?? (isInside(canonicalCwd, canonicalHome) ? null : canonicalCwd);
  const primaryRoots = [workRoot, canonicalHome, ...(input.temporary ?? temporaryDirectories(config))]
    .filter((root): root is string => root !== null);
  const candidates = [
    ...primaryRoots,
    ...hidden.flatMap((entry) => entry.restore.filter((restored) => lstat(restored)?.isDirectory())),
  ];
  const roots = [...new Set(candidates)].filter((root) => lstat(root)?.isDirectory());
  // A second mount of a protected tree, such as WSLg's /mnt/wslg/distro, shows its files without the masks.
  const services = input.services ?? [];
  const trees = [...roots, ...config.denyRoots.map(realpath).filter((root) => lstat(root)), ...services];
  const inScanRoots = (target: string) =>
    roots.some((root) => isInside(target, root)) && !services.some((service) => isInside(target, service));
  /** Bind mounts with both ends within the scan roots; every decision applies at both ends. */
  const mirrored: Alias[] = [];
  for (const { alias, usual } of aliasMounts(trees, mountinfo)) {
    if (inScanRoots(alias) && inScanRoots(usual)) {
      mirrored.push({ alias, usual });
      continue;
    }
    // The repository's ignore list and protected paths would apply only at the usual path, not at the alias.
    if (isInside(canonicalCwd, alias)) {
      throw new Error(
        `secret-guard: the working directory ${canonicalCwd} lies in ${alias}, a second mount of a tree the ` +
          `Linux sandbox protects. Run the command from ${path.join(usual, path.relative(alias, canonicalCwd))}.`,
      );
    }
    const stats = lstat(alias);
    if (stats?.isDirectory()) hidden.push({ path: alias, reason: "alias", restore: roots.filter((root) => isInside(root, alias)) });
    else if (stats && !stats.isSymbolicLink()) masks.add(alias);
  }
  // A second mount of what no command may change, or of a service socket,
  // would leave it open at the other path, wherever that lies.
  const unchangeable = [
    ...tamper.subpaths,
    ...tamper.literals.filter((target) => lstat(target)?.isDirectory() === false),
  ].filter((target) => lstat(target));
  for (const { alias } of aliasMounts(unchangeable, mountinfo)) {
    if (lstat(alias)) pin(alias, "r");
  }
  for (const { alias } of aliasMounts((input.serviceSockets ?? []).filter((socket) => lstat(socket)), mountinfo)) {
    const stats = lstat(alias);
    if (stats && !stats.isDirectory() && !stats.isSymbolicLink()) masks.add(alias);
  }
  const cache = realpath(cacheDirectory());
  const excluded = new Set([
    ...config.scanExcludedRoots.map((root) => realpath(expandHome(root, home))),
    // Pinned read-only as a whole below; other launchers' specifications come and go there.
    cache,
    ...hidden.map((entry) => entry.path),
    ...roots.filter((root) => roots.some((outer) => outer !== root && isInside(root, outer))),
  ]);

  const nodes = protectedNodes(config, home);
  // A pattern without literals would prune every directory the scan meets.
  const prefixClosed = config.secretPatterns.filter((pattern) => {
    const parsed = scanLiterals(pattern);
    return parsed.prefixClosed && parsed.literals.length > 0;
  });
  const pruning = prefixClosed.map((pattern) => new RegExp(pattern));
  const patterns = [...new Set([...config.secretPatterns, ...nodes.regexes])];
  const scanner = input.scanner ?? scan;
  const found = scanner({ roots, excluded: [...excluded], patterns, pruning: prefixClosed });
  const identities = new Map(found.identities ?? []);
  // The scan prunes on literals alone. A directory no pruning pattern really
  // matches is scanned on its own; a root's own directory is never pruned.
  for (let pending = found.pruned; pending.length > 0;) {
    const wrong = new Set(pending.filter((directory) => !pruning.some((pattern) => pattern.test(`${directory}/`))));
    found.pruned = found.pruned.filter((directory) => !wrong.has(directory));
    if (wrong.size === 0) break;
    found.directories.push(...wrong);
    const more = scanner({ roots: [...wrong], excluded: [...excluded], patterns, pruning: prefixClosed });
    found.files.push(...more.files);
    found.directories.push(...more.directories);
    found.pruned.push(...more.pruned);
    found.unreadable.push(...more.unreadable);
    found.insensitive.push(...more.insensitive);
    found.unknown.push(...more.unknown);
    for (const [entry, identity] of more.identities ?? []) identities.set(entry, identity);
    pending = more.pruned;
  }

  const covers = (directory: string) =>
    directory === canonicalCwd || (repoRoot !== null && isInside(repoRoot, directory)) || isInside(canonicalCwd, directory);
  // A directory restored inside a hidden one, such as an `exemptRoots` entry on
  // a Windows drive, stays hidden instead.
  const refuseUnless = (directory: string, problem: string) => {
    if (primaryRoots.includes(directory) || covers(directory)) {
      throw new Error(
        `secret-guard: ${directory} ${problem}, so the Linux sandbox cannot protect the secret files in it. ` +
          "Move the checkout to a Linux file system such as one under your home directory, or use " +
          '"mode": "files-only".',
      );
    }
  };
  for (const { path: directory, magic } of found.unknown) {
    refuseUnless(directory, `is on a file system of unknown lookup semantics (type 0x${magic})`);
    hidden.push({ path: directory, reason: "lookup", restore: [] });
  }
  for (const directory of found.insensitive) {
    refuseUnless(directory, "matches names regardless of case");
    hidden.push({ path: directory, reason: "lookup", restore: [] });
  }
  for (const directory of found.unreadable) {
    if (covers(directory)) throw new Error(`secret-guard: cannot list ${directory}, so the Linux sandbox cannot tell which files in it are secret.`);
    hidden.push({ path: directory, reason: "unscanned", restore: [] });
  }
  const secretDirectories = found.pruned.filter((directory) => !beneath(directory).read);
  // A secret exception beneath a hidden directory is bound back, as the policy
  // order puts exceptions after the patterns.
  const exceptions = secretDirectories.length > 0 && config.secretExceptions.length > 0
    ? scanner({ roots: secretDirectories, excluded: [...excluded], patterns: config.secretExceptions, pruning: [] }).files
      .filter((file) => decide(file).read)
    : [];
  // A command could otherwise move a secret's directory while another
  // command's scan runs, and that command would find no secret to cover.
  const held = new Set<string>();
  const holdAncestors = (target: string) => {
    const root = roots.find((candidate) => isInside(target, candidate) && !roots.some((outer) => outer !== candidate && isInside(candidate, outer)));
    if (!root) return;
    for (let parent = path.dirname(target); parent !== root && isInside(parent, root) && !held.has(parent); parent = path.dirname(parent)) {
      held.add(parent);
      pin(parent, "n");
    }
  };
  for (const directory of secretDirectories) {
    const sources = (gitignore.trackedSources ?? []).filter((file) => isInside(file, directory) && decide(file).read);
    const restore = [...new Set([...restoredInside(directory), ...sources, ...exceptions.filter((file) => isInside(file, directory))])];
    hidden.push({ path: directory, reason: "secret", restore });
    holdAncestors(directory);
  }
  if (workRoot && !beneath(workRoot).read) hidden.push({ path: workRoot, reason: "secret", restore: restoredInside(workRoot) });
  for (const directory of found.directories) {
    if (!decide(directory).write) pin(directory, "n");
  }
  for (const file of found.files) {
    const decision = decide(file);
    if (!decision.read) {
      masks.add(file);
      holdAncestors(file);
    } else if (!decision.write) {
      pin(file, "r");
    }
  }

  // What no command may change: tamper targets, protected directory nodes and
  // the guard's cache. A missing one gets a placeholder at its first missing
  // component, so that no command can create it.
  const protect = (target: string, tree: boolean) => {
    if (decide(target).write) return;
    const stats = lstat(target);
    if (!stats || isPlaceholder(target, stats)) {
      if (!stats) checkProtectedAncestors(target);
      const missing = stats ? target : firstMissing(target);
      if (missing) placeholders.add(missing);
      return;
    }
    pin(target, tree || !stats.isDirectory() ? "r" : "n");
  };
  for (const target of tamper.literals) protect(target, false);
  if (relaxation?.readOnly) {
    const targets = readOnlyTargets(home, relaxation.allowPaths);
    for (const target of targets.literals) protect(target, false);
    for (const target of targets.subpaths) protect(target, true);
  }
  for (const target of tamper.subpaths) protect(target, true);
  const denyRoots = config.denyRoots.map(realpath);
  const isDenyRootNode = (target: string) =>
    denyRoots.some((root) => target === root || isInside(root, target));
  for (const target of nodes.literals) {
    const stats = lstat(target);
    // Missing non-dot allowPaths under $HOME (such as macOS's ~/Library/…)
    // must not plant visible placeholders in a Linux home directory.
    if ((!stats || isPlaceholder(target, stats)) && !isDenyRootNode(target) &&
        isInside(target, canonicalHome) && !path.relative(canonicalHome, target).startsWith(".")) {
      continue;
    }
    protect(target, false);
  }
  // An existing one the scan found and covered already.
  for (const target of literalSecretPaths(config.secretPatterns, canonicalHome)) {
    const stats = lstat(target);
    if (!stats || isPlaceholder(target, stats)) protect(target, false);
  }
  protect(cache, true);
  const mirrors = mirrorIndex(mirrored);
  // Without bind mounts nothing needs copying, and every restore passed the rules when it was chosen.
  if (mirrored.length > 0) applyMirrors({ hidden, masks, pins }, mirrors, (target) => decide(target).read);

  // The launcher reads its markers from the cache while it mounts.
  for (const entry of hidden) {
    if (entry.path !== cache && isInside(cache, entry.path)) entry.restore.push(cache);
  }
  const effective = effectiveHidden(hidden);
  if (concealed(canonicalCwd, effective)) {
    const cover = effective.find((entry) => isInside(canonicalCwd, entry.path))!;
    throw new Error(
      `secret-guard: the working directory ${canonicalCwd} lies in ${cover.path}, which the Linux sandbox hides: ` +
        `${MARKER_TEXT[cover.reason]}`,
    );
  }
  // A pin on a hidden directory is dropped with it, but an entry restored
  // inside keeps the protection that the rules give it.
  for (const restored of effective.flatMap((entry) => entry.restore)) {
    const stats = lstat(restored);
    if (!stats) continue;
    const writable = (at: string) => stats.isDirectory() ? beneath(at).write : decide(at).write;
    if (!mirrors.everywhere(restored, writable)) pin(restored, "r");
    else if (stats.isDirectory() && !mirrors.everywhere(restored, (at) => decide(at).write)) pin(restored, "n");
  }
  const visible = (target: string) => !concealed(target, effective);
  const missing = [...placeholders].filter((entry) => visible(entry) && !pins.has(entry)).sort(byDepth((entry) => entry));
  // A placeholder would show up in `git status`, also through another path of
  // its directory. A shell outside the sandbox would read a startup file the
  // command creates before the launcher could move it aside, so those paths
  // get a placeholder even there.
  const startup = new Set(zshStartupFiles(home).map((file) => firstMissing(file)));
  const inRepository = (entry: string) =>
    !startup.has(entry) && repoRoot !== null && (isInside(entry, repoRoot) ||
      mirrors.otherPaths(path.dirname(entry)).some((other) => isInside(path.join(other.at, path.basename(entry)), repoRoot)));
  const result = {
    hidden: effective,
    masks: [...masks].filter(visible).sort(byDepth((entry) => entry)),
    pins: [...pins].map(([target, kind]) => ({ kind, path: target })).filter((entry) => visible(entry.path))
      .sort(byDepth((entry) => entry.path)),
    placeholders: missing.filter((entry) => !inRepository(entry)),
    watches: missing.filter(inRepository),
    identities,
  };
  checkMountBudget(result, mountinfo, input.mountMax ?? readMountMax(), repoRoot);
  return result;
}

/** Leads from a path beneath an entry to the same path beneath another path that shows the entry. */
type Translate = (inner: string) => string;

/** The bind mounts whose ends the layout covers alike, indexed by end. */
interface Mirrors {
  /**
   * The other paths that show `target`, each with the translation that leads
   * there. Only paths that exist count. Where a mount beneath one end shadows
   * the entry, the path there shows another entry, which gets the same cover.
   */
  otherPaths(target: string): { at: string; translate: Translate }[];
  /** The bind mounts with one end strictly inside `directory` and an existing other end, the inside end first. */
  endsInside(directory: string): [string, string][];
  /** Whether `test` holds at `target` and at every other path that shows it. */
  everywhere(target: string, test: (at: string) => boolean): boolean;
}

function mirrorIndex(pairs: Alias[]): Mirrors {
  const targets = new Map<string, string[]>();
  const within = new Map<string, [string, string][]>();
  const append = <T>(map: Map<string, T[]>, key: string, value: T) => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  const add = (from: string, to: string) => {
    append(targets, from, to);
    for (let at = path.dirname(from); ; at = path.dirname(at)) {
      append(within, at, [from, to]);
      if (at === path.dirname(at)) break;
    }
  };
  for (const { alias, usual } of pairs) {
    add(alias, usual);
    add(usual, alias);
  }
  /** The bind mounts with an end at `directory` or above it, that end first; the entries of a directory share it. */
  const endsAbove = new Map<string, [string, string][]>();
  const endsAt = (directory: string): [string, string][] => {
    let found = endsAbove.get(directory);
    if (!found) {
      const parent = path.dirname(directory);
      const own = (targets.get(directory) ?? []).map((to): [string, string] => [directory, to]);
      found = parent === directory ? own : [...own, ...endsAt(parent)];
      endsAbove.set(directory, found);
    }
    return found;
  };
  const otherPaths = (target: string) => {
    if (targets.size === 0) return [];
    const found = new Map<string, Translate>([[target, (inner) => inner]]);
    let frontier = [target];
    for (let round = 0; frontier.length > 0; round++) {
      const next: string[] = [];
      for (const current of frontier) {
        const parent = path.dirname(current);
        const own = targets.get(current);
        const ends = parent === current ? endsAt(current)
          : own ? [...own.map((to): [string, string] => [current, to]), ...endsAt(parent)]
          : endsAt(parent);
        for (const [from, to] of ends) {
          const image = path.join(to, path.relative(from, current));
          if (found.has(image) || !lstat(image)) continue;
          const earlier = found.get(current)!;
          found.set(image, (inner) => path.join(to, path.relative(from, earlier(inner))));
          next.push(image);
        }
      }
      if (next.length > 0 && round === MAX_BIND_CHAIN) {
        throw new Error(
          `secret-guard: ${target} is shown through a chain of more than ${MAX_BIND_CHAIN} bind mounts, which the ` +
            "Linux sandbox does not follow, so it cannot protect every path that shows it. Remove a bind mount " +
            'from the chain, or use "mode": "files-only".',
        );
      }
      frontier = next;
    }
    found.delete(target);
    return [...found].map(([at, translate]) => ({ at, translate }));
  };
  return {
    otherPaths,
    endsInside: (directory) => (within.get(directory) ?? []).filter(([, to]) => lstat(to)),
    everywhere: (target, test) => test(target) && otherPaths(target).every((other) => test(other.at)),
  };
}

/**
 * Applies every mask, hidden directory and read-only pin at each other path
 * of its entry. A hidden directory or read-only pin that holds one end of a
 * bind mount also covers the other end, with the cover that suits the entry
 * there. A plain pin needs no copy: it blocks renames of the entry through
 * every path. An entry restored at one path stays hidden unless every path
 * that shows it may be read.
 */
function applyMirrors(
  layout: { hidden: Hidden[]; masks: Set<string>; pins: Map<string, "n" | "r"> },
  mirrors: Mirrors,
  readable: (target: string) => boolean,
): void {
  const { hidden, masks, pins } = layout;
  const hiddenAt = new Map(hidden.map((entry) => [entry.path, entry]));
  const pending = [...hidden];
  const cover = (target: string, reason: HiddenReason, restore: string[]) => {
    const stats = lstat(target);
    if (!stats) return;
    // A mount cannot cover a symlink; pinned, it keeps pointing where it did.
    if (stats.isSymbolicLink()) pins.set(target, "r");
    else if (!stats.isDirectory()) masks.add(target);
    else if (hiddenAt.has(target)) hiddenAt.get(target)!.restore.push(...restore);
    else {
      const entry = { path: target, reason, restore };
      hiddenAt.set(target, entry);
      hidden.push(entry);
      pending.push(entry);
    }
  };
  while (pending.length > 0) {
    const entry = pending.pop()!;
    for (const { at, translate } of mirrors.otherPaths(entry.path)) cover(at, entry.reason, entry.restore.map(translate));
    for (const [from, to] of mirrors.endsInside(entry.path)) {
      if (!concealed(from, [entry])) continue;
      const restore = entry.restore.filter((restored) => isInside(restored, from))
        .map((restored) => path.join(to, path.relative(from, restored)));
      cover(to, entry.reason, restore);
    }
  }
  for (const mask of [...masks]) {
    for (const { at } of mirrors.otherPaths(mask)) masks.add(at);
  }
  const readOnly = [...pins].filter(([, kind]) => kind === "r").map(([target]) => target);
  for (const seen = new Set(readOnly); readOnly.length > 0;) {
    const target = readOnly.pop()!;
    const copies = [...mirrors.otherPaths(target).map((other) => other.at), ...mirrors.endsInside(target).map(([, to]) => to)];
    for (const copy of copies) {
      pins.set(copy, "r");
      if (!seen.has(copy)) seen.add(copy), readOnly.push(copy);
    }
  }
  for (const entry of hidden) entry.restore = entry.restore.filter((restored) => mirrors.everywhere(restored, readable));
}

/**
 * Refuses a layout with more mounts than the kernel allows in one mount
 * namespace. Bubblewrap copies the launcher's namespace, mounts included, and
 * binds / recursively inside the copy, so each mount counts twice there.
 */
function checkMountBudget(layout: Omit<FileLayout, "identities">, mountinfo: string, mountMax: number, repoRoot: string | null): void {
  const host = mountinfo.split("\n").filter((line) => line.includes(" - ")).length;
  const needed = layout.masks.length + layout.pins.length + layout.placeholders.length + layout.watches.length +
    layout.hidden.reduce((sum, entry) => sum + 1 + entry.restore.length, 0);
  const allowed = Math.floor((mountMax - MOUNT_MARGIN) / 2) - host;
  if (needed <= allowed) return;
  const perDirectory = new Map<string, number>();
  const count = (entry: string, mounts = 1) =>
    perDirectory.set(path.dirname(entry), (perDirectory.get(path.dirname(entry)) ?? 0) + mounts);
  for (const entry of [...layout.masks, ...layout.placeholders, ...layout.watches]) count(entry);
  for (const entry of layout.pins) count(entry.path);
  for (const entry of layout.hidden) count(entry.path, 1 + entry.restore.length);
  const [largest, most] = [...perDirectory].reduce((best, entry) => entry[1] > best[1] ? entry : best, ["", 0]);
  const example = 'for example "logs/" instead of "*.log", or raise fs.mount-max.';
  const advice = repoRoot === null || most === 0 || !isInside(largest, repoRoot) ? " Raise fs.mount-max."
    : largest === repoRoot ? ` Move such files into one directory and ignore it as a whole in .gitignore, ${example}`
    : ` Ignore it as a whole in .gitignore, ${example}`;
  throw new Error(
    `secret-guard: the Linux sandbox needs ${needed} mounts for this command, more than the ${Math.max(allowed, 0)} ` +
      `this host's fs.mount-max of ${mountMax} leaves.` +
      (most > 0 ? ` ${largest} alone needs ${most} of them.` : "") +
      advice,
  );
}

function readMountMax(): number {
  try {
    const value = Number.parseInt(fs.readFileSync("/proc/sys/fs/mount-max", "utf8"), 10);
    return Number.isFinite(value) && value > 0 ? value : DEFAULT_MOUNT_MAX;
  } catch {
    return DEFAULT_MOUNT_MAX;
  }
}

/** The supported temporary directories that exist, canonical and without duplicates. */
export function temporaryDirectories(config: GuardConfig): string[] {
  const candidates = [os.tmpdir(), "/tmp", "/var/tmp", ...(config.cleanupRoot ? [config.cleanupRoot] : [])];
  return [...new Set(candidates.map(realpath))].filter((directory) => lstat(directory)?.isDirectory());
}

interface Mount {
  device: string;
  /** The directory of the file system that the mount shows. */
  root: string;
  mountPoint: string;
  type: string;
  source: string;
  options: string;
}

function parseMountinfo(mountinfo: string): Mount[] {
  const unescape = (field: string) => field.replace(/\\([0-7]{3})/g, (_, octal: string) => String.fromCharCode(parseInt(octal, 8)));
  const mounts: Mount[] = [];
  for (const line of mountinfo.split("\n")) {
    const separator = line.indexOf(" - ");
    if (separator < 0) continue;
    const [, , device, root, mountPoint] = line.slice(0, separator).split(" ");
    const [type, source, options] = line.slice(separator + 3).split(" ");
    if (!device || !root || !mountPoint || !type) continue;
    mounts.push({
      device, root: unescape(root), mountPoint: unescape(mountPoint), type, source: unescape(source ?? ""), options: options ?? "",
    });
  }
  return mounts;
}

/**
 * The Windows drives WSL mounts, such as /mnt/c, from a mountinfo table. The
 * scan cannot rely on their lookup semantics, and walking them on every
 * command would be slow, so they are hidden whole.
 */
export function windowsDrives(mountinfo = readMountinfo()): string[] {
  const drives: string[] = [];
  for (const { mountPoint, type, source, options } of parseMountinfo(mountinfo)) {
    const drvfs = type === "drvfs" || /(^|[;,])aname=drvfs([;,]|$)/.test(options);
    const driveSource = /^[A-Za-z]:\\/.test(source);
    if (drvfs || (["9p", "virtiofs"].includes(type) && driveSource)) drives.push(mountPoint);
  }
  return drives.filter((drive) => !drives.some((outer) => outer !== drive && isInside(drive, outer))).sort();
}

/** A second view of a tree: `alias` shows the directory usually seen at `usual`. */
export interface Alias {
  alias: string;
  usual: string;
}

/**
 * Where else the mount table shows each of `trees`: another mount of the same
 * file system that places the tree's files, or those of a mount beneath it,
 * at another path. Masks and the policy's path rules apply to paths, so the
 * layout must protect such a second view too.
 */
export function aliasMounts(trees: string[], mountinfo = readMountinfo()): Alias[] {
  const mounts = parseMountinfo(mountinfo);
  const aliases = new Map<string, Alias>();
  for (const tree of trees) {
    let own: Mount | undefined;
    for (const mount of mounts) {
      if (isInside(tree, mount.mountPoint) && (!own || depth(mount.mountPoint) >= depth(own.mountPoint))) own = mount;
    }
    if (!own) continue;
    // Each file system directory the tree shows, and where it shows it.
    const views = [
      { mount: own, inner: path.join(own.root, path.relative(own.mountPoint, tree)), at: tree },
      ...mounts
        .filter((mount) => mount !== own && mount.mountPoint !== tree && isInside(mount.mountPoint, tree))
        .map((mount) => ({ mount, inner: mount.root, at: mount.mountPoint })),
    ];
    for (const view of views) {
      for (const mount of mounts) {
        if (mount === view.mount || mount.device !== view.mount.device) continue;
        let alias: string;
        let usual: string;
        if (isInside(view.inner, mount.root)) {
          alias = path.join(mount.mountPoint, path.relative(mount.root, view.inner));
          usual = view.at;
        } else if (isInside(mount.root, view.inner)) {
          alias = mount.mountPoint;
          usual = path.join(view.at, path.relative(view.inner, mount.root));
        } else {
          continue;
        }
        if (alias !== usual) aliases.set(`${alias}\0${usual}`, { alias, usual });
      }
    }
  }
  return [...aliases.values()].sort((left, right) =>
    left.alias < right.alias ? -1 : left.alias > right.alias ? 1 : left.usual < right.usual ? -1 : left.usual > right.usual ? 1 : 0);
}

function readMountinfo(): string {
  try {
    return fs.readFileSync("/proc/self/mountinfo", "utf8");
  } catch {
    return "";
  }
}

// ---- host services ---------------------------------------------------------

/**
 * Sockets, and directories of them, that reach host services no command needs
 * by default. A terminal multiplexer's server runs any command it is sent
 * outside the sandbox, so its sockets count too.
 */
export function hiddenServices(environment: NodeJS.ProcessEnv, uid: number): { directories: string[]; files: string[] } {
  const docker = /^unix:\/\/(\/.+)$/.exec(environment.DOCKER_HOST ?? "")?.[1];
  const user = environment.USER || os.userInfo().username;
  const home = environment.HOME || os.homedir();
  const directories = [
    `/run/user/${uid}`,
    environment.XDG_RUNTIME_DIR,
    "/run/WSL",
    path.join(environment.TMUX_TMPDIR || "/tmp", `tmux-${uid}`),
    environment.SCREENDIR,
    `/run/screen/S-${user}`,
    `/tmp/screens/S-${user}`,
    path.join(home, ".screen"),
  ];
  const files = [
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
    "/run/snapd.socket",
    docker,
    environment.SSH_AUTH_SOCK,
    // `$TMUX` holds the socket, the server's process ID and the session, separated by commas.
    environment.TMUX?.split(",")[0],
  ];
  const existing = (entries: (string | undefined)[], directory: boolean) => [
    ...new Set(entries.filter((entry): entry is string => !!entry && path.isAbsolute(entry)).map(realpath)),
  ].filter((entry) => {
    const stats = lstat(entry);
    // A dangling symlink, such as a stale $SSH_AUTH_SOCK, reaches no service.
    return stats !== null && !stats.isSymbolicLink() && stats.isDirectory() === directory;
  });
  return { directories: existing(directories, true), files: existing(files, false) };
}

/** A relaxation group's `allowSockets`, expanded against the command's environment. */
export function allowedSockets(entries: string[], environment: NodeJS.ProcessEnv, home: string): string[] {
  const found: string[] = [];
  for (const entry of entries) {
    let expanded = entry;
    const reference = /^\$([A-Za-z_][A-Za-z0-9_]*)(\/.*)?$/.exec(entry);
    if (reference) {
      let value = environment[reference[1]!];
      // `$TMUX` holds the socket, the server's process ID and the session, separated by commas.
      if (reference[1] === "TMUX") value = value?.split(",")[0];
      if (!value || !path.isAbsolute(value)) continue;
      expanded = value + (reference[2] ?? "");
    }
    expanded = expandHome(expanded, home);
    if (!path.isAbsolute(expanded)) continue;
    const resolved = realpath(expanded);
    // A symlink left after resolving dangles, and reaches no service.
    const stats = lstat(resolved);
    if (stats && !stats.isSymbolicLink()) found.push(resolved);
  }
  return found;
}

// ---- the specification -----------------------------------------------------

interface Specification {
  mode: "shell" | "delete";
  placeholders: string[];
  watches: string[];
  pins: { kind: "n" | "r"; path: string }[];
  /** The empty file that covers each mask. */
  empty?: string;
  /** Files to cover, each with the "<device> <inode>" the launcher expects there. */
  masks: { path: string; identity: string }[];
  /** Directories to hide under an empty one that holds `marker` and the `restore` entries. */
  hidden: { path: string; identity: string; marker: string; restore: string[] }[];
  arguments: string[];
}

/** "<device> <inode>" of the entry at `target` now, or null when there is none. */
function currentIdentity(target: string): string | null {
  try {
    const stats = fs.lstatSync(target, { bigint: true });
    return `${stats.dev} ${stats.ino}`;
  } catch {
    return null;
  }
}

/** The mounts of a layout, with identities from the scan or, for entries it did not find, from now. */
export function layoutMounts(layout: Pick<FileLayout, "masks" | "hidden" | "identities">, marker: (reason: HiddenReason) => string):
  Pick<Specification, "masks" | "hidden"> {
  // An entry gone since the layout found it may have moved to a name nothing covers.
  const identity = (target: string) => {
    const found = layout.identities.get(target) ?? currentIdentity(target);
    if (!found) throw new Error(`secret-guard: a protected path changed while the command was prepared; retry: ${target}`);
    return found;
  };
  return {
    masks: layout.masks.map((file) => ({ path: file, identity: identity(file) })),
    hidden: layout.hidden.map((entry) => {
      const found = identity(entry.path);
      const inside = new Set(entry.restore.filter((restored) => restored !== entry.path && isInside(restored, entry.path)));
      // An entry inside another restored one comes back with it.
      const outermost = (restored: string) => {
        for (let parent = path.dirname(restored); parent.length > entry.path.length; parent = path.dirname(parent)) {
          if (inside.has(parent)) return false;
        }
        return true;
      };
      const restore = [...inside].filter(outermost).sort();
      return { path: entry.path, identity: found, marker: marker(entry.reason), restore };
    }),
  };
}

/** Writes `content` to `target` unless it already holds exactly that. */
function ensureFile(target: string, content: string): void {
  try {
    if (fs.readFileSync(target, "utf8") === content) return;
  } catch {
    // Missing or unreadable: replace it.
  }
  const temporary = `${target}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(temporary, content, { mode: 0o444 });
  fs.renameSync(temporary, target);
}

/** The empty file that covers a masked file. */
function emptyFile(directory: string): string {
  const target = path.join(directory, "empty");
  ensureFile(target, "");
  return target;
}

function markerFile(directory: string, reason: HiddenReason): string {
  const target = path.join(directory, `hidden-${reason}`);
  ensureFile(target, `${MARKER_TEXT[reason]}\n`);
  return target;
}

function sweepStaleSpecifications(directory: string): void {
  let names: string[];
  try {
    names = fs.readdirSync(directory);
  } catch {
    return;
  }
  const now = Date.now();
  for (const name of names) {
    if (!/^launch-.*\.spec$/.test(name)) continue;
    const target = path.join(directory, name);
    try {
      if (now - fs.lstatSync(target).mtimeMs > STALE_SPEC_MS) fs.unlinkSync(target);
    } catch {
      // Consumed or removed meanwhile.
    }
  }
}

/** Writes a specification only this user can read; the launcher deletes it when it starts. */
export function writeSpecification(specification: Specification, directory = cacheDirectory()): string {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  sweepStaleSpecifications(directory);
  const records = [
    SPEC_HEADER,
    `m${specification.mode}`,
    `L${path.join(directory, "placeholders.lock")}`,
    `G${path.join(directory, "placeholders")}`,
    ...(specification.empty ? [`E${specification.empty}`] : []),
    // The launcher mounts in this order. A parent pinned after its child would
    // copy the child's mount, and a mask beneath a hidden directory belongs on
    // the restored entry, so every parent comes first. A watch becomes a
    // placeholder when another command's placeholder is already there.
    ...[
      ...specification.placeholders.map((entry) => ({ path: entry, records: [`l${entry}`] })),
      ...specification.watches.map((entry) => ({ path: entry, records: [`w${entry}`] })),
      ...specification.pins.map((entry) => ({ path: entry.path, records: [`${entry.kind}${entry.path}`] })),
      ...specification.masks.map((entry) => ({ path: entry.path, records: [`M${entry.identity} ${entry.path}`] })),
      ...specification.hidden.map((entry) => ({
        path: entry.path,
        records: [`h${entry.identity} ${entry.path}`, `k${entry.marker}`, ...entry.restore.map((restored) => `b${restored}`)],
      })),
    ]
      .sort(byDepth((entry) => entry.path))
      .flatMap((entry) => entry.records),
    ...specification.arguments.map((argument) => `a${argument}`),
  ];
  for (const record of records) {
    if (record.includes("\0")) throw new Error("secret-guard: a path in the sandbox layout contains a NUL byte.");
  }
  const content = Buffer.from(records.map((record) => `${record}\0`).join(""));
  if (content.length > MAX_SPEC_BYTES) throw new Error("secret-guard: the sandbox layout is too large.");
  const target = path.join(directory, `launch-${process.pid}-${randomBytes(12).toString("hex")}.spec`);
  const descriptor = fs.openSync(target, "wx", 0o600);
  try {
    fs.writeSync(descriptor, content);
  } finally {
    fs.closeSync(descriptor);
  }
  return target;
}

const ISOLATION = ["--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session"];

/**
 * bubblewrap arguments that hide host services. The launcher mounts the file
 * layout itself, before bubblewrap starts, so each mount lands on the entry
 * the scan found.
 */
export function serviceArguments(options: {
  services: { directories: string[]; files: string[] };
  sockets: string[];
  /** The layout's hidden directories; a service inside one is gone already. */
  hidden: Hidden[];
  empty: string;
  marker: (reason: HiddenReason) => string;
}): string[] {
  const { sockets, hidden, empty, marker } = options;
  const visible = (target: string) => !concealed(target, hidden);
  const services = {
    directories: options.services.directories.filter(visible),
    files: options.services.files.filter(visible),
  };
  const args: string[] = [];
  for (const directory of services.directories) {
    // Programs such as Rex refuse a runtime directory that others may list.
    args.push("--perms", "0700", "--tmpfs", directory, "--ro-bind", marker("socket"), path.join(directory, HIDDEN_MARKER));
    for (const socket of sockets) {
      if (socket !== directory && isInside(socket, directory)) args.push("--bind", socket, socket);
    }
  }
  for (const file of services.files) {
    if (sockets.includes(file) || services.directories.some((directory) => isInside(file, directory))) continue;
    args.push("--ro-bind", empty, file);
  }
  for (const directory of services.directories) args.push("--remount-ro", directory);
  return args;
}

// ---- the backend -----------------------------------------------------------

let probed: Availability | undefined;

export function probeLauncher(launcher = LAUNCHER): Availability {
  if (!fs.existsSync(launcher)) return { available: false, reason: `needs the launcher ${launcher}, which is missing` };
  const result = childProcess.spawnSync(launcher, ["--probe"], { encoding: "utf8", timeout: 10_000 });
  if (result.error) return { available: false, reason: `cannot run ${launcher}: ${result.error.message}` };
  if (result.status === 0) return { available: true };
  return { available: false, reason: (result.stdout || result.stderr).trim() || `${launcher} --probe failed` };
}

function emptyRules(): GitignoreRules {
  return { repoRoot: null, subpaths: [], literals: [], directories: [], helmSecretTemplates: [] };
}

export function shellSpecification(confinement: ShellConfinement, environment: NodeJS.ProcessEnv = process.env): {
  specification: Specification;
  layout: FileLayout;
} {
  const { config, home, cwd, group, tamper } = confinement;
  const repoRoot = findRepoRoot(cwd);
  // Directories inside ignored trees are listed only for the macOS profile.
  const gitignore = repoRoot ? gitignoreRules(config.tools.git, repoRoot, config.artifactAllowlist, 0, config.trackedSourceFiles) : emptyRules();
  // The layout protects the cache directory, so it must exist first.
  const directory = cacheDirectory();
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const plan = buildAccessPlan({ config, home, group, gitignore, tamper });
  const services = hiddenServices(environment, process.getuid?.() ?? 0);
  const relaxation = group ? config.relaxationGroups[group] : undefined;
  const sockets = allowedSockets(relaxation?.allowSockets ?? [], environment, home);
  const serviceSockets = services.files.filter((file) =>
    !sockets.includes(file) && !services.directories.some((service) => isInside(file, service)));
  const layout = fileLayout({
    config, home, cwd, group, gitignore, tamper, plan, services: services.directories, serviceSockets,
  });
  const empty = emptyFile(directory);
  const marker = (reason: HiddenReason) => markerFile(directory, reason);
  const args = [
    ...ISOLATION,
    "--share-net",
    "--bind", "/", "/",
    "--dev", "/dev",
    "--proc", "/proc",
    ...serviceArguments({
      services,
      sockets,
      hidden: layout.hidden,
      empty,
      marker,
    }),
    "--chdir", realpath(cwd),
  ];
  return {
    specification: {
      mode: "shell",
      placeholders: layout.placeholders,
      watches: layout.watches,
      pins: layout.pins,
      empty,
      ...layoutMounts(layout, marker),
      arguments: args,
    },
    layout,
  };
}

/**
 * The deletion worker sees the host read-only, except the cleanup root. Each
 * approved entry the strict policy forbids changing becomes a mount, so the
 * worker cannot remove it: a secret file is masked, a directory keeps its node
 * in place, and any other entry, such as a symlink, is pinned read-only.
 */
export function deletionSpecification(confinement: DeletionConfinement): Specification {
  const { config, home, gitignore, tamper, entries, root } = confinement;
  const evaluate = accessEvaluator(buildAccessPlan({ config, home, group: null, gitignore, tamper }));
  const directory = cacheDirectory();
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const masks: string[] = [];
  const pins: { kind: "n" | "r"; path: string }[] = [];
  for (const entry of entries) {
    const access = evaluate(entry);
    const stats = lstat(entry);
    if (!stats || (access.read && access.write)) continue;
    // The inventory lists each descendant, so a directory keeps only its own node in place.
    if (stats.isDirectory()) pins.push({ kind: "n", path: entry });
    else if (stats.isSymbolicLink() || access.read) pins.push({ kind: "r", path: entry });
    else masks.push(entry);
  }
  const layout = { hidden: [], masks, identities: new Map<string, string>() };
  return {
    mode: "delete",
    placeholders: [],
    watches: [],
    pins,
    empty: emptyFile(directory),
    ...layoutMounts(layout, (reason) => markerFile(directory, reason)),
    arguments: [
      ...ISOLATION,
      "--ro-bind", "/", "/",
      "--dev", "/dev",
      "--proc", "/proc",
      "--bind", root, root,
      "--chdir", root,
    ],
  };
}

export const bubblewrap: SandboxBackend = {
  name: "bubblewrap",
  blocksSetuid: false,
  probe() {
    if (process.platform !== "linux") return { available: false, reason: "needs Linux" };
    return probed ??= probeLauncher();
  },
  shellCommand(confinement): ShellLaunch {
    const { specification, layout } = shellSpecification(confinement);
    return {
      command: [LAUNCHER, "--spec", writeSpecification(specification), "-c"],
      hiddenDirectories: layout.hidden.filter((entry) => entry.reason === "ignored").map((entry) => entry.path),
    };
  },
  deletionCommand: (confinement) => [LAUNCHER, "--spec", writeSpecification(deletionSpecification(confinement)), "--"],
};
