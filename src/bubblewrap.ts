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
import { protectedNodes } from "./tamper.ts";

export const LAUNCHER = fileURLToPath(new URL("../bin/secret-guard-launch", import.meta.url));

/** Keep in sync with native/secret-guard-launch.c. */
const SPEC_HEADER = "secret-guard-spec 1";
const MAX_SPEC_BYTES = 64 * 1024 * 1024;
/** The file each hidden directory holds, explaining why it looks empty. */
export const HIDDEN_MARKER = ".secret-guard-hidden";
/** A specification the launcher never consumed is removed after this long. */
const STALE_SPEC_MS = 24 * 60 * 60 * 1000;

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

  /** The index after the character class starting at `start`. */
  const skipClass = (start: number): number => {
    let index = start + 1;
    if (source[index] === "^") index++;
    if (source[index] === "]") index++;
    while (index < source.length && source[index] !== "]") index += source[index] === "\\" ? 2 : 1;
    return index + 1;
  };

  for (let index = 0; index < source.length;) {
    const character = source[index]!;
    if (character === "\\") {
      const next = source[index + 1];
      index += 2;
      if (next === undefined) {
        atoms.push({ text: null, quantifier: "one" });
      } else if (next === "b" || next === "B") {
        prefixClosed = false;
        atoms.push({ text: null, quantifier: "one" });
      } else if (next === "x") {
        index += 2;
        atoms.push({ text: null, quantifier: "one" });
      } else if (next === "u") {
        if (source[index] === "{") index = source.indexOf("}", index) + 1 || source.length;
        else index += 4;
        atoms.push({ text: null, quantifier: "one" });
      } else if (next === "c") {
        index += 1;
        atoms.push({ text: null, quantifier: "one" });
      } else if (next === "p" || next === "P" || next === "k") {
        const close = source[index] === "{" ? "}" : source[index] === "<" ? ">" : null;
        if (close) index = source.indexOf(close, index) + 1 || source.length;
        atoms.push({ text: null, quantifier: "one" });
      } else if (/[A-Za-z0-9]/.test(next)) {
        atoms.push({ text: null, quantifier: "one" });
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
      if (/^\(\?<?[=!]/.test(source.slice(index))) prefixClosed = false;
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
  const flush = (last: number) => {
    if (run) {
      const starts = startAnchor && first === 0;
      const ends = endAnchor && last === atoms.length - 1;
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
      flush(index);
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
  const found: ScanResult = { files: [], directories: [], pruned: [], unreadable: [], insensitive: [], unknown: [] };
  for (const record of result.stdout.toString("utf8").split("\0")) {
    if (!record) continue;
    const value = record.slice(1);
    switch (record[0]) {
      case "F":
      case "O":
        found.files.push(value);
        break;
      case "D":
        found.directories.push(value);
        break;
      case "P":
        found.pruned.push(value);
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

export type HiddenReason = "ignored" | "secret" | "denied" | "unscanned" | "lookup" | "windows" | "socket";

const MARKER_TEXT: Record<HiddenReason, string> = {
  ignored: "Git ignores this directory. The secret-guard sandbox shows it empty and read-only, so a guarded " +
    "command can neither read nor write its files. If it holds build output, add its name to " +
    "\"artifactAllowlist\" in the secret-guard policy.",
  secret: "This directory matches a secret pattern of the secret-guard policy. The sandbox shows it empty and " +
    "read-only. A relaxation group's own commands may still see it.",
  denied: "This directory is a \"denyRoots\" entry of the secret-guard policy. The sandbox shows it empty and read-only.",
  unscanned: "secret-guard could not list this directory, so it cannot tell which of its files are secret. " +
    "The sandbox shows it empty and read-only.",
  lookup: "This directory is on a file system that may match names regardless of case, so a secret file could be " +
    "opened under another spelling. The sandbox shows it empty and read-only.",
  windows: "This is a Windows drive. secret-guard cannot scan it for secret files, so the sandbox shows it empty and " +
    "read-only. Copy what a command needs to a Linux file system, or use \"mode\": \"files-only\".",
  socket: "secret-guard hides the services listening here. A relaxation group may name a socket in \"allowSockets\".",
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

/** The first component of `target` that does not exist, or null when it exists or cannot be created. */
export function firstMissing(target: string): string | null {
  let current = "/";
  for (const name of target.split("/").filter(Boolean)) {
    const next = path.join(current, name);
    const stats = lstat(next);
    if (!stats) return lstat(current)?.isDirectory() ? next : null;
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
  scanner?: (request: ScanRequest) => ScanResult;
}

/**
 * Expands the access plan into the mounts that enforce it. Throws when the
 * layout cannot protect the working directory, naming the path and a remedy.
 */
export function fileLayout(input: LayoutInput): FileLayout {
  const { config, home, cwd, group, gitignore, tamper, plan } = input;
  const evaluate = accessEvaluator(plan);
  const access = new Map<string, Access>();
  const decide = (target: string): Access => {
    let found = access.get(target);
    if (!found) access.set(target, found = evaluate(target));
    return found;
  };
  /** Everything beneath a directory, as far as rules on whole trees decide it. */
  const beneath = (directory: string): Access => decide(`${directory}/\0`);

  const canonicalHome = realpath(home);
  const canonicalCwd = realpath(cwd);
  const repoRoot = gitignore.repoRoot;
  const relaxation = group ? config.relaxationGroups[group] : undefined;
  const openRoots = [
    ...(relaxation?.allowPaths ?? []).map((entry) => realpath(path.join(home, entry))),
    ...config.exemptRoots.map(realpath),
  ];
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
  const budget = { directories: IGNORED_DIRECTORY_LIMIT };
  const hideIgnored = (directory: string) => {
    if (beneath(directory).read) return;
    const restore = allowlistedDescendants(directory, allowed, budget).filter((entry) => decide(entry).read);
    hidden.push({ path: directory, reason: "ignored", restore: [...restore, ...restoredInside(directory)] });
  };
  for (const directory of gitignore.subpaths) {
    if (lstat(directory)?.isDirectory()) hideIgnored(directory);
  }
  for (const file of gitignore.literals) {
    const stats = lstat(file);
    if (stats?.isDirectory()) hideIgnored(file);
    else if (stats && !decide(file).read) masks.add(file);
  }

  for (const root of config.denyRoots.map(realpath)) {
    const stats = lstat(root);
    if (stats?.isDirectory()) hidden.push({ path: root, reason: "denied", restore: restoredInside(root) });
    else if (stats) masks.add(root);
  }
  for (const drive of input.drives ?? windowsDrives()) {
    hidden.push({ path: drive, reason: "windows", restore: restoredInside(drive) });
  }

  // Scan roots, without duplicates; a root inside another is skipped by the outer walk.
  const candidates = [
    repoRoot ?? (isInside(canonicalHome, canonicalCwd) ? null : canonicalCwd),
    canonicalHome,
    ...(input.temporary ?? temporaryDirectories(config)),
    ...hidden.flatMap((entry) => entry.restore.filter((restored) => lstat(restored)?.isDirectory())),
  ].filter((root): root is string => root !== null);
  const roots = [...new Set(candidates)].filter((root) => lstat(root)?.isDirectory());
  const excluded = new Set([
    ...config.scanExcludedRoots.map((root) => realpath(expandHome(root, home))),
    ...hidden.map((entry) => entry.path),
    ...roots.filter((root) => roots.some((outer) => outer !== root && isInside(root, outer))),
  ]);

  const nodes = protectedNodes(config, home);
  const prefixClosed = config.secretPatterns.filter((pattern) => scanLiterals(pattern).prefixClosed);
  const pruning = prefixClosed.map((pattern) => new RegExp(pattern));
  const patterns = [...new Set([...config.secretPatterns, ...nodes.regexes])];
  const scanner = input.scanner ?? scan;
  const found = scanner({ roots, excluded: [...excluded], patterns, pruning: prefixClosed });
  // The scan prunes on literals alone. A directory no pruning pattern really
  // matches is scanned on its own; a root's own directory is never pruned.
  for (let pending = found.pruned; pending.length > 0;) {
    const wrong = pending.filter((directory) => !pruning.some((pattern) => pattern.test(`${directory}/`)));
    found.pruned = found.pruned.filter((directory) => !wrong.includes(directory));
    if (wrong.length === 0) break;
    found.directories.push(...wrong);
    const more = scanner({ roots: wrong, excluded: [...excluded], patterns, pruning: prefixClosed });
    found.files.push(...more.files);
    found.directories.push(...more.directories);
    found.pruned.push(...more.pruned);
    found.unreadable.push(...more.unreadable);
    found.insensitive.push(...more.insensitive);
    found.unknown.push(...more.unknown);
    pending = more.pruned;
  }

  const covers = (directory: string) =>
    directory === canonicalCwd || (repoRoot !== null && isInside(repoRoot, directory)) || isInside(canonicalCwd, directory);
  const refuseUnless = (directory: string, problem: string) => {
    if (roots.includes(directory) || covers(directory)) {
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
  for (const directory of found.pruned) {
    if (!beneath(directory).read) hidden.push({ path: directory, reason: "secret", restore: restoredInside(directory) });
  }
  for (const directory of found.directories) {
    if (!decide(directory).write) pin(directory, "n");
  }
  for (const file of found.files) {
    const decision = decide(file);
    if (!decision.read) masks.add(file);
    else if (!decision.write) pin(file, "r");
  }

  // What no command may change: tamper targets, protected directory nodes and
  // the guard's cache. A missing one gets a placeholder at its first missing
  // component, so that no command can create it.
  const protect = (target: string, tree: boolean) => {
    if (decide(target).write) return;
    const stats = lstat(target);
    if (!stats) {
      const missing = firstMissing(target);
      if (missing) placeholders.add(missing);
      return;
    }
    pin(target, tree || !stats.isDirectory() ? "r" : "n");
  };
  for (const target of tamper.literals) protect(target, false);
  for (const target of tamper.subpaths) protect(target, true);
  for (const target of nodes.literals) protect(target, false);
  protect(realpath(cacheDirectory()), true);

  const effective = effectiveHidden(hidden);
  if (concealed(canonicalCwd, effective)) {
    const cover = effective.find((entry) => isInside(canonicalCwd, entry.path))!;
    throw new Error(
      `secret-guard: the working directory ${canonicalCwd} lies in ${cover.path}, which the Linux sandbox hides: ` +
        `${MARKER_TEXT[cover.reason]}`,
    );
  }
  const visible = (target: string) => !concealed(target, effective);
  const missing = [...placeholders].filter((entry) => visible(entry) && !pins.has(entry)).sort(byDepth((entry) => entry));
  return {
    hidden: effective,
    masks: [...masks].filter(visible).sort(byDepth((entry) => entry)),
    pins: [...pins].map(([target, kind]) => ({ kind, path: target })).filter((entry) => visible(entry.path))
      .sort(byDepth((entry) => entry.path)),
    placeholders: missing.filter((entry) => !repoRoot || !isInside(entry, repoRoot)),
    watches: missing.filter((entry) => repoRoot !== null && isInside(entry, repoRoot)),
  };
}

/** The supported temporary directories that exist, canonical and without duplicates. */
export function temporaryDirectories(config: GuardConfig): string[] {
  const candidates = [os.tmpdir(), "/tmp", "/var/tmp", ...(config.cleanupRoot ? [config.cleanupRoot] : [])];
  return [...new Set(candidates.map(realpath))].filter((directory) => lstat(directory)?.isDirectory());
}

/**
 * The Windows drives WSL mounts, such as /mnt/c, from a mountinfo table. The
 * scan cannot rely on their lookup semantics, and walking them on every
 * command would be slow, so they are hidden whole.
 */
export function windowsDrives(mountinfo = readMountinfo()): string[] {
  const unescape = (field: string) => field.replace(/\\([0-7]{3})/g, (_, octal: string) => String.fromCharCode(parseInt(octal, 8)));
  const drives: string[] = [];
  for (const line of mountinfo.split("\n")) {
    const separator = line.indexOf(" - ");
    if (separator < 0) continue;
    const mountPoint = line.slice(0, separator).split(" ")[4];
    const [type, source, options] = line.slice(separator + 3).split(" ");
    if (!mountPoint || !type) continue;
    const drvfs = type === "drvfs" || /(^|[;,])aname=drvfs([;,]|$)/.test(options ?? "");
    const driveSource = /^[A-Za-z]:\\/.test(unescape(source ?? ""));
    if (drvfs || (["9p", "virtiofs"].includes(type) && driveSource)) drives.push(unescape(mountPoint));
  }
  return drives.filter((drive) => !drives.some((outer) => outer !== drive && isInside(drive, outer))).sort();
}

function readMountinfo(): string {
  try {
    return fs.readFileSync("/proc/self/mountinfo", "utf8");
  } catch {
    return "";
  }
}

// ---- host services ---------------------------------------------------------

/** Sockets, and directories of them, that reach host services no command needs by default. */
export function hiddenServices(environment: NodeJS.ProcessEnv, uid: number): { directories: string[]; files: string[] } {
  const docker = /^unix:\/\/(\/.+)$/.exec(environment.DOCKER_HOST ?? "")?.[1];
  const directories = [`/run/user/${uid}`, environment.XDG_RUNTIME_DIR, "/run/WSL"];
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
  ];
  const existing = (entries: (string | undefined)[], directory: boolean) => [
    ...new Set(entries.filter((entry): entry is string => !!entry && path.isAbsolute(entry)).map(realpath)),
  ].filter((entry) => {
    const stats = lstat(entry);
    return stats !== null && stats.isDirectory() === directory;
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
      const value = environment[reference[1]!];
      if (!value || !path.isAbsolute(value)) continue;
      expanded = value + (reference[2] ?? "");
    }
    expanded = expandHome(expanded, home);
    if (path.isAbsolute(expanded) && lstat(realpath(expanded))) found.push(realpath(expanded));
  }
  return found;
}

// ---- the specification -----------------------------------------------------

interface Specification {
  mode: "shell" | "delete";
  placeholders: string[];
  watches: string[];
  pins: { kind: "n" | "r"; path: string }[];
  arguments: string[];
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
    ...specification.watches.map((entry) => `w${entry}`),
    // The launcher pins in this order. A parent pinned after its child would
    // copy the child's mount, so every parent comes first.
    ...[...specification.placeholders.map((entry) => ({ kind: "l", path: entry })), ...specification.pins]
      .sort(byDepth((entry) => entry.path))
      .map((entry) => `${entry.kind}${entry.path}`),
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

/** bubblewrap arguments that mount the layout on top of the host's file system. */
export function layoutArguments(options: {
  layout: FileLayout;
  services: { directories: string[]; files: string[] };
  sockets: string[];
  empty: string;
  marker: (reason: HiddenReason) => string;
}): string[] {
  const { layout, services, sockets, empty, marker } = options;
  const args: string[] = [];
  const remount: string[] = [];
  const restore = (target: string) => {
    const stats = lstat(target);
    if (stats?.isSymbolicLink()) args.push("--symlink", fs.readlinkSync(target), target);
    else if (stats) args.push("--bind", target, target);
  };
  const hide = (entry: Hidden) => {
    args.push("--tmpfs", entry.path, "--ro-bind", marker(entry.reason), path.join(entry.path, HIDDEN_MARKER));
    for (const restored of entry.restore) restore(restored);
    remount.push(entry.path);
  };

  for (const directory of services.directories) {
    hide({ path: directory, reason: "socket", restore: sockets.filter((socket) => isInside(socket, directory) && socket !== directory) });
  }
  for (const file of services.files) {
    if (sockets.includes(file) || services.directories.some((directory) => isInside(file, directory))) continue;
    args.push("--ro-bind", empty, file);
  }

  type Step = { path: string; apply: () => void };
  const steps: Step[] = [
    ...layout.hidden.map((entry): Step => ({ path: entry.path, apply: () => hide(entry) })),
    ...layout.masks.map((file): Step => ({ path: file, apply: () => args.push("--ro-bind", empty, file) })),
  ];
  for (const step of steps.sort(byDepth((entry) => entry.path))) step.apply();
  for (const directory of remount) args.push("--remount-ro", directory);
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
  const gitignore = repoRoot ? gitignoreRules(config.tools.git, repoRoot, config.artifactAllowlist, 0) : emptyRules();
  // The layout protects the cache directory, so it must exist first.
  const directory = cacheDirectory();
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const plan = buildAccessPlan({ config, home, group, gitignore, tamper });
  const layout = fileLayout({ config, home, cwd, group, gitignore, tamper, plan });
  const relaxation = group ? config.relaxationGroups[group] : undefined;
  const args = [
    ...ISOLATION,
    "--share-net",
    "--bind", "/", "/",
    "--dev", "/dev",
    "--proc", "/proc",
    ...layoutArguments({
      layout,
      services: hiddenServices(environment, process.getuid?.() ?? 0),
      sockets: allowedSockets(relaxation?.allowSockets ?? [], environment, home),
      empty: emptyFile(directory),
      marker: (reason) => markerFile(directory, reason),
    }),
    "--chdir", realpath(cwd),
  ];
  return {
    specification: { mode: "shell", placeholders: layout.placeholders, watches: layout.watches, pins: layout.pins, arguments: args },
    layout,
  };
}

/**
 * The deletion worker sees the host read-only, except the cleanup root. Each
 * approved entry the strict policy forbids changing, such as a secret file, is
 * mounted on itself, so the worker cannot remove it.
 */
export function deletionSpecification(confinement: DeletionConfinement): Specification {
  const { config, home, gitignore, tamper, entries, root } = confinement;
  const evaluate = accessEvaluator(buildAccessPlan({ config, home, group: null, gitignore, tamper }));
  const protectedEntries = entries.filter((entry) => !evaluate(entry).write);
  return {
    mode: "delete",
    placeholders: [],
    watches: [],
    pins: [],
    arguments: [
      ...ISOLATION,
      "--ro-bind", "/", "/",
      "--dev", "/dev",
      "--proc", "/proc",
      "--bind", root, root,
      ...protectedEntries.flatMap((entry) => ["--ro-bind", entry, entry]),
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
