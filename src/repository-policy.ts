import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { findRepoRoot, runGit } from "./gitignore.ts";
import { readDirectoryIdentity } from "./lookup.ts";
import { repositoryPolicyDirectory, type GuardConfig } from "./policy.ts";
import { checkProtectedAncestors } from "./tamper.ts";

/** A linked checkout must be registered in both directions. A .git file alone
 * is not evidence that this worktree belongs to the named common directory. */
export function repositoryPolicyPath(git: string, root: string, { requireIdentity = false } = {}): string | null {
  const result = runGit(git, ["-C", root, "rev-parse", "--path-format=absolute", "--show-toplevel", "--absolute-git-dir", "--git-common-dir"]);
  if (result.status !== 0) return null;
  const [top, admin, common, ...rest] = result.stdout.split("\n");
  if (top !== root || !admin || !common || rest.length !== 1 || rest[0] !== "") return null;
  const entry = path.join(root, ".git");
  if (fs.realpathSync(common) !== common || fs.realpathSync(admin) !== admin) return null;
  if (admin !== entry && !fs.lstatSync(entry, { throwIfNoEntry: false })?.isFile()) return null;
  if (admin === common && entry !== common) {
    // An absorbed submodule has a .git file. The common directory records
    // its main checkout in core.worktree, relative to that directory.
    // Git refuses --worktree in multi-worktree clones without this extension.
    const backlink = (scope: string) => runGit(git, ["-C", root, "config", scope, "--get", "core.worktree"]);
    const enabled = runGit(git, ["-C", root, "config", "--local", "--bool", "--get", "extensions.worktreeConfig"]);
    let back = enabled.stdout.trim() === "true" ? backlink("--worktree") : null;
    if (!back || back.status === 1) back = backlink("--local");
    if (back.status !== 0 || path.resolve(common, back.stdout.replace(/\n$/, "")) !== root) return null;
  } else if (admin !== common) {
    if (path.dirname(admin) !== path.join(common, "worktrees")) return null;
    const back = path.join(admin, "gitdir");
    if (!fs.lstatSync(back, { throwIfNoEntry: false })?.isFile()) return null;
    const target = fs.readFileSync(back, "utf8").replace(/\n$/, "");
    if (path.resolve(admin, target) !== entry) return null;
  }
  // A fresh clone at the old path must not inherit its predecessor's grants.
  const stats = readDirectoryIdentity(common);
  if (!stats) {
    if (requireIdentity) throw new Error(`cannot verify the creation time of ${common}. Only global rules apply.`);
    return null;
  }
  const key = createHash("sha256").update(`${common}\0${stats.ino}\0${stats.birthtimeNs}`).digest("hex").slice(0, 24);
  const clone = path.basename(common) === ".git" ? path.dirname(common) : common;
  const name = path.basename(clone).replace(/[^a-zA-Z0-9_.-]/g, "_").slice(0, 64);
  return path.join(repositoryPolicyDirectory(), `${name}-${key}.json`);
}

type Rules = { artifactAllowlist: string[]; trackedSourceFiles: string[] };

export function validEntry(value: unknown, field: keyof Rules): value is string {
  if (typeof value !== "string" || /[\x00-\x1f\\*?\[\]]/.test(value)) return false;
  const parts = value.split("/");
  if (parts.some((p) => !p || p === "." || p === ".." || p.toLowerCase() === ".git")) return false;
  return field === "artifactAllowlist" || parts.slice(0, -1).includes("secrets");
}

function parseRules(text: string): Rules {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { throw new Error("expected valid JSON"); }
  if (!raw || typeof raw !== "object" || Array.isArray(raw) ||
      Object.keys(raw).some((k) => k !== "artifactAllowlist" && k !== "trackedSourceFiles")) {
    throw new Error("expected an object with only artifactAllowlist and trackedSourceFiles");
  }
  const rules: Rules = { artifactAllowlist: [], trackedSourceFiles: [] };
  for (const field of ["artifactAllowlist", "trackedSourceFiles"] as const) {
    const entries = (raw as Record<string, unknown>)[field];
    if (entries === undefined) continue;
    if (!Array.isArray(entries) || entries.some((entry) => !validEntry(entry, field))) {
      const suffix = field === "trackedSourceFiles" ? " inside a secrets/ directory" : "";
      throw new Error(`${field} must be an array of literal worktree-relative paths${suffix}`);
    }
    rules[field] = entries;
  }
  return rules;
}

function policyEntry(target: string) {
  try {
    return fs.lstatSync(target, { throwIfNoEntry: false });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EACCES") checkProtectedAncestors(target);
    throw error;
  }
}

/** A human editor may replace a file atomically. Never follow links out of the
 * protected tree or accept a file writable through another hard link. */
export function policyFileStats(file: string) {
  const stats = policyEntry(file);
  if (!stats) return null;
  if (!stats.isFile() || stats.nlink !== 1 || stats.uid !== process.getuid?.()) {
    throw new Error(`secret-guard: expected a user-owned regular policy without links at ${file}`);
  }
  return stats;
}

export function readRules(file: string): Rules | null {
  const stats = policyFileStats(file);
  if (!stats) return null;
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== stats.dev || opened.ino !== stats.ino || opened.nlink !== 1) throw new Error("file changed during lookup");
    return parseRules(fs.readFileSync(fd, "utf8"));
  } catch (error) {
    throw new Error(`secret-guard: ${file}: ${error instanceof Error ? error.message : error}. Fix with secret-guard policy-edit.`);
  } finally {
    fs.closeSync(fd);
  }
}

/** Scope this cache to one tool invocation, including multi-repository searches. */
export function repositoryPolicies(base: GuardConfig): (target: string) => GuardConfig {
  const directory = repositoryPolicyDirectory();
  if (base.mode !== "shell+files" || !policyEntry(directory)?.isDirectory()) return () => base;
  // A bad policy must not cause one Git process per search result.
  const cache = new Map<string, GuardConfig | Error>();
  return (target) => {
    const root = findRepoRoot(target);
    if (!root) return base;
    const cached = cache.get(root);
    if (cached instanceof Error) throw cached;
    if (cached) return cached;
    try {
      const file = repositoryPolicyPath(base.tools.git, root);
      const rules = file && readRules(file);
      const policy = rules ? {
        ...base,
        artifactAllowlist: [...base.artifactAllowlist, ...rules.artifactAllowlist],
        trackedSourceFiles: rules.trackedSourceFiles,
      } : base;
      cache.set(root, policy);
      return policy;
    } catch (error) {
      if (error instanceof Error) cache.set(root, error);
      throw error;
    }
  };
}
