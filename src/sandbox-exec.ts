/**
 * The macOS backend: a Sandbox Profile Language (SBPL) profile applied by
 * `/usr/bin/sandbox-exec`.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import type { AccessPlan, Operation, Target } from "./access-plan.ts";
import { buildAccessPlan, regexEscape } from "./access-plan.ts";
import type { GitignoreRules } from "./gitignore.ts";
import { findRepoRoot, gitignoreRules, trackedSources } from "./gitignore.ts";
import type { GuardConfig } from "./policy.ts";
import { cacheDirectory } from "./policy.ts";
import type { DeletionConfinement, SandboxBackend, ShellConfinement } from "./sandbox.ts";
import { readOnlyTargets, type TamperTargets } from "./tamper.ts";

export const SANDBOX_EXEC = "/usr/bin/sandbox-exec";
/** macOS's own shell, which every guarded command runs under. */
const SHELL = "/bin/zsh";
const MAX_DELETION_PROFILE_BYTES = 128 * 1024;

export const PROFILE_VERSION = 12;

/** Quotes a literal path for SBPL. Backslashes are escaped. */
export function sbplString(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Quotes a regex for SBPL's #"..." literal. Backslashes must pass through
 * untouched — escaping them turns "/\.env$" into "/\\.env$", which matches a
 * literal backslash and silently disables the rule.
 */
export function sbplRegex(value: string): string {
  return `#"${value.replace(/"/g, '\\"')}"`;
}

// Denying file-write-data on a directory makes access(W_OK) fail even when
// creating children works. Keep its name and permission metadata protected.
const ANCESTOR_WRITES = "file-write-create file-write-unlink file-write-mode file-write-owner " +
  "file-write-acl file-write-flags file-write-xattr file-write-setugid file-write-mount file-write-umount";

// SBPL orders rules per operation name. Repeat the explicit operations on
// both allows and denies so later relaxations and final protections still win.
const ALL_WRITES = `file-write* ${ANCESTOR_WRITES}`;
const SBPL_OPERATIONS: Record<Operation, string> = { read: "file-read-data", write: ALL_WRITES };

/** SBPL filters for a rule's targets. Consecutive regex targets share one `(regex ...)` filter. */
function sbplTargets(targets: Target[]): string[] {
  const filters: string[] = [];
  let regexes: string[] = [];
  const flush = () => {
    if (regexes.length > 0) filters.push(`(regex ${regexes.join(" ")})`);
    regexes = [];
  };
  for (const target of targets) {
    if (target.kind === "pattern") regexes.push(sbplRegex(target.regex));
    else if (target.kind === "beneath") regexes.push(sbplRegex(`^${regexEscape(target.path)}/`));
    else {
      flush();
      filters.push(`(${target.kind} ${sbplString(target.path)})`);
    }
  }
  flush();
  return filters;
}

/** Compiles an access plan to SBPL, in which the last matching rule wins, as in the plan. */
export function compileProfile(plan: AccessPlan): string {
  const lines: string[] = ["(version 1)", "(allow default)"];
  for (const rule of plan) {
    if (rule.comment) lines.push("", `;; ${rule.comment}`);
    const targets = sbplTargets(rule.targets).join(" ");
    if (rule.ancestorOnly) {
      lines.push(`(deny ${ANCESTOR_WRITES} ${targets})`);
      // The explicit denials above already apply to non-directories too.
      lines.push(`(deny file-write* (require-all (require-not (vnode-type DIRECTORY)) (require-any ${targets})))`);
      continue;
    }
    const operations = rule.operations.map((operation) => SBPL_OPERATIONS[operation]).join(" ");
    lines.push(`(${rule.effect} ${operations} ${targets})`);
  }
  return lines.join("\n") + "\n";
}

export function buildProfile(options: {
  config: GuardConfig;
  home: string;
  group: string | null;
  gitignore: GitignoreRules;
  tamper: TamperTargets;
}): string {
  return compileProfile(buildAccessPlan(options));
}

/** Writes the profile for one shell confinement, or reuses a fresh cached one, and returns its path. */
export function profilePath(options: ShellConfinement & {
  /** Overrides the cache directory. */
  directory?: string;
}): string {
  const { config, home, cwd, group, tamper } = options;
  const directory = options.directory ?? cacheDirectory();
  const repoRoot = findRepoRoot(cwd);
  // Branch switches and index edits can revoke individual grants before TTL expiry.
  const sources = repoRoot && config.trackedSourceFiles?.length
    ? trackedSources(config.tools.git, repoRoot, config.trackedSourceFiles) : [];
  const relaxation = group && config.relaxationGroups[group];
  const readOnly = relaxation && relaxation.readOnly ? readOnlyTargets(home, relaxation.allowPaths) : undefined;
  // PATH differs between invocations (direnv, per-project shells), and the
  // writable entries become deny rules, so they are part of the identity.
  const key = createHash("sha256")
    .update(JSON.stringify({ version: PROFILE_VERSION, repoRoot, group, home, config, tamper, sources, readOnly }))
    .digest("hex")
    .slice(0, 32);
  const target = path.join(directory, `${key}.sb`);

  try {
    const stats = fs.statSync(target);
    if (Date.now() - stats.mtimeMs < config.cacheTtlMs) return target;
  } catch {
    // Not cached yet.
  }

  const gitignore: GitignoreRules = repoRoot
    ? gitignoreRules(config.tools.git, repoRoot, config.artifactAllowlist)
    : { repoRoot: null, subpaths: [], literals: [], directories: [], helmSecretTemplates: [] };
  gitignore.trackedSources = sources;
  const profile = buildProfile({ config, home, group, gitignore, tamper });

  fs.mkdirSync(directory, { recursive: true });
  const temporary = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, profile, { mode: 0o600 });
  fs.renameSync(temporary, target);
  return target;
}

/** The strict profile, narrowed so that a process may only unlink the listed entries. */
export function deletionProfile(confinement: DeletionConfinement): string {
  const { config, home, gitignore, tamper, entries, root } = confinement;
  const profile = buildProfile({ config, home, group: null, gitignore, tamper });
  const targets = entries.map((target) => `(literal ${sbplString(target)})`).join(" ");
  const confined = profile +
    "\n;; Cleanup only narrows the base policy; secrets and the cache remain protected.\n" +
    (targets ? `(deny ${ALL_WRITES} (require-not (require-any ${targets})))\n` : `(deny ${ALL_WRITES})\n`) +
    `(deny ${ALL_WRITES} (literal ${sbplString(root)}))\n` +
    "(deny file-write-data file-write-create)\n";
  if (Buffer.byteLength(confined) > MAX_DELETION_PROFILE_BYTES) {
    throw new Error("secret-guard: cleanup_temp: cleanup profile is too large; select a smaller subtree");
  }
  return confined;
}

export const sandboxExec: SandboxBackend = {
  name: "sandbox-exec",
  blocksSetuid: true,
  probe() {
    if (process.platform !== "darwin") {
      return { available: false, reason: "needs macOS" };
    }
    if (!fs.existsSync(SANDBOX_EXEC)) return { available: false, reason: `needs ${SANDBOX_EXEC}, which is missing` };
    return { available: true };
  },
  shellCommand: (confinement) => ({
    command: [SANDBOX_EXEC, "-f", profilePath(confinement), SHELL, "-c"],
    hiddenDirectories: [],
  }),
  deletionCommand: (confinement) => [SANDBOX_EXEC, "-p", deletionProfile(confinement)],
};
