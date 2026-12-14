/**
 * The backend-neutral access plan: what a guarded command may read and write,
 * as an ordered list of rules. Each backend compiles the plan into what its
 * kernel enforces: SBPL on macOS (sandbox-exec.ts), a mount layout on Linux
 * (bubblewrap.ts). Like SBPL, the last matching rule decides an operation, and
 * everything no rule matches is allowed.
 */
import * as path from "node:path";
import type { GitignoreRules } from "./gitignore.ts";
import { HELM_SECRET_FILENAME_PATTERN, SECRET_DIRECTORY_PATTERN } from "./gitignore.ts";
import { isInside, realpath } from "./paths.ts";
import type { GuardConfig } from "./policy.ts";
import { cacheDirectory } from "./policy.ts";
import type { TamperTargets } from "./tamper.ts";
import { protectedNodes, readOnlyTargets } from "./tamper.ts";

/** Reading a file's contents or listing a directory, and any change to a path. */
export type Operation = "read" | "write";

export type Target =
  /** Exactly this path. */
  | { kind: "literal"; path: string }
  /** This path and everything beneath it. */
  | { kind: "subpath"; path: string }
  /** Everything beneath this path, but not the path itself. */
  | { kind: "beneath"; path: string }
  /** A regular expression searched in the canonical path. */
  | { kind: "pattern"; regex: string };

export interface AccessRule {
  effect: "allow" | "deny";
  operations: Operation[];
  targets: Target[];
  /** The evaluator denies changing the entry itself. This is not a directory W_OK check. */
  ancestorOnly?: true;
  /** Introduces the rule in a compiled profile. */
  comment?: string;
}

export type AccessPlan = AccessRule[];

export interface Access {
  read: boolean;
  write: boolean;
}

const compiled = new Map<string, RegExp>();

function regex(source: string): RegExp {
  let found = compiled.get(source);
  if (!found) {
    found = new RegExp(source);
    compiled.set(source, found);
  }
  return found;
}

/** Escapes a literal path for embedding in a regex. */
export function regexEscape(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function targetMatches(target: Target, candidate: string): boolean {
  switch (target.kind) {
    case "literal":
      return candidate === target.path;
    case "subpath":
      return isInside(candidate, target.path);
    case "beneath":
      return candidate.startsWith(target.path.endsWith("/") ? target.path : `${target.path}/`);
    case "pattern":
      return regex(target.regex).test(candidate);
  }
}

/** The access the plan grants to one canonical path. */
export function evaluateAccess(plan: AccessPlan, candidate: string): Access {
  const access: Access = { read: true, write: true };
  for (const rule of plan) {
    if (!rule.targets.some((target) => targetMatches(target, candidate))) continue;
    for (const operation of rule.operations) access[operation] = rule.effect === "allow";
  }
  return access;
}

/**
 * The same decision as `evaluateAccess`, for many paths. Literal and tree
 * targets become set lookups of the path and its ancestors, so a plan with
 * thousands of Git-ignored entries stays cheap per path.
 */
export function accessEvaluator(plan: AccessPlan): (candidate: string) => Access {
  const rules = plan.map((rule) => {
    const literals = new Set<string>();
    const subpaths = new Set<string>();
    const beneath = new Set<string>();
    const patterns: RegExp[] = [];
    for (const target of rule.targets) {
      if (target.kind === "literal") literals.add(target.path);
      else if (target.kind === "subpath") subpaths.add(target.path.length > 1 ? target.path.replace(/\/$/, "") : "/");
      else if (target.kind === "beneath") beneath.add(target.path.length > 1 ? target.path.replace(/\/$/, "") : "/");
      else patterns.push(regex(target.regex));
    }
    return { rule, literals, subpaths, beneath, patterns };
  });
  return (candidate) => {
    const ancestors: string[] = [];
    for (let current = path.dirname(candidate); ; current = path.dirname(current)) {
      ancestors.push(current);
      if (current === path.dirname(current)) break;
    }
    const access: Access = { read: true, write: true };
    for (const { rule, literals, subpaths, beneath, patterns } of rules) {
      const matches = literals.has(candidate) || subpaths.has(candidate) ||
        ancestors.some((ancestor) => subpaths.has(ancestor) || beneath.has(ancestor)) ||
        patterns.some((pattern) => pattern.test(candidate));
      if (!matches) continue;
      for (const operation of rule.operations) access[operation] = rule.effect === "allow";
    }
    return access;
  };
}

export function buildAccessPlan(options: {
  config: GuardConfig;
  home: string;
  group: string | null;
  gitignore: GitignoreRules;
  tamper: TamperTargets;
}): AccessPlan {
  const { config, home, group, gitignore, tamper } = options;
  const plan: AccessPlan = [];

  // Both sets deny changes to the entry. Backends can enforce the ancestor
  // denial separately, without an allow that would override other protections.
  function protectNodes(comment: string, nodes: Pick<TamperTargets, "literals" | "ancestorOnly">, other: Target[]) {
    const ancestors = new Set(nodes.ancestorOnly);
    const targets: Target[] = nodes.literals.filter((p) => !ancestors.has(p)).map((p) => ({ kind: "literal", path: p }));
    targets.push(...other);
    if (targets.length) plan.push({ comment, effect: "deny", operations: ["write"], targets });
    if (ancestors.size) {
      plan.push({
        effect: "deny",
        operations: ["write"],
        ancestorOnly: true,
        targets: [...ancestors].map((p) => ({ kind: "literal", path: p })),
      });
    }
  }

  // The gitignore layer denies reads only. Writing to ignored paths is normal
  // (caches, build output, logs) and blocking it would break ordinary tooling.
  //
  // Ignored directories deny everything below them rather than the directory
  // itself, so the directory inode stays readable and tree walkers such as
  // `find` do not error on the ignored directory itself. Its sub-directories
  // are re-allowed one by one in rule 3, because `readdir` is a read of the
  // directory and would otherwise match. Filenames are not the secret; their
  // contents are.
  const ignoreTargets: Target[] = [
    ...gitignore.subpaths.map((p): Target => ({ kind: "beneath", path: p })),
    ...gitignore.literals.map((p): Target => ({ kind: "literal", path: p })),
  ];
  if (ignoreTargets.length > 0) {
    plan.push({
      comment: "1. .gitignore — enumerated via git, reads only",
      effect: "deny",
      operations: ["read"],
      targets: ignoreTargets,
    });
  }

  if (gitignore.repoRoot && config.artifactAllowlist.length > 0) {
    const root = regexEscape(gitignore.repoRoot);
    plan.push({
      comment: "2. artefact allowlist — overrides collapsed ignored parents",
      effect: "allow",
      operations: ["read"],
      // The second form is the subtree, written so that a match on a directory
      // with a trailing slash shows it covers everything beneath it.
      targets: config.artifactAllowlist.flatMap((part): Target[] => part.includes("/") ? [
        { kind: "subpath", path: path.join(gitignore.repoRoot!, part) },
      ] : [
        { kind: "pattern", regex: `^${root}/(.*/)?${regexEscape(part)}$` },
        { kind: "pattern", regex: `^${root}/(.*/)?${regexEscape(part)}/` },
      ]),
    });
  }

  if (gitignore.directories.length > 0) {
    // Enumerating a directory reads the directory itself, so the deny above
    // also blocks `readdir` on every sub-directory of an ignored tree, which
    // makes tree walkers such as eslint fail with EPERM. Re-allowing the
    // directory paths restores enumeration; file contents keep matching the
    // deny, since a file path is never equal to one of these literals.
    plan.push({
      comment: "3. directories inside ignored trees stay enumerable",
      effect: "allow",
      operations: ["read"],
      targets: gitignore.directories.map((p) => ({ kind: "literal", path: p })),
    });
  }

  const secretPattern = (pattern: string): Target => ({ kind: "pattern", regex: pattern });
  if (config.secretPatterns.length > 0) {
    // Reapply secrets after the artefact allowlist, so node_modules/pkg/.env
    // remains unreadable even when Git collapsed an ignored parent directory.
    plan.push({
      comment: "4. secret patterns — matched against canonicalized paths",
      effect: "deny",
      operations: ["read", "write"],
      targets: config.secretPatterns.map(secretPattern),
    });
  }

  if (config.secretPatterns.includes(HELM_SECRET_FILENAME_PATTERN) && gitignore.helmSecretTemplates.length > 0) {
    plan.push({
      comment: "tracked Helm secret templates are editable source files",
      effect: "allow",
      operations: ["read", "write"],
      targets: gitignore.helmSecretTemplates.map((p) => ({ kind: "literal", path: p })),
    });
    // This exception only replaces the generic secret.yaml filename rule.
    const otherSecrets = config.secretPatterns.filter((pattern) => pattern !== HELM_SECRET_FILENAME_PATTERN);
    if (otherSecrets.length > 0) {
      plan.push({ effect: "deny", operations: ["read", "write"], targets: otherSecrets.map(secretPattern) });
    }
  }

  if (gitignore.trackedSources?.length && config.secretPatterns.includes(SECRET_DIRECTORY_PATTERN)) {
    const other = config.secretPatterns.filter((pattern) => pattern !== SECRET_DIRECTORY_PATTERN);
    const targets = gitignore.trackedSources.filter((file) => !other.some((pattern) => regex(pattern).test(file)));
    if (targets.length) plan.push({
      comment: "Explicit tracked source files under secrets directories",
      effect: "allow", operations: ["read"],
      targets: targets.map((file) => ({ kind: "literal", path: file })),
    });
  }

  // A rename is checked against the source path, so a file under a protected
  // name cannot be moved out. The directory carrying that name can, unless its
  // node and the ancestors the name leads through are held in place. Emitted
  // before the relaxation so a group may still rename its own directory.
  const nodes = protectedNodes(config, home);
  protectNodes("5. protected directory nodes and their ancestors cannot be renamed", nodes, nodes.regexes.map(secretPattern));

  const relaxation = group ? config.relaxationGroups[group] : undefined;
  if (relaxation?.allowPaths.length) {
    const targets = relaxation.allowPaths.map((p): Target => ({ kind: "subpath", path: realpath(path.join(home, p)) }));
    plan.push({
      comment: `6. relaxation for the "${group}" group`,
      effect: "allow",
      operations: relaxation.readOnly ? ["read"] : ["read", "write"],
      targets,
    });
  }

  if (config.secretExceptions.length > 0) {
    plan.push({
      comment: "7. exceptions — last matching rule wins",
      effect: "allow",
      operations: ["read", "write"],
      targets: config.secretExceptions.map(secretPattern),
    });
  }

  if (config.denyRoots.length > 0) {
    plan.push({
      comment: "8. never relaxed, never excepted",
      effect: "deny",
      operations: ["read", "write"],
      targets: config.denyRoots.map((p) => ({ kind: "subpath", path: realpath(p) })),
    });
  }

  if (config.exemptRoots.length > 0) {
    plan.push({
      comment: "9. fully exempt, overrides everything above",
      effect: "allow",
      operations: ["read", "write"],
      targets: config.exemptRoots.map((p) => ({ kind: "subpath", path: realpath(p) })),
    });
  }

  if (relaxation?.readOnly) {
    const targets = readOnlyTargets(home, relaxation.allowPaths);
    protectNodes("Read-only group paths remain protected even inside exceptions", targets,
      targets.subpaths.map((p) => ({ kind: "subpath", path: p })));
  }

  plan.push({
    comment: "10. generated guard profiles are never writable by commands",
    effect: "deny",
    operations: ["write"],
    targets: [{ kind: "subpath", path: realpath(cacheDirectory()) }],
  });

  // Last, after the exemptions: nothing in the policy may open these up. One
  // write here would disable the guard for every later command.
  protectNodes(
    "11. what OpenCode loads at its next start stays as the user left it",
    tamper,
    tamper.subpaths.map((p) => ({ kind: "subpath", path: p })),
  );

  return plan;
}
