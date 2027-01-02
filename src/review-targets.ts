/** Resolve the host's external directories. A match identifies a target, not consent. */
import * as fs from "node:fs";
import * as path from "node:path";
import { isInside } from "./paths.ts";
import { Ineligible, within } from "./review-judge.ts";
import type { CredentialCheck } from "./review-evidence.ts";

export interface TargetHost {
  readonly location?: { readonly directory: string; readonly workspaceID?: string; readonly project?: { readonly id: string } };
  readonly reference?: { list(): Promise<unknown> };
  readonly worktree?: { list(input: { projectID: string }): Promise<unknown> };
}

export type RelatedTarget = {
  directory: string;
  source: "worktree" | "reference" | "user-path";
  name?: string;
  description?: string;
};

export type RelatedTargetsResult = {
  targets: RelatedTarget[];
  allRelated: boolean;
};

function directory(value: unknown): string | undefined {
  if (typeof value !== "string" || !path.isAbsolute(value) || value.length > 1000 ||
      /[\x00-\x1f*?\[\]{}\\]/.test(value) || value.split(path.sep).includes("..")) return;
  try {
    const real = fs.realpathSync(value);
    if (real === path.parse(real).root || real !== path.resolve(value) || !fs.statSync(real).isDirectory()) return;
    return real;
  } catch { return; }
}

/** Resolve symlinks and missing leaf segments so reference checks cannot be bypassed. */
function resolveForReference(value: string, base: string | undefined): string | undefined {
  if (typeof value !== "string" || value.length > 1000 || /[\x00-\x1f*?\[\]{}\\]/.test(value)) return;
  const candidate = path.isAbsolute(value) ? path.resolve(value) : base ? path.resolve(base, value) : undefined;
  if (!candidate) return;
  let current = candidate;
  const tail: string[] = [];
  while (true) {
    try {
      const real = fs.realpathSync(current);
      return tail.length ? path.join(real, ...tail.reverse()) : real;
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) return;
      const parent = path.dirname(current);
      if (parent === current) return;
      tail.push(path.basename(current));
      current = parent;
    }
  }
}

const LIMIT = 256;

/**
 * The lists are local inventories, not instructions to discover or fetch repositories.
 * An absent API is an empty inventory. A failed, malformed, or oversized one is unknown.
 */
async function inventory(load: (() => Promise<unknown>) | undefined, signal: AbortSignal) {
  if (!load) return [];
  try {
    const result = await within(Promise.resolve(load()), signal);
    return Array.isArray(result) && result.length <= LIMIT ? result as unknown[] : undefined;
  } catch (error) {
    if (signal.aborted) throw error;
    return;
  }
}

/** OpenCode 2.5.1 wraps reference.list in a Location response, unlike worktree.list. */
function referenceList(result: unknown, location: TargetHost["location"]) {
  if (Array.isArray(result)) return result;
  if (!location || !result || typeof result !== "object" || !("location" in result) || !("data" in result)) return;
  const scope = result.location;
  if (!scope || typeof scope !== "object" || !("directory" in scope) || scope.directory !== location.directory ||
      ("workspaceID" in scope ? scope.workspaceID : undefined) !== location.workspaceID) return;
  return result.data;
}

/** Every reference can impose a restriction, even when a worktree would also match. */
function referenceRoots(references: unknown[] | undefined) {
  if (!references) throw new Ineligible("reference-incomplete");
  return references.flatMap((ref) => {
    if (!ref || typeof ref !== "object" || !("path" in ref) || typeof ref.path !== "string" ||
        !path.isAbsolute(ref.path) || ref.path.split(path.sep).includes("..")) throw new Ineligible("reference-incomplete");
    try {
      const root = fs.realpathSync(ref.path);
      return [{ root, name: "name" in ref ? ref.name : undefined, description: "description" in ref ? ref.description : undefined }];
    } catch (error) {
      // OpenCode lists the cache path of a remote reference before cloning it.
      if (error instanceof Error && "code" in error && error.code === "ENOENT") return [];
      throw new Ineligible("reference-incomplete");
    }
  });
}

export async function targetInventory(host: TargetHost, signal: AbortSignal) {
  const projectID = host.location?.project?.id;
  const worktree = host.worktree, reference = host.reference;
  const [worktrees, references] = await Promise.all([
    inventory(projectID && worktree ? () => worktree.list({ projectID }) : undefined, signal),
    inventory(reference ? async () => referenceList(await reference.list(), host.location) : undefined, signal),
  ]);
  return { worktrees, references };
}

type TargetInventory = Awaited<ReturnType<typeof targetInventory>>;

/** Track individual matches even when a second target prevents an all-related result. */
export type TargetMatches = Map<string, RelatedTarget["source"]>;

export function targetDiagnostics(input: {
  cwd: string | undefined; externalCwd: boolean; dotdotCwd: boolean; directories: string[]; targets: string[];
  unknownResources: boolean; matches: TargetMatches; allRelated: boolean;
  scratch: "disabled" | "unavailable" | "excluded" | "available";
  inventory?: TargetInventory; hasWorktreeAPI: boolean;
}) {
  const { cwd, externalCwd, directories, targets, matches, unknownResources, inventory } = input;
  const remaining = new Set(targets);
  const kind = (dir: string) => {
    if (input.dotdotCwd && dir === cwd) return "unresolved";
    return remaining.has(dir) ? matches.get(dir) ?? "unresolved" : "scratch";
  };
  const kinds = new Set<string>(directories.map(kind));
  if (unknownResources) kinds.add("unknown");
  if (!kinds.size) kinds.add("project");
  return {
    ...(cwd !== undefined ? { cwdKind: externalCwd ? kind(cwd) : "project" } : {}),
    ...(input.dotdotCwd ? { cwdUsesParent: true } : {}),
    targetKinds: [...kinds].sort(),
    externalTargetCount: unknownResources ? null : remaining.size,
    outsideUnresolved: (unknownResources || remaining.size > 0) && !input.allRelated,
    scratchResolution: kinds.has("scratch") ? "matched" : input.scratch,
    worktreeInventory: !inventory ? "unchecked" : !input.hasWorktreeAPI ? "unavailable" : inventory.worktrees ? "ok" : "failed",
  };
}

/** Only match a literal checkout root. A shared parent or basename is ambiguous. */
function namedCheckout(dir: string, users: readonly string[]): boolean {
  const literal = new RegExp(`(?:^|[\\s\x60"'])${dir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?!\\/\\.\\.)\\/?(?=[.:;,)!?]*(?:$|[\\s\x60"']))`);
  return fs.existsSync(path.join(dir, ".git")) && users.some((text) => literal.test(text));
}

/** Check the inventory before removing scratch paths from the external targets. */
export function scratchAvailable(
  root: string, project: string, targets: string[], users: readonly string[], { worktrees, references }: TargetInventory,
): boolean {
  if (!worktrees || !references) return false;
  try {
    if (isInside(fs.realpathSync(project), root)) return false;
    if (referenceRoots(references).some((ref) => isInside(ref.root, root))) return false;
    for (const item of worktrees) {
      if (!item || typeof item !== "object" || !("directory" in item) || typeof item.directory !== "string") return false;
      const dir = resolveForReference(item.directory, undefined);
      if (!dir || isInside(dir, root)) return false;
    }
    // A user-named checkout need not appear in either host inventory.
    return !targets.some((target) => {
      const dir = directory(target);
      return dir && isInside(dir, root) && namedCheckout(dir, users);
    });
  } catch { return false; }
}

export async function relatedTargets(
  host: TargetHost, targets: string[], users: readonly string[], credentials: CredentialCheck, signal: AbortSignal,
  known?: TargetInventory, matches?: TargetMatches,
): Promise<RelatedTargetsResult | undefined> {
  if (!targets.length) return;
  const { worktrees, references } = known ?? await targetInventory(host, signal);
  const roots = referenceRoots(references);
  const result: RelatedTarget[] = [];
  const matchedReferences: RelatedTarget[] = [];
  const seen = new Map<string, RelatedTarget["source"]>();
  const seenReferences = new Set<string>();
  let allRelated = true;

  for (const target of new Set(targets)) {
    const dir = directory(target);
    const resolved = dir ?? resolveForReference(target, host.location?.directory);
    if (!resolved) {
      if (roots.length > 0) throw new Ineligible("reference-incomplete");
      allRelated = false;
      continue;
    }
    const [match, ...parents] = roots.filter(({ root }) => isInside(resolved, root)).sort((a, b) => b.root.length - a.root.length);
    if (match) {
      const { name, description } = match;
      if (parents.some((parent) => parent.root === match.root || parent.description !== undefined && parent.description !== "") ||
          match.root === path.parse(match.root).root || typeof name !== "string" || !/^[\w.-]{1,80}$/.test(name) || credentials.any(name) ||
          credentials.any(resolved) ||
          (description !== undefined && (typeof description !== "string" || description.length > 500 || credentials.any(description)))) {
        throw new Ineligible("reference-incomplete");
      }
      const item: RelatedTarget = { directory: resolved, source: "reference", name, ...(description ? { description } : {}) };
      if (!seenReferences.has(resolved)) {
        seenReferences.add(resolved);
        matchedReferences.push(item);
      }
      if (!dir) {
        allRelated = false;
        continue;
      }
      matches?.set(target, "reference");
      if (!seen.has(dir)) {
        seen.set(dir, "reference");
        result.push(item);
      }
      continue;
    }
    if (!dir || credentials.any(dir)) {
      allRelated = false;
      continue;
    }
    const previous = seen.get(dir);
    if (previous) {
      matches?.set(target, previous);
      continue;
    }
    if (!worktrees) {
      allRelated = false;
      continue;
    }
    if (worktrees.some((item) => {
      if (!item || typeof item !== "object" || !("directory" in item) || typeof item.directory !== "string" || !isInside(dir, item.directory)) return false;
      const root = directory(item.directory);
      return root && fs.existsSync(path.join(root, ".git"));
    })) {
      seen.set(dir, "worktree");
      matches?.set(target, "worktree");
      result.push({ directory: dir, source: "worktree" });
      continue;
    }
    if (!namedCheckout(dir, users)) {
      allRelated = false;
      continue;
    }
    seen.set(dir, "user-path");
    matches?.set(target, "user-path");
    result.push({ directory: dir, source: "user-path" });
  }
  if (allRelated) return result.length ? { targets: result, allRelated: true } : undefined;
  return matchedReferences.length ? { targets: matchedReferences, allRelated: false } : undefined;
}
