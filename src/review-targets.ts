/** Resolve the host's external directories. A match identifies a target, not consent. */
import * as fs from "node:fs";
import * as path from "node:path";
import { isInside } from "./paths.ts";
import { Ineligible, within } from "./review-backends.ts";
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

function directory(value: unknown): string | undefined {
  if (typeof value !== "string" || !path.isAbsolute(value) || value.length > 1000 ||
      /[\x00-\x1f*?\[\]{}\\]/.test(value) || value.split(path.sep).includes("..")) return;
  try {
    const real = fs.realpathSync(value);
    if (real === path.parse(real).root || real !== path.resolve(value) || !fs.statSync(real).isDirectory()) return;
    return real;
  } catch { return; }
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

export async function relatedTargets(
  host: TargetHost, targets: string[], users: readonly string[], credentials: CredentialCheck, signal: AbortSignal,
): Promise<RelatedTarget[] | undefined> {
  if (!targets.length) return;
  const projectID = host.location?.project?.id;
  const worktree = host.worktree, reference = host.reference;
  const [worktrees, references] = await Promise.all([
    inventory(projectID && worktree ? () => worktree.list({ projectID }) : undefined, signal),
    inventory(reference ? async () => referenceList(await reference.list(), host.location) : undefined, signal),
  ]);
  const roots = referenceRoots(references);
  const result: RelatedTarget[] = [];
  for (const target of new Set(targets)) {
    const dir = directory(target);
    if (!dir || credentials.any(dir)) return;
    const [match, ...parents] = roots.filter(({ root }) => isInside(dir, root)).sort((a, b) => b.root.length - a.root.length);
    if (match) {
      const { name, description } = match;
      if (parents.some((parent) => parent.root === match.root || parent.description !== undefined && parent.description !== "") ||
          match.root === path.parse(match.root).root || typeof name !== "string" || !/^[\w.-]{1,80}$/.test(name) || credentials.any(name) ||
          (description !== undefined && (typeof description !== "string" || description.length > 500 || credentials.any(description)))) {
        throw new Ineligible("reference-incomplete");
      }
      result.push({ directory: dir, source: "reference", name, ...(description ? { description } : {}) });
    } else if (!worktrees) return;
    else if (worktrees.some((item) => {
      if (!item || typeof item !== "object" || !("directory" in item) || typeof item.directory !== "string" || !isInside(dir, item.directory)) return false;
      const root = directory(item.directory);
      return root && fs.existsSync(path.join(root, ".git"));
    })) result.push({ directory: dir, source: "worktree" });
    else {
      // Only match a literal checkout root. A shared parent or basename is ambiguous.
      const literal = new RegExp(`(?:^|[\\s\x60"'])${dir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/?(?=$|[\\s\x60"',;])`);
      if (!fs.existsSync(path.join(dir, ".git")) || !users.some((text) => literal.test(text))) return;
      result.push({ directory: dir, source: "user-path" });
    }
  }
  return result;
}
