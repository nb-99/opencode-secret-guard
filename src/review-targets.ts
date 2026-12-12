/** Resolve the host's external directories. A match identifies a target, not consent. */
import * as fs from "node:fs";
import * as path from "node:path";
import { isInside } from "./paths.ts";
import { within } from "./review-backends.ts";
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

/** The lists are local inventories, not instructions to discover or fetch repositories. */
async function inventory(load: () => Promise<unknown> | undefined, signal: AbortSignal) {
  try {
    const result = await within(Promise.resolve(load()), signal);
    return Array.isArray(result) ? result.slice(0, 256) as unknown[] : [];
  } catch (error) {
    if (signal.aborted) throw error;
    return [];
  }
}

export async function relatedTargets(
  host: TargetHost, targets: string[], users: readonly string[], credentials: CredentialCheck, signal: AbortSignal,
): Promise<RelatedTarget[] | undefined> {
  if (!targets.length) return;
  const projectID = host.location?.project?.id;
  const [worktrees, references] = await Promise.all([
    inventory(() => projectID ? host.worktree?.list({ projectID }) : undefined, signal),
    inventory(() => host.reference?.list(), signal),
  ]);
  const result: RelatedTarget[] = [];
  for (const target of new Set(targets)) {
    const dir = directory(target);
    if (!dir || credentials.any(dir)) return;
    // Prefer the narrowest configured reference. Preserve restrictions in its description.
    let match: RelatedTarget | undefined;
    let length = 0;
    for (const ref of references) {
      if (!ref || typeof ref !== "object" || !("path" in ref) || typeof ref.path !== "string" || !isInside(dir, ref.path)) continue;
      const root = directory(ref.path);
      if (!root || !("name" in ref) || typeof ref.name !== "string" || !/^[\w.-]{1,80}$/.test(ref.name) || credentials.any(ref.name)) return;
      const description = "description" in ref ? ref.description : undefined;
      if (description !== undefined && (typeof description !== "string" || description.length > 500 || credentials.any(description))) return;
      if (root.length === length) return;
      if (root.length < length) continue;
      length = root.length;
      match = { directory: dir, source: "reference", name: ref.name, ...(description ? { description } : {}) };
    }
    if (match) result.push(match);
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
