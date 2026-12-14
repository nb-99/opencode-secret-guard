import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  findRepoRoot, HELM_SECRET_FILENAME_PATTERN, ignoreCache, isGitIgnored, isPossiblyGitIgnored,
  possibleIgnoreVerdicts, primeIgnoreCache, repoRootCache, SECRET_DIRECTORY_PATTERN, trackedHelmSecretTemplate, trackedSources,
} from "./gitignore.ts";
import { hasAliasLookup, hasUnknownLookup, inspectPath, inspectPaths, isExistingDirectory, isInside, realpath, type PathEvidence } from "./paths.ts";
import { matchPathPattern, mayBeInside } from "./path-pattern.ts";
import type { GuardConfig } from "./policy.ts";
import { cacheDirectory } from "./policy.ts";
import { HOMEBREW_CA_DIRECTORY, mayBeTamperProtected, tamperTargets } from "./tamper.ts";
import { validExemptRoots } from "./exemptions.ts";
import { repositoryPolicies, repositoryPolicyPath, validEntry } from "./repository-policy.ts";

export type FileOperation = "read" | "write";

const caBundleExceptions = new Map<string, string>([HOMEBREW_CA_DIRECTORY, "/private/etc/ssl"].map((dir) =>
  [`${dir}/cert.pem`, `^${dir}/cert\\.pem$`]));

/**
 * Resolves a path argument the way the tools do: `~` expands to the home
 * directory, and a relative path is relative to the tool's working directory,
 * not to this process's. OpenCode V2 expands `~` itself, so leaving it literal
 * here would classify `<cwd>/~/.ssh/id_rsa` and allow the real file.
 *
 * Without a working directory a relative path has no meaning, and guessing one
 * would classify a different file from the one the tool opens, so it throws.
 */
export function resolveTarget(value: string, baseDirectory: string | undefined): string {
  const expanded = value === "~" ? os.homedir() : value.startsWith("~/") ? path.join(os.homedir(), value.slice(2)) : value;
  if (baseDirectory === undefined) {
    if (!path.isAbsolute(expanded)) {
      throw new Error(`secret-guard: cannot resolve the relative path ${value} because OpenCode gave no project directory.`);
    }
    return path.resolve(expanded);
  }
  return path.resolve(baseDirectory, expanded);
}

/**
 * Mirrors the profile's rule ordering so the two layers agree:
 * guard-protected paths (writes) > exempt roots > deny roots > named tracked
 * sources (read only) and Helm templates (unless another pattern matches) > exceptions > secret
 * patterns > artefact allowlist > gitignore.
 */
export function classifyPath(
  target: string,
  config: GuardConfig,
  operation: FileOperation = "read",
): "allow" | "deny" {
  return fileChecks(config)(target, operation);
}

type Suggest = (key: "artifactAllowlist" | "trackedSourceFiles", relative: string, file: string) => void;

function startCall(config: GuardConfig) {
  // A previous call may have observed a different checkout or ignore rules.
  repoRootCache.clear();
  ignoreCache.clear();
  const policy = repositoryPolicies(config);
  const eligible = new Map<string, Set<string>>();
  function configuredSources(root: string, names: string[]) {
    let sources = eligible.get(root);
    if (!sources) {
      sources = new Set(trackedSources(config.tools.git, root, names));
      eligible.set(root, sources);
    }
    return sources;
  }
  return { policy, configuredSources };
}

/** One snapshot per repository, even for patches that name several paths. */
export function fileChecks(base: GuardConfig) {
  const call = startCall(base);
  const exemptions = validExemptRoots(base);
  return (target: string, operation: FileOperation, suggest?: Suggest) => {
    const inspected = inspectPath(path.resolve(target));
    return classifyEvidence(inspected, call, operation, exemptions, undefined, base.mode === "shell+files" ? suggest : undefined);
  };
}

function classifyEvidence(
  inspected: PathEvidence,
  call: ReturnType<typeof startCall>,
  operation: FileOperation,
  exemptRoots: readonly string[],
  aliasIgnore?: Map<string, boolean>,
  suggest?: Suggest,
): "allow" | "deny" {
  const canonical = inspected.canonical;
  const config = call.policy(canonical);
  const aliasLookup = hasAliasLookup(inspected);
  const possible = (patterns: string[]) => patterns.some((pattern) => matchPathPattern(pattern, inspected).mayMatch);
  const certain = (patterns: string[]) => patterns.some((pattern) => matchPathPattern(pattern, inspected).mustMatch);

  if (mayBeInside(inspected, realpath(cacheDirectory()))) return "deny";
  if (operation === "write") {
    const targets = tamperTargets({
      repoRoot: findRepoRoot(canonical),
      pathEnvironment: process.env.PATH,
      home: os.homedir(),
      writeProtectedRoots: config.writeProtectedRoots,
    });
    if (mayBeTamperProtected(inspected, targets)) return "deny";
  }
  // A root exemption names a real directory, not a folded text prefix. A missing
  // root cannot grant a capability whose lookup identity has not been established.
  if (exemptRoots.some((root) => isInside(canonical, root))) return "allow";
  if (config.denyRoots.some((root) => mayBeInside(inspected, realpath(root)))) return "deny";
  if (operation === "read" && (config.trackedSourceFiles?.length || suggest) && config.secretPatterns.includes(SECRET_DIRECTORY_PATTERN) &&
      certain([SECRET_DIRECTORY_PATTERN]) &&
      !possible(config.secretPatterns.filter((pattern) => pattern !== SECRET_DIRECTORY_PATTERN))) {
    const root = findRepoRoot(canonical);
    const relative = root && path.relative(root, canonical);
    if (root && relative && config.trackedSourceFiles?.includes(relative)) {
      if (call.configuredSources(root, config.trackedSourceFiles).has(canonical)) return "allow";
    } else if (root && relative && suggest && validEntry(relative, "trackedSourceFiles") &&
               trackedSources(config.tools.git, root, [relative]).includes(canonical)) {
      const file = repositoryPolicyPath(config.tools.git, root);
      if (file) suggest("trackedSourceFiles", relative, file);
    }
  }
  if (config.secretPatterns.includes(HELM_SECRET_FILENAME_PATTERN) &&
    certain([HELM_SECRET_FILENAME_PATTERN]) &&
    !possible(config.secretPatterns.filter((pattern) => pattern !== HELM_SECRET_FILENAME_PATTERN)) &&
    trackedHelmSecretTemplate(config.tools.git, canonical)) return "allow";
  if (certain(config.secretExceptions)) return "allow";
  // For these two public files, the resolved directory entry identifies the
  // bundle even when its policy regex cannot match every lookup spelling.
  const bundleException = caBundleExceptions.get(canonical);
  if (operation === "read" && bundleException && config.secretExceptions.includes(bundleException) &&
    !hasUnknownLookup(inspected) && fs.lstatSync(canonical, { throwIfNoEntry: false })?.isFile()) return "allow";
  if (possible(config.secretPatterns)) return "deny";
  // An ignored *directory* stays listable, matching the profile: enumeration
  // reveals names, and names are not the secret. Its files stay denied.
  const batchedIgnore = aliasIgnore?.get(canonical);
  const ignored = aliasLookup
    ? batchedIgnore !== false && !certainArtifactAllowance(inspected, config.artifactAllowlist) &&
      (batchedIgnore ?? isPossiblyGitIgnored(config.tools.git, canonical))
    : isGitIgnored(config.tools.git, canonical, config.artifactAllowlist);
  if (ignored) {
    if (isExistingDirectory(canonical)) return "allow";
    const root = suggest && findRepoRoot(canonical);
    if (root) {
      const relative = path.relative(root, canonical);
      // A bare name grants every occurrence, not just this root-level file.
      if (relative.includes("/") && validEntry(relative, "artifactAllowlist") &&
          (!aliasLookup || certainArtifactAllowance(inspected, [relative]))) {
        const file = repositoryPolicyPath(config.tools.git, root);
        if (file) suggest?.("artifactAllowlist", relative, file);
      }
    }
    return "deny";
  }
  return "allow";
}

/** Artifact names only override Git ignore rules, never secret or root denials. */
function certainArtifactAllowance(inspected: PathEvidence, names: string[]): boolean {
  const root = findRepoRoot(inspected.canonical);
  if (!root) return false;
  const relative = path.relative(root, inspected.canonical);
  if (!relative || relative === ".." || relative.startsWith("../")) return false;
  const offset = inspected.canonical.length - relative.length;
  const target = {
    canonical: "/" + relative,
    insensitive: [false, ...inspected.insensitive.slice(offset)],
    knownPrefixLength: Math.max(0, inspected.knownPrefixLength - offset + 1),
  };
  return names.some((name) => {
    const literal = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const prefix = name.includes("/") ? "^/" : "/";
    return matchPathPattern(`${prefix}${literal}/`, target).mustMatch || matchPathPattern(`${prefix}${literal}$`, target).mustMatch;
  });
}

/**
 * Classifies many paths at once. The verdicts are exactly those of calling
 * `classifyPath` on each path; filesystem metadata and Git subprocesses are batched.
 * A path that is classifiable but outside every rule keeps the layer's default,
 * allow. A path whose classification *fails* is denied, as the before-call check
 * refuses the same call: an error must not turn a result into a disclosure.
 */
export function classifyPaths(
  targets: string[],
  config: GuardConfig,
): Map<string, "allow" | "deny"> {
  const evidence = inspectPaths(targets.map((target) => path.resolve(target)));
  const call = startCall(config);

  const valid = evidence.filter((target): target is PathEvidence => target !== null);
  let aliasIgnore: Map<string, boolean> | undefined;
  let exemptions: string[];
  try {
    exemptions = validExemptRoots(config);
  } catch {
    return new Map(targets.map((target) => [target, "deny"]));
  }
  try {
    primeIgnoreCache(config.tools.git, valid.filter((target) => !hasAliasLookup(target))
      .map((target) => target.canonical), config.artifactAllowlist);
    aliasIgnore = possibleIgnoreVerdicts(config.tools.git, valid.filter(hasAliasLookup)
      .map((target) => target.canonical));
  } catch {
    // Fall through: classifyPath asks git per path.
  }

  const verdicts = new Map<string, "allow" | "deny">();
  targets.forEach((target, index) => {
    try {
      const inspected = evidence[index];
      if (!inspected) throw new Error("Path normalization failed");
      verdicts.set(target, classifyEvidence(inspected, call, "read", exemptions, aliasIgnore));
    } catch {
      verdicts.set(target, "deny");
    }
  });
  return verdicts;
}
