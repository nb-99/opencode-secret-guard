import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import type { CredentialCheck } from "./review-evidence.ts";

/** Descriptive facts about a requested `git push`. Unknown facts stay undefined. */
export interface GitEvidence {
  readonly kind: "git_push";
  readonly current_branch?: string;
  /** The remote's default branch, from the local `refs/remotes/<remote>/HEAD`. */
  readonly default_branch?: string;
  /** The remote the command names. A bare push leaves it undefined. */
  readonly remote?: string;
  /** The current branch's upstream, as `<remote>/<branch>`. */
  readonly upstream?: string;
  /** Ref names, not proof that an unqualified ref names a branch rather than a tag. */
  readonly requested_source?: string;
  readonly source_is_current?: boolean;
  readonly requested_target?: string;
  readonly force: boolean;
  readonly delete: boolean;
  readonly skip_hooks?: true;
  /** Whether the named remote and branch equal the upstream; undefined when either is unknown. */
  readonly destination_matches_upstream?: boolean;
}

const WORD = /^[A-Za-z0-9_./:@+^~=%,-]+$/;
const FORCE = new Set(["-f", "--force", "--force-with-lease", "--force-if-includes"]);
const DELETE = new Set(["-d", "--delete"]);
const NEUTRAL = new Set(["-u", "--set-upstream", "-q", "--quiet", "-v", "--verbose", "--atomic", "--porcelain"]);
const TIMEOUT_MS = 2_000;

interface Parsed {
  cwd?: string;
  force: boolean;
  delete: boolean;
  skipHooks?: true;
  remote?: string;
  refspec?: string;
}

/** One plain push, optionally from a directory named by `cd` or `git -C`. */
function parse(command: string): Parsed | undefined {
  if (/[^\S \t]/.test(command)) return undefined;
  const words = command.trim().split(/\s+/);
  if (!words.every((word) => WORD.test(word) || word === "&&")) return undefined;
  let rest = words;
  let cwd: string | undefined;
  if (rest[0] === "cd") {
    if (rest.length < 3 || rest[2] !== "&&" || /^[-~+]/.test(rest[1]!)) return undefined;
    cwd = rest[1];
    rest = rest.slice(3);
  }
  if (rest.includes("&&")) return undefined;
  if (rest[0] === "rtk") rest = rest.slice(1);
  if (rest[0] !== "git") return undefined;
  rest = rest.slice(1);
  if (rest[0] === "-C") {
    if (cwd || !rest[1] || /^[-~+]/.test(rest[1])) return undefined;
    cwd = rest[1];
    rest = rest.slice(2);
  }
  // Lexical normalization can select a different checkout from Git after a symlink.
  if (rest[0] !== "push" || cwd?.split("/").includes("..")) return undefined;
  const parsed: Parsed = { cwd, force: false, delete: false };
  const positional: string[] = [];
  for (const word of rest.slice(1)) {
    const option = word.split("=", 1)[0]!;
    if (word.startsWith("-")) {
      if (FORCE.has(option) && (word === option || option.startsWith("--force-with-lease"))) parsed.force = true;
      else if (DELETE.has(word)) parsed.delete = true;
      else if (word === "--no-verify") parsed.skipHooks = true;
      else if (!NEUTRAL.has(word)) return undefined;
    } else positional.push(word);
  }
  if (positional.length > 2) return undefined;
  [parsed.remote, parsed.refspec] = positional;
  if (parsed.remote?.includes(":") || parsed.remote?.includes("/")) return undefined;
  return parsed;
}

function run(git: string, cwd: string, args: string[], signal: AbortSignal): Promise<string | undefined> {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "",
    XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME,
    GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", GIT_NO_REPLACE_OBJECTS: "1", GIT_NO_LAZY_FETCH: "1", LC_ALL: "C",
  };
  return new Promise((done) => {
    execFile(git, ["-c", "core.fsmonitor=false", "--no-pager", ...args], { cwd, env, signal, timeout: TIMEOUT_MS, maxBuffer: 64 * 1024 },
      (error, stdout) => done(error ? undefined : stdout));
  });
}

/** Inherited variables that make the shell's push read another repository or configuration than the probes. */
const SAFE_GIT_ENV = new Set(["GIT_TERMINAL_PROMPT", "GIT_PAGER", "GIT_EDITOR", "GIT_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT"]);
const overridden = (env: NodeJS.ProcessEnv) => Object.keys(env).some((key) => key.startsWith("GIT_") && !SAFE_GIT_ENV.has(key));

/** Limit config output to the command's remote or, for a bare push, its possible destinations. */
function pushConfig(remote: string | undefined, current: string | undefined): string {
  const literal = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // The injected core.fsmonitor ensures even an empty repo has a match on a successful read.
  const keys = ["core\\.fsmonitor", "push\\.(default|followtags|recursesubmodules)", "submodule\\.recurse"];
  if (remote) keys.push(`remote\\.${literal(remote)}\\.(push|mirror)`);
  else {
    keys.push("remote\\..*\\.(push|mirror|url|pushurl)", "url\\..*\\.(insteadof|pushinsteadof)", "remote\\.pushdefault");
    if (current) keys.push(`branch\\.${literal(current)}\\.(remote|pushremote|merge)`);
  }
  return `^(${keys.join("|")})$`;
}
const FALSE = new Set(["false", "no", "off", "0"]);

const fingerprints = new WeakMap<GitEvidence, string>();

/** A private digest of the push destination configuration, for rechecks. Never put it in requests or logs. */
export function gitDestinationFingerprint(evidence: GitEvidence): string | undefined {
  return fingerprints.get(evidence);
}

const branch = (ref: string) => ref.replace(/^refs\/heads\//, "");

export async function gitEvidence(input: {
  command: string; cwd: string; git: string; signal: AbortSignal; credentials: CredentialCheck;
  /** The environment the shell command inherits; defaults to this process's. */
  env?: NodeJS.ProcessEnv;
}): Promise<GitEvidence | undefined> {
  const parsed = parse(input.command);
  if (!parsed || input.signal.aborted || overridden(input.env ?? process.env)) return undefined;
  const cwd = parsed.cwd ? resolve(input.cwd, parsed.cwd) : input.cwd;
  const clean = (value: string | undefined) => {
    const text = value?.trim();
    return text && text.length <= 256 && !/[\s\x00-\x1f]/.test(text) && !input.credentials.any(text) ? text : undefined;
  };
  const remote = clean(parsed.remote);
  if (parsed.remote && !remote) return undefined;
  const head = run(input.git, cwd, ["symbolic-ref", "-q", "--short", "HEAD"], input.signal).then(clean);
  const configFor = (current?: string) => run(input.git, cwd, ["config", "-z", "--get-regexp", pushConfig(remote, current)], input.signal);
  const [current, upstreamRef, destinations, config] = await Promise.all([
    head,
    run(input.git, cwd, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"], input.signal),
    run(input.git, cwd, remote ? ["remote", "get-url", "--push", "--all", remote] : ["remote"], input.signal),
    remote ? configFor() : head.then(configFor),
  ]);
  if (destinations === undefined || !config || (parsed.remote && !destinations.trim())) return undefined;
  let recurse: string | undefined;
  let pushRecurse: string | undefined;
  for (const entry of config.split("\0")) {
    if (!entry) continue;
    const newline = entry.indexOf("\n");
    const key = newline < 0 ? entry : entry.slice(0, newline);
    const value = newline < 0 ? "true" : entry.slice(newline + 1).trim().toLowerCase();
    if (key === "submodule.recurse") recurse = value;
    if (key === "push.recursesubmodules") pushRecurse = value;
    if (key === "push.followtags" && !FALSE.has(value)) return undefined;
    if (/^remote\..*\.push$/.test(key) || (/^remote\..*\.mirror$/.test(key) && !FALSE.has(value))) return undefined;
  }
  if (pushRecurse !== "check" && !FALSE.has(pushRecurse ?? recurse ?? "no")) return undefined;
  const upstream = clean(upstreamRef);

  let source: string | undefined;
  let target: string | undefined;
  if (parsed.refspec) {
    let spec = parsed.refspec;
    if (spec.startsWith("+")) {
      parsed.force = true;
      spec = spec.slice(1);
    }
    const parts = spec.split(":");
    if (parts.length > 2 || spec === ":" || !parts.at(-1)) return undefined;
    if (parts.length === 2 && parts[0] === "") parsed.delete = true;
    if (!parsed.delete) source = clean(branch(parts[0]!));
    const dst = parts.length === 2 ? parts[1]! : parts[0]!;
    if (dst.startsWith("refs/") && !dst.startsWith("refs/heads/")) return undefined;
    target = clean(dst === "HEAD" && parts.length === 1 ? current : branch(dst));
  }

  let defaultBranch: string | undefined;
  const defaultRemote = remote ?? upstream?.split("/", 1)[0];
  if (defaultRemote && /^[\w.-]+$/.test(defaultRemote)) {
    const prefix = `refs/remotes/${defaultRemote}/`;
    const ref = clean(await run(input.git, cwd, ["symbolic-ref", "-q", `${prefix}HEAD`], input.signal));
    if (ref?.startsWith(prefix)) defaultBranch = clean(ref.slice(prefix.length));
  }

  const evidence: GitEvidence = {
    kind: "git_push",
    current_branch: current,
    default_branch: defaultBranch,
    remote,
    upstream,
    requested_source: source,
    source_is_current: source && current ? source === "HEAD" || source === current : undefined,
    requested_target: target,
    force: parsed.force,
    delete: parsed.delete,
    ...(parsed.skipHooks ? { skip_hooks: true as const } : {}),
    destination_matches_upstream: remote && target && upstream ? upstream === `${remote}/${target}` : undefined,
  };
  // Bare pushes name no remote. Preserve case and precedence of the settings that select it.
  fingerprints.set(evidence, createHash("sha256").update(destinations).update("\0").update(config).digest("hex"));
  return evidence;
}
