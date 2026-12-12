import { execFile } from "node:child_process";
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
  /** Whether the named remote and branch equal the upstream; undefined when either is unknown. */
  readonly destination_matches_upstream?: boolean;
}

const WORD = /^[A-Za-z0-9_./:@+^~=%,-]+$/;
const FORCE = new Set(["-f", "--force", "--force-with-lease", "--force-if-includes"]);
const DELETE = new Set(["-d", "--delete"]);
const NEUTRAL = new Set(["-u", "--set-upstream", "-q", "--quiet", "-v", "--verbose", "--no-verify", "--atomic", "--porcelain"]);
const TIMEOUT_MS = 2_000;

interface Parsed {
  cwd?: string;
  force: boolean;
  delete: boolean;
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
  if (rest[0] !== "push") return undefined;
  const parsed: Parsed = { cwd, force: false, delete: false };
  const positional: string[] = [];
  for (const word of rest.slice(1)) {
    const option = word.split("=", 1)[0]!;
    if (word.startsWith("-")) {
      if (FORCE.has(option) && (word === option || option.startsWith("--force-with-lease"))) parsed.force = true;
      else if (DELETE.has(word)) parsed.delete = true;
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
    GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", GIT_NO_REPLACE_OBJECTS: "1", GIT_NO_LAZY_FETCH: "1", LC_ALL: "C",
  };
  return new Promise((done) => {
    execFile(git, ["-c", "core.fsmonitor=false", "--no-pager", ...args], { cwd, env, signal, timeout: TIMEOUT_MS, maxBuffer: 64 * 1024 },
      (error, stdout) => done(error ? undefined : stdout));
  });
}

const branch = (ref: string) => ref.replace(/^refs\/heads\//, "");

export async function gitEvidence(input: { command: string; cwd: string; git: string; signal: AbortSignal; credentials: CredentialCheck }): Promise<GitEvidence | undefined> {
  const parsed = parse(input.command);
  if (!parsed || input.signal.aborted) return undefined;
  const cwd = parsed.cwd ? resolve(input.cwd, parsed.cwd) : input.cwd;
  const clean = (value: string | undefined) => {
    const text = value?.trim();
    return text && text.length <= 256 && !/[\s\x00-\x1f]/.test(text) && !input.credentials.any(text) ? text : undefined;
  };
  const [head, upstreamRef, remotes] = await Promise.all([
    run(input.git, cwd, ["symbolic-ref", "-q", "--short", "HEAD"], input.signal),
    run(input.git, cwd, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"], input.signal),
    run(input.git, cwd, ["remote"], input.signal),
  ]);
  if (remotes === undefined) return undefined;
  const current = clean(head);
  const upstream = clean(upstreamRef);
  const remote = parsed.remote && remotes.split("\n").includes(parsed.remote) ? clean(parsed.remote) : undefined;
  if (parsed.remote && !remote) return undefined;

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

  return {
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
    destination_matches_upstream: remote && target && upstream ? upstream === `${remote}/${target}` : undefined,
  };
}
