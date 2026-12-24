/**
 * Runtime-aware system guidance injected into OpenCode sessions via
 * `ctx.session.hook("context")`, so the agent only sees rules that match the
 * active guard mode, kernel sandbox backend, relaxation groups, and cleanup
 * configuration.
 */
import type { GuardConfig } from "./policy.ts";
import type { SandboxBackend } from "./sandbox.ts";

export interface AgentGuidanceInput {
  readonly config: GuardConfig;
  readonly backend: Pick<SandboxBackend, "name" | "blocksSetuid"> | null;
  readonly cleanupRegistered: boolean;
  /** WSL Windows drive mount points hidden by bubblewrap, e.g. `["/mnt/c"]`. */
  readonly wslDrives?: readonly string[];
}

const POLICY_EDIT_GUIDANCE =
  "When the guard blocks a build, audit, or Git hook, verify the path and its purpose. " +
  "If the `secret-guard` CLI is installed, run `secret-guard policy-path` in that worktree. " +
  "For ignored non-secret output, suggest the narrowest worktree-relative `artifactAllowlist` entry. " +
  "For non-secret source under `secrets/`, verify it is a tracked, non-ignored regular file before " +
  "suggesting its exact path in `trackedSourceFiles` (read only). Give the user the policy path, " +
  "the reason, and the JSON to merge. Ask them to run `secret-guard policy-edit` there in their own " +
  "terminal, and retry after they save. Never edit the policy or suggest exceptions for credentials " +
  "or other secret patterns.";

const SECRET_PRINTING_GUIDANCE =
  "Invocations whose output is a credential are refused outright: `gh auth token`, `aws eks get-token`, " +
  "`kubectl config view --raw`, `kubectl get secret -o yaml|json|jsonpath=...`, `security find-generic-password`, " +
  "`op read`, `sops -d`, `terraform show -json`, and the like, also behind `sudo`, `env`, `xargs`, `sh -c`, or `eval`. " +
  "Use the credential through the tool that needs it. Formats that carry no values are fine: " +
  "`kubectl get secrets`, `-o name`, `-o wide`.";

const SHELL_GROUPS_GUIDANCE =
  "Shell commands run under a sandbox profile: a credential directory (`~/.kube`, `~/.ssh`, `~/.aws`, etc.) " +
  "is readable only when every command segment belongs to one credential group or is an inert filter. " +
  "Inert: `cd`, `echo`, `true`, and friends without a redirection and without expanding a variable the group keeps " +
  "(`echo $HOME && git status` keeps its group; `aws --version && echo $AWS_SECRET_ACCESS_KEY` does not); " +
  "`cat`, `head`, `tail`, `sort`, `cut`, `wc`, and similar with only numbers, flags, and one-character delimiters; " +
  "`rg`, `grep`, `jq`, and `awk` only as direct pipe consumers without file operands, recursive mode, or a program " +
  "that opens a file. Everything else forces the strict profile: `sed`, `tee`, `xargs`, `sudo`, `fzf`, a second " +
  "group's binary, a leading `VAR=value`, command or process substitution, subshells, any `$` that is not a plain " +
  "`$NAME`, and heredocs with an unquoted delimiter whose body contains `$` or a backtick (a `<<'EOF'` heredoc " +
  "keeps its group).";

const SIGNED_GIT_GUIDANCE =
  "Signed Git commits, tags, and merges read `~/.gnupg`, so they need Git's group. Run them as a call of their own, " +
  "and write the message file in an earlier call. `gpg: signing failed: No secret key` can mean the call lost its " +
  "group rather than that the key is missing; check the wrapper's failure note before assuming a missing key. " +
  "A call whose last segment succeeds exits with 0, so the wrapper prints no note for an earlier failure.";

function failureHintGuidance(blocksSetuid: boolean): string {
  const setuid = blocksSetuid
    ? "a setuid binary that cannot run under the sandbox at all (`ps`, `sudo`, `top` — use `pgrep -fl` and `lsof -i` instead), "
    : "";
  const exception = blocksSetuid ? "Except for the setuid line, it" : "It";
  return (
    `When a command fails, the wrapper may print one line naming the rule it hit: ${setuid}` +
    "the segment that cost the group, the protected path a write was denied on, an install that targets a `PATH` " +
    `directory, or a scrubbed variable the command asked for. ${exception} is a conditional note rather than a ` +
    "diagnosis — the wrapper sees the exit status, not the failure. Act on that line instead of retrying the same shape."
  );
}

const TAMPER_AND_SCRUB_GUIDANCE =
  "Writes to what OpenCode runs at its next start are denied: its config, plugin, and tool directories, the policy, " +
  "the npm plugin cache, `~/.zshenv`, and every user-writable `PATH` directory outside the repository — each at the " +
  "path named and at the path it resolves to, so replacing a Home Manager symlink is denied too. Prompts, skills, " +
  "commands, and `~/.zshrc` stay editable. Package installs that target user `PATH` directories (such as `brew install` " +
  "or `npm i -g`) must run outside the guarded shell. Secret-scrubbing removes `*_TOKEN`, `*_SECRET*`, `*_API_KEY`, " +
  "and similar variables from every command; a group keeps only what its binaries need.";

function cleanupGuidance(cleanupRoot: string): string {
  return (
    `Write disposable command output to \`${cleanupRoot}\` in one shell call, then process it in a second call. ` +
    `Keep temporary files created by an agent or subagent in a task-specific subdirectory under \`${cleanupRoot}\`. ` +
    `Always remove temporary files and directories under \`${cleanupRoot}\` with the \`cleanup_temp\` tool ` +
    `(in Code Mode, \`tools.cleanup_temp({ paths: ["my-task"] })\`) instead of shell \`rm\` or \`rm -rf\`, ` +
    `passing \`paths\` relative to \`${cleanupRoot}\`. ` +
    "Recursive force deletes (`rm -rf`) ask for confirmation. A refused delete is not permission to retry through another tool."
  );
}

function bubblewrapSection(config: GuardConfig, wslDrives: readonly string[]): string {
  const bullets: string[] = [
    "- A secret file reads as empty with exit status 0. A Git-ignored directory is read-only and lists only a " +
      "`.secret-guard-hidden` file that explains why. Do not conclude from an empty listing that a directory is empty.",
  ];

  if (wslDrives.length > 0) {
    const sample = wslDrives.slice(0, 3).map((drive) => `\`${drive}\``).join(", ");
    bullets.push(
      `- The Windows drives (${sample}) are hidden. Commands cannot read or write Windows files or start Windows ` +
        "programs such as `explorer.exe`, `clip.exe`, or `code`. Ask the user to run those.",
    );
  }

  bullets.push(
    "- `sudo` fails, and `ps` and `pgrep` see only the command's own processes. Ask the user for host process information.",
  );

  const socketBinaries = new Set(
    Object.values(config.relaxationGroups)
      .filter((group) => Boolean(group) && group.allowSockets.length > 0)
      .flatMap((group) => group.binaries),
  );
  const socketGroups = ["rex", "docker"].filter((binary) => socketBinaries.has(binary));
  if (socketGroups.length > 0) {
    const names = socketGroups.map((name) => `\`${name}\``).join(" and ");
    const errors: string[] = [];
    if (socketGroups.includes("rex")) {
      errors.push("`rex: acquiring server startup lock: ... read-only file system`");
    }
    if (socketGroups.includes("docker")) {
      errors.push("`docker: permission denied while trying to connect to the docker API`");
    }
    bullets.push(
      `- ${names} commands reach their sockets only through their guard groups. Run ${names} as a call of their own ` +
        `or with only inert filters. ${errors.join(" or ")} can indicate that the call lost its group (as well as host ` +
        "permission or service issues); check the wrapper's failure note before retrying.",
    );
  }

  bullets.push(
    "- A command cannot start another sandbox: bubblewrap, `unshare`, and rootless containers fail. " +
      "The guard's kernel integration tests must run in a plain terminal.",
    "- Each guarded shell call costs roughly half a second of setup. Combine related reads into one call.",
  );

  return [
    "## Linux bubblewrap sandbox",
    "",
    "The active shell sandbox is bubblewrap:",
    "",
    ...bullets,
  ].join("\n");
}

/**
 * Builds the system-prompt guidance block describing Secret Guard's active
 * runtime behavior. Pure function so it can be verified across every mode and
 * backend combination in unit tests.
 */
export function buildAgentGuidance({
  config,
  backend,
  cleanupRegistered,
  wslDrives = [],
}: AgentGuidanceInput): string {
  if (config.mode === "files-only" || backend === null) {
    return [
      "# Secret Guard",
      "",
      "Secret Guard is running in `files-only` mode: file tools (`read`, `write`, `edit`, `patch`, `glob`, `grep`, and " +
        "browser file tools) enforce secret, Git-ignore, and tamper protections, while shell commands are NOT sandboxed.",
      "",
      SECRET_PRINTING_GUIDANCE,
      "",
      POLICY_EDIT_GUIDANCE,
    ].join("\n");
  }

  const sections: string[] = [
    "# Secret Guard",
    "",
    SHELL_GROUPS_GUIDANCE,
    "",
    failureHintGuidance(backend.blocksSetuid),
    "",
    POLICY_EDIT_GUIDANCE,
    "",
    SIGNED_GIT_GUIDANCE,
    "",
    SECRET_PRINTING_GUIDANCE,
    "",
    TAMPER_AND_SCRUB_GUIDANCE,
  ];

  if (cleanupRegistered && config.cleanupRoot) {
    sections.push("", cleanupGuidance(config.cleanupRoot));
  }

  if (backend.name === "bubblewrap") {
    sections.push("", bubblewrapSection(config, wslDrives));
  }

  return sections.join("\n");
}
