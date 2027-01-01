# opencode-secret-guard

[![CI](https://github.com/nb-99/opencode-secret-guard/actions/workflows/check.yml/badge.svg)](https://github.com/nb-99/opencode-secret-guard/actions/workflows/check.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Keeps secrets out of an [OpenCode](https://opencode.ai) agent's context with kernel-level sandboxing and a unified file-tool policy.

OpenCode's `permission.bash` rules match the command string, which shell expansion defeats: `F=.env; cat $F`, `cat .en?`, `base64 < .env`, and `python3 -c "open('.env')"` all read `.env` without matching a string rule. `opencode-secret-guard` enforces one shared policy below shell expansion so that **a credential may be used, never read**.

`git push` can reach `~/.ssh` because `git` needs it. `cat ~/.ssh/id_ed25519` and `gh auth token` cannot.

## Features

- **Kernel-enforced shell sandbox (macOS and Linux):** Runs every shell command under a generated `sandbox-exec` profile on macOS, or a bubblewrap mount layout with a seccomp filter on Linux, via OpenCode's `shell` setting without rewriting the command shown in the TUI. Covers variables, globs, redirections, interpreters, archivers, and `find -exec`.
- **Unified file and browser tool guard (cross-platform):** Enforces the same policy on `read`, `write`, `edit`, `patch`, `list`, `glob`, `grep`, and browser file tools (`files.upload`, `files.drop`, `preview`). Filters `glob` and `grep` results and honors `.gitignore` with an allowlist for build artifacts.
- **Scoped credential relaxation:** Grants credential binaries (`git`, `kubectl`, `aws`, `gcloud`, `az`, `docker`, `npm`, and others) access to their own credential paths only when every segment of the command is safe. Prints a one-line hint when a failed command lost its group or hit a guard rule.
- **Secret-printing refusals and environment scrubbing:** Refuses commands whose output is a secret (`gh auth token`, `kubectl get secret -o yaml`, `aws eks get-token`, `op read`, `sops -d`, and similar) and strips secret environment variables (`*_TOKEN`, `*_SECRET`, `*_API_KEY`, etc.) before execution.
- **Tamper protection:** Blocks writes to OpenCode's config, plugin and tool directories, caches, this package, the policy file, `~/.zshenv`, user-writable `PATH` directories, Homebrew's CA bundle directory, and configured `writeProtectedRoots`. Prevents renaming protected directories or hard-linking secrets.
- **Guarded temporary cleanup (`cleanup_temp`):** Opt-in tool that lets an agent delete task directories under a configured scratch root (such as `$TMPDIR/opencode`) using OpenCode `edit` permissions and a deletion worker that removes only the approved entries inside a write-confined sandbox, without weakening bash `rm` rules.
- **Optional permission review:** Off by default. Sends eligible `ask` prompts to a model (an OpenCode model or an OpenAI-compatible endpoint), which judges risk, scope, and user authorization. A deterministic decision table approves low-risk requests once and leaves the rest to you, attaching a short explanation to OpenCode's [native permission prompt](docs/permission-review.md#native-permission-prompts) (shown in the desktop and web approval dock; TUI display awaits upstream OpenCode support).

## Requirements and modes

Requires **OpenCode 2**.

| Feature | Minimum OpenCode version |
| --- | --- |
| Core file and shell guard | 2.0 |
| Optional permission review | 2.0.20+ (`opencode` backend: 2.2.6+) |
| `cleanup_temp` tool | 2.0.29+ |

| Mode | Shell tool | File tools | Platform |
| --- | --- | --- | --- |
| `shell+files` (default) | Kernel-enforced | Guarded | macOS (`sandbox-exec`), Linux and WSL2 (bubblewrap) |
| `files-only` | **Unguarded** | Guarded | macOS, Linux |

`files-only` leaves shell commands completely unguarded, so you must select it explicitly. `shell+files` never falls back to `files-only` automatically, and the shell wrapper refuses to run under `files-only`.

On Linux, `shell+files` needs x86_64 or aarch64, Linux 5.12 or later, and unprivileged user namespaces that may mount. The Nix package brings bubblewrap, zsh and the launcher. WSL1 is not supported. Ubuntu 23.10 and later restrict user namespaces with AppArmor: allow them with `sysctl kernel.apparmor_restrict_unprivileged_userns=0` or AppArmor profiles for both the package's bubblewrap and its `secret-guard-launch`. The guard refuses to start and names the missing piece.

## Installation

### Home Manager (recommended)

Import `homeManagerModules.default` (also exported as `homeModules.default`) and wire the module's read-only `pluginPath` and `shellPath` outputs into `programs.opencode.settings`:

```nix
{ config, lib, inputs, ... }:
let
  guard = config.programs.opencode-secret-guard;
in
{
  # Flake input: inputs.opencode-secret-guard.url = "github:nb-99/opencode-secret-guard";
  imports = [ inputs.opencode-secret-guard.homeManagerModules.default ];

  programs.opencode-secret-guard = {
    enable = true;
    mode = "shell+files";

    # Append to shipped defaults so upstream policy updates still apply.
    extraRelaxationGroups.oci.binaries = [ "ko" ];
    extraSecretExceptions = [ "/pkg/store/secrets/obfuscator\\.go$" ];

    # Drop a shipped secret-printing refusal if this host needs it.
    removeSecretPrintingCommands = [ { binary = "sops"; } ];

    # Protect OpenCode installs that live outside the read-only Nix store.
    extraWriteProtectedRoots = [
      "/opt/homebrew/Cellar/opencode"
      "/opt/homebrew/opt/opencode"
      "/opt/homebrew/bin/opencode"
      "/Applications/OpenCode.app"
    ];

    # Optional model review of `ask` prompts.
    permissionReview = {
      mode = "observe";
      backend = "opencode";
      opencode.model = "github-copilot/gpt-6-luna#low";
    };

    # Whole-key overrides (applied after extra* options).
    settings = {
      cleanupRoot = "$TMPDIR/opencode";
      denyRoots = [ "~/.config/secrets" ];
      exemptRoots = [ "~/notes/agent-memory" ];
      secretEnvironment = [ "CONTEXT7_API_KEY" ];
    };
  };

  programs.opencode.settings = {
    plugins = lib.optional (guard.pluginPath != null) guard.pluginPath;
  }
  // lib.optionalAttrs (guard.shellPath != null) {
    shell = guard.shellPath;
  };
}
```

- **Additive options** (`extraSecretPatterns`, `extraSecretExceptions`, `extraArtifactAllowlist`, `extraSecretPrintingCommands`, `extraRelaxationGroups`, `extraWriteProtectedRoots`) merge into [`policy/default.json`](policy/default.json). `removeSecretPrintingCommands` removes shipped rules before additions apply.
- **Whole-key overrides** go in `settings`, except `mode`, `tools` (`gitPackage`), and `permissionReview`, which have typed top-level options.
- **`shellPath` and `pluginPath`** evaluate to `null` when they do not apply (for example, `shellPath` is `null` in `files-only` mode).

### Without Nix

Build the package or unpack a release, then install the default policy:

```sh
nix build github:nb-99/opencode-secret-guard
cp result/share/opencode-secret-guard/default-policy.json \
  ~/.config/opencode/secret-guard.json
```

Point OpenCode at the shell wrapper and plugin directory:

```jsonc
{
  "shell": "/path/to/opencode-secret-guard/bin/opencode-secret-guard",
  "plugins": ["file:///path/to/opencode-secret-guard/lib"]
}
```

Outside the Nix wrapper, set `SECRET_GUARD_BUN` to the absolute path of `bun` (the wrapper never searches `PATH`), and set `tools.git` in your policy if you do not want `/usr/bin/git`.

## Configuration

The plugin reads `~/.config/opencode/secret-guard.json` (or `$OPENCODE_SECRET_GUARD_CONFIG`). Start from [`policy/default.json`](policy/default.json). Roots may begin with `~`, which expands at runtime.

Validation fails closed: an unsupported `configVersion`, invalid regex, non-absolute root, or non-`$HOME`-relative `allowPaths` entry aborts startup and refuses guarded tool calls. The current format is **`configVersion` 12**; versions 1 through 11 still load with defaults for newer fields when `permissionReview.mode` is `"off"`, except that removed pre-v12 `permissionReview` keys (`logPayloads`, `confidenceThreshold`, `toasts`, `restrictionScreen`, `api`, `complexModel`) are rejected. Enabling `permissionReview` (`mode` set to `"observe"` or `"auto"`) requires `configVersion` 12 and an explicit `backend`. If you copied an earlier `default-policy.json`, remove those keys or start from the current `policy/default.json`.

| Key | Description |
| --- | --- |
| `configVersion` | Format version (`12`; `1` to `11` remain accepted). |
| `mode` | `"shell+files"` (default) or `"files-only"`. |
| `cleanupRoot` | Opt-in root for `cleanup_temp` (supports `~` and `$TMPDIR`), or `null` to disable. Requires `shell+files`. |
| `tools.git` | Absolute path to `git` spawned by the guard (never resolved via `PATH`). |
| `secretPatterns` | Regexes matching protected files and directories. |
| `secretExceptions` | Regexes carving out non-secret lookalikes (for example `.env.example`). |
| `artifactAllowlist` | Names allowed despite `.gitignore`. In version 11 a path with a slash, such as `.agents/.audit`, starts at the Git worktree root. Secret patterns still apply. |
| `relaxationGroups` | Maps group names to `binaries` (basenames), `trustedExecutables` (exact store paths), `$HOME`-relative `allowPaths`, `readOnly`, `allowEnvironment` regexes, and `allowSockets` (`ssh` keeps `$SSH_AUTH_SOCK`). |
| `secretPrintingCommands` | `{ "binary", "args" }` rules refused outright because their output is a secret. |
| `denyRoots` | Absolute paths that are never relaxed and never excepted. |
| `exemptRoots` | Existing directory trees exempted from secret checks (tamper and cache protection still win). |
| `writeProtectedRoots` | Trees no command or file tool may modify, such as non-Nix OpenCode installs. Reads and execution stay allowed. |
| `scanExcludedRoots` | Linux only: trees the sandbox does not scan for secret files, so secrets in them stay readable (default: package caches such as `~/.cache`, `~/.npm`, `~/go/pkg/mod`). |
| `secretEnvironment` | Exact environment variable names always stripped before a command runs. |
| `secretEnvironmentPatterns` | Regexes for environment variables stripped unless a group's `allowEnvironment` keeps them. |
| `cacheTtlMs` | Milliseconds before a cached macOS sandbox profile is regenerated (`2000` by default). Linux computes the sandbox for every command. |
| `permissionReview` | Optional model reviewer for `ask` prompts (see below). |

### Configure a single clone

In `shell+files` mode, run `secret-guard policy-edit` from your terminal anywhere in the checkout. Home Manager installs the command. For a standalone Nix package, run its `bin/secret-guard`. The command opens the policy in `$VISUAL`, `$EDITOR` or `vi` and checks it on exit. `secret-guard policy-path` prints its location without creating it.

Merge the entries you need into the existing lists. For example:

```json
{
  "artifactAllowlist": [".agents/.audit", "module/bin", "test-report.xml"],
  "trackedSourceFiles": ["lib/secrets/client.go"]
}
```

- `artifactAllowlist` adds non-secret outputs to the global defaults. A name like `test-report.xml` matches at any depth. A path with a slash starts at the worktree root and includes its subtree. Other secret rules still apply.
- `trackedSourceFiles` grants read access to exact non-secret source paths under `secrets/`. Each worktree must have a regular, tracked, non-ignored file with no merge conflict. Other secret patterns still apply. Tracking alone does not prove a file is safe to read.

These are the only two keys. Use literal paths, without globs, `..` or a leading slash. Remove an entry to revoke it. Invalid policy files block affected calls until corrected.

The guard protects `$XDG_CONFIG_HOME/opencode/secret-guard.d/` (normally `~/.config/opencode/secret-guard.d/`) against agent writes in every project. Linked worktrees share a file. A separate clone or submodule gets its own. Moving the common Git directory changes the policy path.

If the filesystem cannot confirm when the common Git directory was created, only global rules apply. `secret-guard policy-path` and `secret-guard policy-edit` report the affected directory.

Automatic sharing trusts Git's checkout registration. If `core.worktree` or the linked worktree's backlink fails validation, only global rules apply. These checks catch stale or copied pointers, but Git metadata is writable. They do not independently authorize each worktree. Grant only paths appropriate for every checkout registered to the clone.

File tools use the target's repository. They still refuse exceptions if the filesystem cannot establish a match across possible case aliases. Start shell commands in the intended worktree. The next tool call sees your changes without a rebuild or restart. Running commands retain their original sandbox.

### Pin a read-only monitor

For a packaged status tool, create a separate group rather than adding its name to the Git group:

```nix
extraRelaxationGroups.monitor = {
  trustedExecutables = [ "${monitor}/bin/pr-mr-watch" ];
  allowPaths = [ ".config/gh/hosts.yml" ];
  readOnly = true;
};
```

Invoke the canonical Nix store path directly, with plain arguments such as `snapshot https://github.com/owner/repo/pull/42`. Profile links, wrappers, shell expansions, redirections and pipelines do not select this group. Use an immutable launcher with pinned dependencies and a narrow command interface. `readOnly` protects the login files and holds their links and parent directories in place. The tool and the host account determine which remote operations are possible.

### Guarded temporary cleanup (`cleanup_temp`)

Set `cleanupRoot` (for example `"$TMPDIR/opencode"`) to expose `cleanup_temp`. The tool accepts paths relative to that root, checks OpenCode's `edit` permission for every inventoried entry, and deletes them with a worker that removes only entries unchanged since approval. The worker runs inside a write-confined sandbox that keeps the secret policy active. An entry replaced or added after approval stays, and the tool reports a partial cleanup.

```json
{ "paths": ["my-task/output", "my-task/download"] }
```

To skip interactive confirmation for that scratch root, add an OpenCode `permission.edit` rule for the expanded path (OpenCode does not expand `$TMPDIR`): `/var/folders/*/*/T/opencode/**` on macOS, or `/tmp/opencode/**` for a `/tmp` root.

### Terminal multiplexers on Linux

The Linux sandbox hides the sockets of tmux, screen, zellij, and Rex. A multiplexer's server runs any command it is sent outside the sandbox, so a command that reaches its socket runs unsandboxed. To let the agent drive tmux or Rex anyway, add a relaxation group that binds the socket back, and make OpenCode ask before each such command:

```json
{
  "relaxationGroups": {
    "terminal": {
      "binaries": ["tmux", "rex"],
      "allowPaths": [],
      "allowSockets": ["$TMUX", "$XDG_RUNTIME_DIR/rex"]
    }
  }
}
```

```json
{
  "permission": {
    "bash": {
      "tmux *": "ask",
      "rex *": "ask"
    }
  }
}
```

The first snippet belongs in the guard's policy, next to the other groups. `$TMUX` names the socket of the tmux session OpenCode runs in; for a server outside that session, use its socket path, such as `/tmp/tmux-1000/default`. The second snippet belongs in `opencode.json`. Approve only commands whose effect you have read: the guard no longer confines what they start.

### Optional permission review

Permission review is off by default and needs OpenCode V2. It never denies requests, never saves persistent "always" rules, and never relaxes the sandbox. It reviews eligible `ask` prompts and skips human-only actions such as `question` and `plan_exit`:

- `off`: Disabled (default).
- `observe`: Reviews prompts, logs decisions, and adds a note to the native prompt. You still decide.
- `auto`: Grants a one-time `allow` when the decision table approves; otherwise falls back to the normal prompt.

The model rates risk, scope, and user authorization. Inside the project, low risk and narrow- or unknown-scope medium risk are approved once; broad-scope medium risk, unresolved outside-project targets without user authorization, and critical or unknown risk stay with you. High risk is approved only for a narrow scope that the user authorized. See [how a request is decided](docs/permission-review.md#how-a-request-is-decided).

| Option | Default | Description |
| --- | --- | --- |
| `mode` | `"off"` | `"off"`, `"observe"`, or `"auto"`. |
| `backend` | unset | `"opencode"` (any model OpenCode can reach) or `"endpoint"` (OpenAI-compatible server). Required when `mode` is not `"off"`. |
| `opencode` | unset | Required when `backend` is `"opencode"`: `{ "model": "provider/model[#variant]", "deadlineMs": 10000, "maxRequestBytes": null }`. |
| `endpoint` | unset | Required when `backend` is `"endpoint"`: `{ "baseURL": "https://...", "model": "...", "apiKeyFile": null, "deadlineMs": 20000, "maxRequestBytes": null }`. `baseURL` must be HTTPS or loopback HTTP. |

`maxRequestBytes` accepts `null` (48000 bytes) or a whole number from 32000 to 360000. `deadlineMs` accepts 1 to 30000. The reviewer writes a metadata-only [diagnostic log](docs/permission-review.md#diagnostic-log).

Example policy snippet using an OpenCode model:

```json
{
  "configVersion": 12,
  "permissionReview": {
    "mode": "auto",
    "backend": "opencode",
    "opencode": {
      "model": "github-copilot/gpt-6-luna#low"
    }
  }
}
```

## How shell commands behave

- **One credential group per command:** A command keeps its group's credential paths when every segment is a binary in that group, an inert builtin (`cd`, `echo`, `true`), or a safe pipe consumer (`head`, `tail`, `sort`, `cut`, `wc`, `rg`, `grep`, `jq`, `awk` without file operands). Mixing groups, leading `VAR=value` assignments, command substitution, `sed`, `tee`, or `xargs` drops the command to the strict profile.
- **Actionable failure hints:** When a command exits non-zero, the wrapper adds a conditional one-line note if a guard rule likely caused it (lost relaxation group, refused write path, `PATH` installer, scrubbed variable, or setuid binary). Split compound commands instead of retrying the same shape.
- **No secret-printing invocations:** Commands like `gh auth token`, `kubectl get secret -o yaml`, and `aws eks get-token` are refused even behind leading `VAR=value` assignments, `sudo`, `env`, `sh -c`, or `$(...)`. Value-free listings like `kubectl get secrets -o name` work normally.
- **No global installs from the agent shell:** Because user-writable `PATH` directories and OpenCode's runtime files are write-protected, `brew install` and `npm i -g` fail in the agent shell. Run those from your own terminal. Prompts, skills, commands, and `~/.zshrc` remain editable.
- **No setuid binaries under `sandbox-exec`:** `ps`, `top`, `sudo`, `su`, `crontab`, `at`, and `traceroute` fail with `operation not permitted`. Use `pgrep -fl` and `lsof -i` instead of `ps`, and run privileged commands from your own terminal. On Linux, setuid programs run without gaining privilege, so `sudo` fails, and `ps` sees only the command's own processes.
- **Linux: hidden and read-only paths:** A secret file reads as empty. A Git-ignored directory looks empty apart from a `.secret-guard-hidden` file that explains why, and commands cannot write it; add build output to `artifactAllowlist` to keep it writable. Windows drives on WSL, the user runtime directory (`/run/user/$UID`), the system bus, Docker, the SSH agent, tmux and screen sockets, and second mounts of protected trees, such as WSLg's `/mnt/wslg/distro`, are hidden. A bind mount within your home or the temporary directories stays usable at both paths, with each protection applied at both. A checkout on a Windows drive or another case-insensitive file system is refused, and so is a working directory reached through a hidden second mount; the message names the path to use instead. An `exemptRoots` entry on a Windows drive stays hidden from shell commands, while file tools still reach it (#79). Commands cannot create fixed credential paths in your home that a secret pattern names, such as `~/.docker/config.json`. If a command removes the permissions of a directory that leads to a protected path, the next command is refused with the `chmod` to run from your own terminal. A command whose mounts would exceed the kernel's `fs.mount-max`, such as one in a repository with tens of thousands of ignored files that Git lists one by one, is refused, naming the directory that needs the most mounts and, inside the repository, suggesting to ignore it as a whole. See [docs/design.md](docs/design.md#differences-from-macos) for every difference from macOS.

## Limitations

- **Out-of-band processes:** MCP servers, the LSP, and interactive PTY terminals run outside the sandbox. Commands run with `!` in the prompt use the configured shell and are guarded.
- **Network and macOS keychain:** Network access is unrestricted (defense relies on preventing secret reads). Credentials in the macOS keychain are not guarded by file rules.
- **Plugin load failures:** If OpenCode cannot load the plugin (for example due to a wrong path), file tools run unguarded while the shell wrapper still enforces its sandbox. Verify the plugin appears in OpenCode's plugin list. Once loaded, policy or startup errors fail closed on every guarded tool call.
- **Credential scoping, not capability isolation:** A relaxed binary's own extension mechanisms (for example a `git` alias) remain in scope for that binary.
- **Case-insensitive and unknown filesystems:** On case-insensitive or unknown filesystems (including default macOS APFS and WSL DrvFS), file-tool pattern matching is conservative across case aliases; some naming exceptions such as `.env.example` may be refused unless covered by an explicit `exemptRoots` directory.
- **Linux scan scope:** The Linux sandbox protects secret files in the repository, `$HOME`, the temporary directories and `denyRoots`, as they exist when a command starts. A secret elsewhere, such as `/srv/app/.env`, or one created during the command stays readable to that command. Each command pays for the scan, about 0.4 s on a large home directory and up to 1.5 s when the file cache is cold.
- **Git-ignored files follow `.gitignore`:** Each command reads the ignore list afresh, and a command may edit `.gitignore` or rename the parent of an anchored pattern such as `/pkg/build/`. A command that does so lets the next command read the files that were ignored. Secret patterns still apply to them.
- **`sandbox-exec` snapshot semantics:** Apple formally deprecates `sandbox-exec` (still present in macOS 26). Generated profiles are snapshots until `cacheTtlMs` expires, so newly created directories may wait for a rebuild before enumeration.

## Development and tests

```sh
nix flake check -L      # Typecheck, unit tests, default-policy, and package layout checks
nix run .#integration   # kernel sandbox tests on macOS or Linux (run from an unsandboxed terminal)
```

For direct Bun runs from a checkout, install locked dependencies and link the compiled helpers first (`secret-guard-launch` exists on Linux only):

```sh
npm ci
nix build .#default
ln -s ../result/bin/path-lookup bin/path-lookup
ln -s ../result/bin/cleanup-worker bin/cleanup-worker
ln -s ../result/bin/secret-guard-launch bin/secret-guard-launch
bun test tests/*.test.ts
```

## License

[MIT](LICENSE)
