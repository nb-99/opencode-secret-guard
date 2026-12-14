# Secret guard

Keeps secrets out of the agent's context. Configured by the policy file;
implemented by the modules in `src/`.

## Configuration

The policy file is serialized to JSON, tagged with the `configVersion` of
the file format, and written to `~/.config/opencode/secret-guard.json`. The
plugin reads and validates it at runtime — `OPENCODE_SECRET_GUARD_CONFIG`
overrides the location for tests.

Nothing is substituted into the plugin source at build time, so the runtime
contract does not depend on Nix. Validation is strict and fails closed:
unsupported `configVersion`, wrong types, a non-absolute `denyRoots`/
`exemptRoots`/`writeProtectedRoots` entry, an `allowPaths` entry that is not `$HOME`-relative, or a
pattern that does not compile all abort startup. Patterns are compiled at load
time specifically because the matcher treats an uncompilable pattern as "no
match", so an unvalidated typo in a deny pattern would silently stop guarding.
Roots may be written with a leading `~`, expanded against the real home.

### Modes

`mode` selects how much of the boundary is in force. It defaults to
`shell+files`, so a policy written before the field existed keeps its full
boundary rather than silently weakening.

| Mode                    | Bash tool       | File tools | Requires                     |
| ----------------------- | --------------- | ---------- | ---------------------------- |
| `shell+files` (default) | kernel-enforced | predicate  | a shell sandbox backend      |
| `files-only`            | **unguarded**   | predicate  | anything                     |

`files-only` exists so the portable half of the guard is usable on hosts that
have no shell sandbox backend. It is genuinely weaker: any command can read any secret.
It therefore has to be asked for explicitly, it prints a warning at startup, and
the shell wrapper refuses to run at all under it — a wrapper that executed
commands without a profile would be worse than no wrapper.

`shell+files` refuses to start on a host it cannot deliver on, naming the reason
at startup instead of letting every command fail later with an `EPERM` that
names neither the guard nor the cause. It never falls back to `files-only`
automatically: a guard that looks installed while guarding far less than the
reader assumes is the worst of the available options.

## Why not command patterns

OpenCode's `permission.bash` rules match the command _string_. That is fine for
"should this be confirmed?" but useless as a boundary: `F=.env; cat $F`,
`cat .en?`, `base64 < .env`, and `python3 -c "open('.env')"` all read the same
file without ever containing a matchable pattern. Anything built on string
inspection is defeated by shell expansion.

## Layer 1: kernel sandbox

OpenCode uses the packaged `opencode-secret-guard` executable as its configured
shell. OpenCode passes it the command produced by earlier hooks as
`-c <command>`; the executable runs it under the sandbox command of the host's
backend. On macOS that is

```sh
/usr/bin/sandbox-exec -f <profile.sb> /bin/zsh -c '<command>'
```

and on Linux

```sh
<package>/bin/secret-guard-launch --spec <file> -c '<command>'
```

### Sandbox backends

A backend turns the guard's policy into something the host's kernel enforces.
`lib/sandbox.ts` defines the boundary: a backend has a `name`, says whether it
`blocksSetuid`, reports through `probe()` whether this host can run it, and
returns the command words a shell command (`shellCommand`) or a cleanup
deletion (`deletionCommand`) runs under. The guard picks the first backend
whose probe succeeds. A policy does not name one.

| Backend        | Module                 | Host  | Mechanism                                     |
| -------------- | ---------------------- | ----- | --------------------------------------------- |
| `sandbox-exec` | `lib/sandbox-exec.ts`  | macOS | an SBPL profile, `-f` or `-p`                 |
| `bubblewrap`   | `lib/bubblewrap.ts`    | Linux | a mount layout, seccomp, `secret-guard-launch` |

Both backends compile the same ordered rules. `lib/access-plan.ts` builds them
from the policy, the relaxation group, the Git-ignored paths and the tamper
targets. The macOS backend turns the plan into SBPL text. The Linux backend
asks the plan about concrete paths and turns the answers into mounts, as
described in [Linux backend](#linux-backend).

A backend must run the command string under `zsh -c`: the command analysis
and the tamper rules for zsh's startup files assume zsh. The macOS backend
runs `/bin/zsh`. The Linux launcher runs the zsh it was built with, because
NixOS has no `/bin/zsh`. The cleanup worker ships in the package's `bin`
directory and is found relative to the resolver.

The wrapper and the plugin ship as one package:

```text
opencode-secret-guard/
├── bin/opencode-secret-guard             # the configured shell
├── lib/index.ts                          # plugin entry point: { id, setup, server }
├── lib/v1.ts, lib/v2.ts                  # host adapters
├── lib/guard.ts                          # version-independent tool-call policy
├── lib/cli.ts                            # resolver the shell calls
├── lib/sandbox.ts, lib/access-plan.ts    # backend boundary, backend-neutral rules
├── lib/sandbox-exec.ts                   # macOS backend
├── lib/bubblewrap.ts                     # Linux backend
├── bin/cleanup-worker                    # deletes an approved inventory
├── bin/secret-guard-launch               # Linux launcher (Linux builds only)
└── share/opencode-secret-guard/default-policy.json
```

Neither file is substituted at build time. The wrapper locates the resolver
relative to itself and takes `bun` from `SECRET_GUARD_BUN` (an absolute path;
it never searches `PATH`), so the
package works from a Nix store path or a plain checkout. In return, the plugin
verifies at startup that OpenCode's configured shell _is_ this package's own
`bin/opencode-secret-guard`, comparing realpaths rather than matching a store
path — which keeps the check valid through a Home Manager profile symlink while
still rejecting a wrapper from a different installation.

Two things the guard runs itself are pinned rather than found: the wrapper's
interpreter is `#!/bin/bash`, rewritten to the store bash by the Nix build,
and the git that enumerates ignored files is `tools.git` from the policy.
`PATH` commonly starts with user-writable directories such as
`/opt/homebrew/bin` and `~/.local/bin`. Resolving these programs through `PATH`
would let a sandboxed command plant a replacement that the next invocation runs
unsandboxed. A missing `tools.git` fails by name. `isGitIgnored` accepts only
Git's normal exit statuses, 0 for ignored and 1 for not ignored. It rejects
other statuses without caching a verdict, so a Git failure cannot become an
allow decision. On Linux, the Nix build compiles the store paths of
bubblewrap and zsh into `secret-guard-launch` for the same reason.

One resolver invocation returns the number of words in the sandbox command on
its first line, those words one per line, then a hint — prefixed with `!` or
`?` for whether it survives a 127 exit — and the names to scrub on the
following lines, which `/usr/bin/env -u …` then removes. The resolver refuses
a word or name the protocol could split, and at most 99 words. The wrapper
checks the word count and that the first word is an absolute path to an
executable without `=`, which `env` would take as an assignment. The scrub list is the policy's
`secretEnvironment` plus every inherited variable whose name matches
`secretEnvironmentPatterns` (`*_TOKEN`, `*_SECRET`, `*_PASSWORD`, …), minus
what the resolved group's `allowEnvironment` re-admits — `aws` keeps `AWS_*`,
`ssh` keeps `GITHUB_TOKEN`. Explicitly named variables are never re-admitted.
Without scrubbing, any guarded command could reveal an inherited value through
`printenv`, despite being unable to open the source file. Because the protocol
is line-oriented, the policy validator restricts these names to
`[A-Za-z_][A-Za-z0-9_]*`. MCP servers retain their configured credentials; only
agent shell children lose these inherited variables. The command stored and
shown by OpenCode is not replaced with this implementation detail.

The hint exists because a denial is invisible until something fails, and then
it fails wherever the denial landed — `gpg: keyblock resource
~/.gnupg/pubring.kbx: Permission denied` names neither the guard nor the
segment that cost the group, and a denied write is a bare `operation not
permitted` from inside whatever attempted it. Unexplained, an agent retries the
same shape. When the command exits non-zero the wrapper prints one line, if the
guard is a plausible cause, in this order:

1. a possible invocation of a setuid binary, with what to use instead if
   executing that binary failed, when the backend refuses setuid binaries;
2. the segment that cost the relaxation, why (a path-opening filter, a foreign
   binary, mixed groups, an environment assignment, substitution), and that
   splitting the command is the fix;
3. the tamper-protected path a word of the command names — the scan resolves
   each word against `$HOME` and the working directory, so `~/.zshenv` and
   `../.config/opencode/plugins/x.ts` are both recognised, and it tests the
   word both as written and resolved, because a target is protected at the
   link as well as at its destination: `/opt/homebrew/bin/git` is denied at the
   entry the guard names, while its realpath leads out to the Cellar;
4. the installer that writes a `PATH` directory without naming it —
   `brew install`, `npm -g`, `cargo install` and the like;
5. the scrubbed variable the command asked for by name.

A strict command that never named a credential binary, a command that names no
protected path and no scrubbed variable, or a relaxed one that succeeds, prints
nothing. The resolver marks whether each line survives exit status 127 (`!`)
or is suppressed on it (`?`). zsh reports a
binary it cannot find that way, and hinting there would blame the sandbox for a
typo or an uninstalled tool. The marker is needed because 127 is also how zsh
reports a binary it may not *execute*, which is exactly how a setuid program
fails here — the status alone cannot tell the two apart.

The wrapper knows the exit status and nothing else, so every case
is worded as a condition ("if this failed on a permission error…"). Even a
setuid binary named in `false && ps aux` might never execute. Stating a
cause the wrapper cannot see is worse than saying nothing: `mkdir /root/x &&
git log` fails on the `mkdir`, and a hint asserting that the credentials were
unreadable sends the reader after the wrong thing. Reading the command's stderr
would make the hint exact, but it would put a `tee` between every command and
the terminal — a non-tty stderr and changed interleaving with stdout, for a
courtesy line. The hint is a courtesy on top of the boundary in another sense
too: it is derived from the command text, so a path spelled by a variable is
not recognised — and such a command has already been forced strict.

Enforcement happens in the kernel, so it covers variable expansion, globs,
redirections, `find -exec`, interpreters, archivers, and recursive greps
uniformly. The generated shell and profile are exercised end to end by
`tests/sandbox.test.sh`.

The shell receives whatever command `rtk.ts` has produced. It **fails closed**:
a host without a shell sandbox backend, an invalid shell invocation, a missing
resolver or `bun`, a malformed sandbox command, or a profile or mount layout
that cannot be generated or applied aborts the command. The Linux launcher
names the step that failed.

This is safe only because OpenCode's shell tool (`bash` on V1, `shell` on V2) is not a persistent shell — `cd`
and exported variables never survived between calls anyway.

## Profile structure

Rules are emitted in this order, because SBPL applies the **last** matching
rule:

1. `deny file-read-data` for `.gitignore`d paths (reads only)
2. `allow file-read-data` for allowlisted names and worktree-relative artifact paths
3. `allow file-read-data` for the directories inside ignored trees
4. `deny file-read-data file-write*` for every secret pattern
   followed by literal read/write allows for tracked Helm secret templates and
   a repeat deny for the other secret patterns. Named, tracked regular sources
   can override only the `secrets/` directory rule for reads.
5. `deny file-write*` for protected directory nodes and narrower denials for their ancestors
6. `allow` for the relaxation group, if one applies
7. `allow` for the exception patterns (`.env.example`, …)
8. `deny` for `denyRoots` — never relaxed, never excepted
9. `allow` for `exemptRoots` — carved back out of step 8
10. `deny file-write*` for read-only group paths, their links and the generated-profile cache, with narrower denials for ancestor nodes
11. `deny file-write*` for everything OpenCode loads at its next start and narrower denials for its ancestors

Three non-obvious constraints, all verified empirically:

- **Paths are canonicalized before matching.** `/etc` is really `/private/etc`,
  so a rule anchored on `^/etc/` never fires. Every emitted path is `realpath`'d
  and every pattern is suffix- or component-anchored.
- **Last-rule-wins applies per operation name.** `(allow file-read*)` does _not_
  override `(deny file-read-data)`. An allow must repeat the deny's exact
  operation list.
- **Deny `file-read-data`, not `file-read*`.** The latter includes metadata, so
  denying it makes `ls -la` fail on every secret rather than merely hiding its
  contents.

Ignored _directories_ become a `^<dir>/` regex rather than `(subpath …)`, so
`readdir` still works on the ignored directory itself and `find` does not error
on every ignored directory. That prefix does, however, cover the _sub_
directories of the tree, and enumerating a directory is a `file-read-data`
operation on the directory — which is why every directory below an ignored tree
is re-allowed individually in step 3. Without it, any tree walker (eslint,
`find`) fails with `EPERM` one level into an ignored directory. A file path is
never equal to one of those literals, so contents stay denied. Filenames are not
the secret; their contents are.

The walk skips allowlisted names, whose subtree step 2 already re-allows, and
stops at 4096 directories so one pathological cache cannot dominate profile size
and generation time. Anything past the limit keeps the old, un-enumerable
behaviour.

`.gitignore` rules come from
`git ls-files -o -i --exclude-standard --directory`, which gives exact git
semantics with directories collapsed — no glob-to-regex translation to get
wrong. Paths with components on `artifactAllowlist` (`.gitignore`,
`node_modules`, `dist`, `build`, `coverage.out`, `junit.xml`, …) beneath the active repository are re-allowed
after the Git-ignore deny. This also works when Git collapses an ignored parent
such as `.opencode/` into one entry. Other files under that parent remain
denied, and secret patterns are then re-applied, so `node_modules/pkg/.env`
remains denied. Canonical targets of tracked files are removed from this layer,
so an ignored symlink cannot make tracked project data unreadable. The list
is read for each command, and a command may edit `.gitignore` or rename a
parent of an anchored pattern such as `/pkg/build/`, so one command can
unignore a path for the next. Only the secret patterns then protect the
files there.

Helm templates named `secret.yaml` or `secret.yml` are source files, even
though the generic filename deny matches them. The guard grants read/write on
exact regular files in Git's index below a chart's `templates/` directory (the
chart has a sibling `Chart.yaml`), unless `git check-ignore --no-index` says
they are ignored. The allow is followed by the remaining secret-pattern denies,
so a chart inside `secrets/` or a custom guarded subtree stays protected.
`denyRoots` and tamper rules also remain later in the profile. The file-tool
predicate uses the same Git and path checks. This is a path convention; the
guard does not check whether a template contains plaintext credentials.

In `shell+files` mode the resolver and file hooks look up clone rules in the
write-protected `secret-guard.d/` tree on each call. The filename combines the
clone name with a digest of the canonical common Git directory, inode and birth
time. Linked worktrees must match the Git administration directory's backlink.
Automatic sharing trusts this registration, which is writable Git metadata.
Repository rules add artifacts and exact tracked sources only. A search uses
the policy for each result's own checkout, not the session's starting directory.

Profiles are cached under `${XDG_CACHE_HOME:-~/.cache}/opencode-secret-guard/`
keyed by the shell's actual working-directory repo root, group, home, and config,
with a short TTL (`cacheTtlMs`). The key includes the currently eligible tracked
sources so index changes take effect on the next call. Commands can read but cannot
write this directory, preventing a command from replacing its next profile with
a permissive one. File tools cannot access the cache.

**A profile is a snapshot.** Because directories inside ignored trees are listed
individually, one created after generation is not enumerable until the profile
is rebuilt. Shortening the TTL narrows that window but cannot close it: a single
compound command (`pnpm test && eslint .`) creates the directories _after_ its
own profile was built. Two structural alternatives exist, neither adopted:
re-validating every recorded directory's mtime on a cache hit costs more than
regenerating, and denying ignored _files_ individually instead of the tree
prefix would make enumeration deterministic at the price of leaving a
just-created ignored file readable until the next rebuild.

## Linux backend

Linux has no sandbox that matches paths against patterns, as SBPL does.
`lib/bubblewrap.ts` therefore asks the access plan about the concrete paths
that exist when a command starts, and turns the answers into a mount layout
for [bubblewrap](https://github.com/containers/bubblewrap). It does this for
every command. Nothing is cached between commands, so `cacheTtlMs` has no
effect on Linux.

### How a command runs

1. The resolver scans for secret files, as described below, and computes the
   layout.
2. It writes the layout to a specification file in
   `~/.cache/opencode-secret-guard`, readable only by the user, and returns
   `secret-guard-launch --spec <file> -c` as the sandbox command.
3. The launcher reads and deletes the specification. It refuses a file that
   another user owns or that others can read.
4. It creates the placeholders for missing protected paths (see below).
5. It forks. The child enters a new user and mount namespace and applies the
   file layout with `open_tree`, `fsmount` and `move_mount`, parents first and
   without following symlinks: it pins the protected entries, covers the
   masked files and hides the hidden directories. It then builds the seccomp
   filter, sets `no_new_privs`, unsets `WSL_INTEROP` and executes bubblewrap.
6. bubblewrap creates new user, PID, IPC, UTS and mount namespaces, mounts a
   fresh `/proc` and `/dev`, binds the host root writable onto `/`, hides the
   host services, installs the filter and runs zsh. It
   shares the network namespace and refuses further user namespaces.
7. The parent stays in the host namespace and forwards signals. When the
   command ends, it quarantines watched paths, removes placeholders that no
   other launcher still needs, and exits with the command's status.

A mount made in the launcher's namespace becomes a locked mount in
bubblewrap's nested namespace, so the command cannot unmount it to reach the
entry underneath. The scan records the device and inode of each file it masks
and each directory it hides. The launcher opens every such path without
following symlinks and mounts onto the open descriptor only if the identity
still matches. A program outside the sandbox could otherwise rename a
secret's directory between the scan and the launch and leave the mask on an
empty path. A mismatch, or a missing path that has appeared, makes the
launcher refuse with "a protected path changed while the command was
prepared; retry" or "a protected path appeared while the command was
prepared; retry". The resolver refuses the same way when an entry it found
has gone before it writes the specification. A refused launch runs nothing,
so it quarantines nothing.

A command cannot move a secret itself: the masked file is a mount point, and
each directory between it and its scan root is pinned. Without those pins, a
command could rename a secret's directory back and forth while another
command's scan runs, and that scan would miss the secret. The identity check
covers only the entries the scan found. A secret created after the scan, or
moved by a program outside the sandbox while the scan runs, is covered by the
next command, as the differences below describe.

### Mount layout

| Plan decision                         | Mount                                                          |
| ------------------------------------- | -------------------------------------------------------------- |
| A file may not be read                | an empty read-only file (`<cache>/empty`) over it, the mask    |
| A directory may not be read           | an empty read-only directory over it, with a marker file       |
| An entry may be read but not replaced | the entry bound onto itself, read-only for files and trees      |
| A directory node may not be renamed   | the directory bound onto itself, its contents stay writable    |
| A protected path does not exist yet   | a placeholder, or a watch inside the repository                |

A hidden directory holds only `.secret-guard-hidden`, a file that says why the
directory looks empty: Git ignores it, it matches a secret pattern, it is a
`denyRoots` entry, the scan could not list it, its file system may match
names regardless of case, it is a Windows drive, or it holds host service
sockets, or it is a second mount of a protected tree (see below). Entries
that the plan allows inside a hidden directory are bound back: allowlisted
build output in an ignored tree, an `exemptRoots` entry, and the relaxation
group's `allowPaths`. The walk that finds allowlisted names in ignored trees
shares the budget of 4,096 directories with the macOS profile. Whatever lies
beyond the budget stays hidden. A restored entry keeps the write protection
the rules give it. A dependency in an ignored `.opencode`, for example, is
restored read-only. The guard's cache directory is restored into a hidden
directory that holds it, such as a `denyRoots` entry `~/.cache`, because the
launcher reads its markers there while it mounts.

A file bound back could not be replaced by a rename, because it would be a
mount point in a directory the command cannot write. So when an ignored
directory holds an allowed file, such as `coverage.out`, it is not hidden.
The directories that lead to the file stay in place and writable. Each of
their other entries is covered: a directory is hidden, a file masked and a
symlink pinned read-only. Each such directory that covers at least one entry
is pinned, so no command can rename it to a name Git does not ignore. One that
covers nothing, such as `reports/` holding only `junit.xml`, stays removable,
because its rename exposes nothing. Renaming an unignored parent can still
take a directory out of an anchored pattern such as `/pkg/build/`, as editing
`.gitignore` can (see [Profile structure](#profile-structure)). The
directories read this way share a budget of 4,096 listed entries per command.
Missing worktree-relative outputs need their real parent for creation, so
their paths can use another 4,096 entries. Beyond these limits the sandbox
hides the directory whole and binds back only existing allowed entries.
Create missing outputs in a plain terminal in that case.

A mount point cannot be renamed or removed, so a pinned entry fails with
`EBUSY` where macOS reports `EPERM`. No mount can cover a symlink, so a
Git-ignored or `denyRoots` symlink is pinned read-only instead of masked. It
keeps pointing where it did, and the rules for its target apply.

**Mount limit.** The kernel limits the mounts in one mount namespace to
`fs.mount-max`, 100,000 by default. bubblewrap copies the launcher's
namespace and binds `/` recursively inside the copy, so the layout and the
host's own mounts count twice there. The resolver counts the layout's mounts
and refuses a command that would exceed the limit. The refusal names the
directory whose entries need the most mounts. Ignored files that Git lists
one by one, such as 50,000 `*.log` files beside a tracked `logs/.gitkeep`,
reach the limit first. Ignoring the directory as a whole, as `logs/`, avoids
it, so the refusal suggests that when the directory lies in the repository,
and only a higher `fs.mount-max` otherwise. For the repository root itself,
it suggests moving such files into one directory and ignoring that. The count
leaves out host mounts beneath a pinned tree, which the pin copies too. The
margin of 1,000 mounts that the resolver keeps free covers them on ordinary
hosts.

**Placeholders.** A missing protected path, such as `~/.aws/credentials` or
`~/.config/opencode/opencode.json`, must stay missing, so the mount layout
needs an entry to mount on. Protected paths are the tamper targets and the
fixed credential paths in the home directory. A secret pattern names such a
path when it starts with `/`, contains only literal characters and at most
one group of literal alternatives, ends with `$` or `/`, and names a dot-file
or dot-directory: `/\.docker/config\.json$` names `~/.docker/config.json`, and
`/\.(aws|azure)/` names `~/.aws` and `~/.azure`. Tools outside the sandbox
write credentials there, so a command must not plant a symlink there that
leads them elsewhere. A pattern such as `/id_rsa$` or `\.pem$` names no fixed
path, and a command may create such a file wherever its directory is
writable. A relaxation group's `allowPaths` entry gets no placeholder for its
own commands. Outside the repository, the launcher creates a placeholder at
the first missing component. The placeholder is a symlink to
`/proc/secret-guard-placeholder`, a target that never exists, and is pinned
read-only. Other programs on the host can see it while the command runs, and
a tool that tries to create the path then fails. The launcher records every
placeholder in a registry in the cache directory,
guarded by a file lock. The last launcher to finish removes them. If a
launcher is killed before its cleanup, the next one that finishes removes its
placeholders. The ADR proposed mounting `/dev/null` on the missing path
instead. bubblewrap would then create that path on the host and leave it there
after the command, so the placeholder exists only for the command's duration.

A command could take search or write permission away from a directory it may
change, such as `~/.config/opencode` or `~/.docker`. The resolver could then
not check the protected path beneath it, or the launcher could not create the
placeholder, and the next command could restore the permission and create the
path. So when a directory the user owns keeps a protected path from being
checked or protected, the command is refused. The refusal names the directory
and the remedy, such as `chmod u+rx ~/.config/opencode`, to run from the
user's own terminal. A directory another user owns is skipped, because no
command can change it either.

**Watches.** Inside the repository, a placeholder would show up in
`git status`. A missing protected path there, such as `<repo>/.opencode`, is
watched instead. This also holds for a path the repository shows through a
bind mount. After the command, the launcher renames anything created there to
`<path>.secret-guard-quarantine-<time>-<random>`, prints a warning, and turns
exit status 0 into 1. The 16 random hexadecimal digits keep the command from
claiming the name in advance. The launcher walks to the path without following
symlinks. If the command removed search or write permission from a directory
on the way, the launcher grants it back through the directory's descriptor
for the check and the rename, and then restores the mode. If the path still
cannot be checked or moved, for example because an ancestor is now a symlink,
the launcher warns, names the path, and also turns exit status 0 into 1.
OpenCode therefore never loads a plugin a command created without a warning,
but the command could create it while it ran. A program outside the sandbox
that creates the path while the command runs has its file moved aside too. A
watched path that exists already when the launcher starts was created by
someone else after the scan, so the launcher refuses with "a protected path
appeared while the command was prepared; retry" and moves nothing. The
exception is another running command's placeholder. One path can be a
placeholder for one command and a watch for another, for example when
`~/.config/opencode` is itself a repository. The launcher then keeps that
placeholder as its own and pins it. If the launcher itself is killed with
`SIGKILL`, nothing is quarantined: the created path stays, and the next
command still treats it as protected.

A zsh startup file, `~/.zshenv` or `$ZDOTDIR/.zshenv`, gets a placeholder even
inside the repository. A shell the user starts outside the sandbox while the
command runs would read a startup file the command created before the
launcher could move it aside.

### Scan

The scan finds the files and directories a secret pattern may match. The
roots are the repository (or the working directory outside a repository),
`$HOME`, the temporary directories (`$TMPDIR`, `/tmp`, `/var/tmp`) and
`cleanupRoot`, without duplicates. The launcher's `--scan` mode walks them in
parallel. It skips directories that are already hidden and the
`scanExcludedRoots` trees, by default the package caches `~/go/pkg/mod`,
`~/.npm`, `~/.cache`, `~/.m2` and `~/.gradle`. A secret file inside an
excluded tree stays readable. Only Linux reads `scanExcludedRoots`.

The walk compares each path with literal substrings taken from the secret
patterns and reports only the paths that may match. `lib/bubblewrap.ts`
decides every reported path with the real access plan. A directory that a
pattern covers as a whole, such as `~/.ssh/`, is not walked. If the real
pattern does not match it after all, the resolver scans it separately. Git
tracking makes no difference: a tracked `.env` is masked like an untracked
one, and the tracked Helm-template exception applies as on macOS.

The scan also checks each file system. A directory on a file system whose
lookup is case-insensitive (ext4 casefold) or unknown, such as WSL's 9p
mounts, could open a secret under another spelling. Such a directory is
hidden. If it is the repository, the working directory, the home directory
or a temporary directory, or contains the repository or the working
directory, the command is refused with the remedy: move the checkout to a
Linux file system or use `files-only`. Any other directory restored inside a
hidden one, such as an `exemptRoots` or `allowPaths` entry on a Windows
drive, is only hidden. A directory the scan cannot list is hidden for the
same reason, and refused when it contains the working directory.

**Second mounts.** Masks cover paths, so a second mount of the same file
system shows the files without them. WSLg, for example, mounts the root file
system again at `/mnt/wslg/distro` and the runtime directory at
`/mnt/wslg/run/user/$UID`, whose session bus would start any program outside
the sandbox through `systemd-run --user`. The resolver reads
`/proc/self/mountinfo` and finds, for each scan root, `denyRoots` entry and
hidden service directory, every other mount of the same device that shows
it or a mount beneath it. The two paths are the usual path and the alias.
It also looks up the tamper targets and the service sockets that lie outside
the hidden service directories. An alias of a tamper target, such as a tool
directory on `PATH` bound from `/srv/tools`, is pinned read-only. An alias of
a service socket is masked.

- **Both paths inside the scan roots,** such as `~/.ssh` bind-mounted from
  `~/persist/ssh`, or `~/work` from `~/data/work`. The policy's path rules
  match only one of the paths. A key in `~/persist/ssh` matches no `.ssh`
  pattern there, and OpenCode's configuration bound from
  `~/dotfiles/opencode` matches no tamper target there. So every decision
  follows the file to the other path: each mask, hidden directory and
  read-only pin applies at both. A hidden directory or read-only pin that
  holds one end of the bind mount, such as a `denyRoots` entry, covers the
  other end whole: a directory is hidden, a file is masked, and a symlink is
  pinned read-only. An entry restored inside a hidden directory stays hidden
  unless the rules let both paths read it, so an `exemptRoots` entry named by
  one path only is not restored. A relaxation group's `allowPaths` entry
  likewise opens a file only if the rules open it at both paths. With `~/.ssh`
  bound from `~/persist/ssh`, for example, the `ssh` group reads a key as
  empty, because the key's name matches a secret pattern at `~/persist/ssh`.
  A plain pin needs no copy, since a mount point cannot be renamed through any
  path that shows it. Neither path is hidden as an alias, and a command may
  run at either. Both are scanned. The resolver follows a chain of up to four
  bind mounts from a path and refuses a longer one.
- **Otherwise,** the alias is hidden as a whole, with the scan roots inside it
  restored. This covers WSLg's second mounts, the source of a bind mount
  outside the scan roots, such as `/persist/ssh` for `~/.ssh`, and a second
  mount of a `denyRoots` entry or a service directory. A working directory
  inside such an alias is refused, and the refusal names the same directory
  at the usual path: the repository's ignore list and protected paths would
  apply only there, not at the alias the command could also reach.

**Windows drives.** WSL mounts Windows drives such as `/mnt/c` outside every
scan root, so a secret on them, such as `/mnt/c/Users/<you>/.ssh/id_rsa`,
would stay readable. Every drvfs mount is hidden as a whole. A command
cannot read or write Windows files. Windows programs on `PATH` cannot start
either, since they live on the hidden drive. An `exemptRoots` entry on a
drive stays hidden too, because the scan cannot check the drive's file
system. OpenCode's file tools still reach it. Binding such an entry back
without a scan is tracked in #79.

### Isolation beyond files

- **seccomp.** The filter covers the native architecture and the compatibility
  architectures the kernel accepts (`x86` and `x32` on `x86_64`, `arm` on
  `aarch64`). The launcher does not build on other architectures. It denies
  `io_uring`, the kernel keyring, `perf_event_open`, `socketcall`, `AF_VSOCK`
  sockets, and `clone` or `unshare` with a new user namespace. `clone3`
  returns `ENOSYS`, so the C library falls back to `clone`, whose flags the
  filter can read. The deletion worker's filter also blocks creation, data
  writes, truncation, renames, links, and changes to modes, owners, times and
  extended attributes.
- **Host services.** Unix sockets on the file system reach services outside
  the sandbox. The layout hides `/run/user/$UID` (the user's systemd, D-Bus
  session bus, keyring, GnuPG agent, Wayland, and the sockets of Rex and
  zellij), the system bus, the Docker, Podman, containerd and snapd sockets,
  `$DOCKER_HOST` and the SSH agent. It also hides the terminal multiplexers'
  sockets, whose servers run any command they are sent outside the sandbox:
  `${TMUX_TMPDIR:-/tmp}/tmux-$UID`, the socket `$TMUX` names, and screen's
  `$SCREENDIR`, `/run/screen/S-$USER`, `/tmp/screens/S-$USER` and `~/.screen`.
  A relaxation group's `allowSockets` binds a socket back for its own commands.
  The default `ssh` group keeps `$SSH_AUTH_SOCK` and
  `$XDG_RUNTIME_DIR/gnupg`. No default group opens a multiplexer: access to
  its socket equals running unsandboxed. The README shows a group for tmux and
  Rex that OpenCode's `ask` permission guards. A socket elsewhere, such as one
  a program creates under `/tmp`, stays reachable. Landlock ABI 6 (Linux 6.12)
  also scopes abstract Unix sockets to the sandbox. On older kernels, abstract
  sockets in the shared network namespace stay reachable.
- **WSL2.** Windows interop runs a Windows program through a socket under
  `/run/WSL` or the one `WSL_INTEROP` names. The layout hides `/run/WSL`, the
  launcher unsets `WSL_INTEROP`, and the filter denies `AF_VSOCK`. Each of the
  first and last measures blocks interop on its own.
- **Network.** The network namespace is shared, so HTTPS, `git` and package
  managers work as on macOS.

`probe()` runs `secret-guard-launch --probe` once per process. It refuses WSL1
and names what is missing: bubblewrap, zsh, seccomp, unprivileged user
namespaces, the permission to mount in one, `open_tree`/`move_mount` (Linux
5.2) or `mount_setattr` (Linux 5.12). Ubuntu 23.10 and later create user
namespaces but let only programs with an AppArmor profile mount in them, so
the probe fails there until `kernel.apparmor_restrict_unprivileged_userns` is
0 or AppArmor profiles cover both the store's bubblewrap and
`secret-guard-launch`, which mounts the file layout in its own namespace.

### Differences from macOS

- A secret file created while a command runs stays readable for the rest of
  that command. The next command masks it.
- A file outside every scan root stays readable unless `denyRoots` covers it.
  macOS denies a secret pattern wherever it matches. A secret in a
  `scanExcludedRoots` tree also stays readable.
- A masked file reads as empty with exit status 0, and `stat` shows the empty
  file's size, mode and times.
- A new file matching an unanchored secret pattern, such as `x.env`, can be
  created and read until the command ends. A fixed credential path in the
  home directory, such as `~/.aws/credentials` or `~/.docker/config.json`,
  cannot be created.
- A new ignored file in a visible directory stays visible for the rest of the
  command.
- Git-ignored paths are read-only: an ignored directory is empty and read-only,
  and an ignored file is masked. macOS denies only their reads. An ignored
  directory that leads to an allowed file stays writable, and lists its
  covered entries. Builds that
  write ignored output must list it in `artifactAllowlist`. An exception such
  as `.env.example` inside an ignored directory stays hidden.
- A hidden directory lists as empty apart from its marker. macOS lets
  `ls` list an ignored directory.
- Pinned directory nodes fail renames with `EBUSY` instead of `EPERM`. Every
  directory that leads from a scan root to a secret is pinned, so a command
  cannot rename it. macOS allows that rename.
- A file cannot be renamed into or out of a pinned directory, or a directory
  restored inside a hidden one, because the two sides lie on different mounts.
  `rename` fails with `EXDEV`, and `mv` falls back to copying and deleting.
- Placeholders for missing protected paths appear on the host while a command
  runs. A protected path a command creates inside the repository is renamed
  afterwards, and the command fails. A command is refused when a directory
  the user owns keeps a protected path from being checked or protected.
- Windows drives, the user runtime directory, container and system bus
  sockets, terminal multiplexer sockets and the SSH agent are hidden. macOS
  allows Unix sockets. Second
  mounts of protected trees, such as WSLg's `/mnt/wslg/distro`, are hidden
  too. A bind mount within the scan roots stays visible at both paths, with
  the stricter rules of the two applied at each.
- A checkout on a case-insensitive, unknown or unlistable file system is
  refused. So is a command whose layout would exceed `fs.mount-max`.
- A setuid binary runs without gaining privilege. macOS refuses to run it.
- `cleanup_temp` deletes the ordinary contents of a directory whose own name
  matches a secret pattern, such as `.env/`, and keeps the directory. macOS
  keeps the directory and its contents.

### Measurements

Measured on WSL2 (kernel 6.18, 24 threads) with the installed package, for
`true` run five times through `opencode-secret-guard`:

| Case                                                                 | Latency    | Mounts inside (host) |
| -------------------------------------------------------------------- | ---------- | -------------------- |
| This repository; a home of 2.0 million entries, 0.63 million scanned | 375–450 ms | 924 (51)             |
| A repository whose allowlisted `node_modules` has 72,540 entries     | 375–400 ms | 919 (51)             |
| A repository with 3,000 `.env` files and 200 ignored directories     | 650–720 ms | 7,119 (51)           |
| A checkout on `/mnt/c`                                               | 395 ms     | refused              |
| This repository with a policy that names three paths on `/mnt/c`    | 590–630 ms | not measured         |

The first command after a cold file cache took 1.5 s. Each `denyRoots` or
`exemptRoots` entry on a Windows drive costs time, because every lookup on
the drive is slow: the three entries in the last case add about 180 ms. The
resolver accounts for almost all of the latency; `bun` itself starts in 5 ms,
so the scan and Git's ignored-path list dominate. The allowlisted dependency
tree adds no mounts and no measurable latency, because it stays visible and
writable. Each masked secret also pins the directories between it and its
scan root, so the 3,000 `.env` files, each in its own directory, take 6,000
mounts. A Windows drive costs a tmpfs, a marker and a remount, whatever it
holds. Each mount adds about 0.04 ms. The launcher closes each entry's
descriptors once the entry is mounted, so the descriptor count does not grow
with the layout.

## Renames and hard links

Path rules match the path at the time of the operation. A rename is checked as
`file-write*` on the source path, so a file under a protected name cannot be
moved out: `mv ~/.kube/config /tmp/c` fails. The _directory_ carrying the name
is another matter — `/\.kube/` has a trailing slash and never matches
`~/.kube` itself, so `mv ~/.kube ~/k2` used to succeed and leave `~/k2/config`
under a name no rule matched. `mv ~/.config ~/c2` did the same to
`~/.config/gcloud`, one level up.

Step 5 closes this. Every secret pattern ending in `/` yields a
directory-node deny (`/\.kube$`), and every `denyRoots` entry and every
relaxation `allowPaths` entry yields a literal deny on the node and on each
ancestor below `$HOME` (`~/.config` for `~/.config/gcloud`). The user cannot
rename `$HOME` anyway. It is emitted before the relaxation, so a group may
still rename its own directory — `kubectl` that rotates `~/.kube` keeps
working — and it denies writes only, so `ls ~/.config` and creating a sibling
under a protected ancestor are unaffected.

Steps 5 and 11 distinguish direct targets from directories protected only as
ancestors. On macOS 27.2.1, denying `file-write-data` on a directory made
`access(W_OK)` fail even though creating a file inside it succeeded. Gradle 9
then rejected the repository root before running a task (issue #61).
For ancestor directories the profile denies creation, unlinking, mounting and
unmounting at that path, plus changes to permissions, ownership, ACLs, flags and extended
attributes. Timestamp changes remain possible. A non-directory at the same
path still gets `file-write*`. These rules never grant access, so a direct
target such as `<repo>/.opencode` keeps its full protection even when it is
also an ancestor. Linux already pins these directories without making their
contents read-only.

Hard links need no rule of their own: the kernel checks `file-link` against the
source, and the pattern deny already covers it. The suite asserts this rather
than assuming it.

## Tamper protection

Everything OpenCode loads and runs at its next start is a way to disable the
guard for every later command: `opencode.json` names the shell and the plugins;
`~/.config/opencode/plugins/` and `<repo>/.opencode/plugins/` are executed
unsandboxed; a `package.json` beside them makes OpenCode run `bun install`,
and `~/.cache/opencode/node_modules/` is where that lands. The policy file and
this package are the guard itself. User-writable `PATH` directories are the
same hole one hop removed: the unsandboxed resolver, OpenCode and its
formatters spawn programs by name, and a `git` planted in `/opt/homebrew/bin`
runs with no profile at all. `~/.zshenv` is the same hole one level down: the
wrapper hands every command to `/bin/zsh -c`, which sources that file first, so
a function left there named after a credential binary would be handed that
binary's relaxation by the next command. `.zshrc` and `.zprofile` are read only
by interactive and login shells, which the wrapper never starts, and stay
editable. Starting zsh with `-f` still reads `/etc/zshenv`, but disables RCS.
nix-darwin gates its environment setup there on RCS, so `-f` can skip the
`PATH` setup commands need. Protecting the user startup file preserves it.

Step 11 denies `file-write*` on all of these, last, after the exemptions — no
`exemptRoots` entry may reopen them. Literal files (`opencode.json`,
`package.json`, the policy, `~/.zshenv`) and whole trees (plugin and tool
directories, the cache, `~/.local/share/opencode/bin`, this package, every
writable `PATH` entry outside the repository). Every directory node on the way
to one of these is a literal too — `~/.config/opencode`, `<repo>/.opencode`,
`~/.local/share/opencode`, `~/.zplug` for `~/.zplug/bin`, up to `/` — because
a rule matches the path at the time of the operation: rename the parent, put
a symlink in its place, and OpenCode would load whatever the link points at.
A protected node cannot be renamed, deleted or replaced; writing beside a
protected child under it is unaffected. `PATH` entries inside the repository
(`node_modules/.bin`, direnv shims) and relative ones (which mean the working
directory, the repository) stay writable; a project cannot be protected from
itself. Reads
are never affected, and prompts, skills and commands stay editable — they are
text for the model, not code OpenCode executes.

Each target is protected at the path it is named by *and* at the path it
resolves to. Home Manager installs every file it manages as a symlink into the
store, so `~/.config/opencode/secret-guard.json` — the policy this whole
boundary is derived from — is a link. Unlinking, renaming or replacing a link
operates on the link, not on its destination: a rule naming only the resolved
path would leave the store copy immutable (it already is, for a different
reason) while the link beside it decided which policy the next command was
judged by, including its `tools.git`, which the unsandboxed resolver spawns. A
`PATH` entry that is a symlink is kept for the same reason even when what it
points at cannot be written.

The set depends on `PATH`, which differs between invocations (direnv,
per-project shells), so it is part of the profile cache key. The file-tool
predicate mirrors it for `write`, `edit` and `patch` only; `read` is
untouched. The kernel suite writes `TAMPER` at each target through the
generated profile and asserts the file did not change.

A protected `PATH` entry is a directory of links. A rule matches the file a
write lands on, so writing through `/opt/homebrew/bin/opencode` changes the
keg it points into, and no rule covers that keg. `writeProtectedRoots` names
such trees: the stable Cellar directory (`/opt/homebrew/Cellar/opencode`, so
versions installed later are covered), its `opt` and `bin` links, and an app
bundle outside `PATH` such as `/Applications/OpenCode.app`. They join the set
above unchanged: protected at both spellings, their ancestors made literal, and
denied last. A root that does not exist yet is accepted, so the policy loads
before the first installation. Only the configured trees are covered; other
programs that a `PATH` link leads to, and the libraries and interpreters they
load, are not. In `files-only` mode the roots bind the file tools only.

Trust stores join the set for a different reason. Homebrew's OpenSSL, and the
Node built on it, load their roots from `/opt/homebrew/etc/ca-certificates/cert.pem`,
so a secret exception makes that file readable. An exception grants writes as
well, and unlike `/private/etc/ssl/cert.pem` this bundle is user-owned: a
command could add a root that every Homebrew OpenSSL and Node process then
trusts. `HOMEBREW_CA_DIRECTORY` in `src/tamper.ts` protects the directory in
code, not through `writeProtectedRoots`, so a policy that replaces that key
cannot make the bundle writable.

On case-insensitive volumes, file tools allow a read when the path resolves to
the existing Homebrew or system CA bundle and the policy includes that bundle's
exact exception. A symlink to the bundle qualifies. A different `cert.pem` does
not. Deny roots still take precedence.

The cost is that `brew install`, `npm i -g` and anything else that writes into
a `PATH` directory fails from the agent shell. The denial reaches the command
as a bare `operation not permitted`, so the wrapper names the relevant rule
when such a command fails.

## Refused invocations

A relaxed binary can be asked to print what it is trusted to use. `gh auth
token`, `aws eks get-token`, `kubectl config view --raw`, `kubectl get secret
… -o yaml`, `security find-generic-password -w`: no profile makes these safe,
because the secret is the command's stdout. `secretPrintingCommands` lists them
as a binary plus per-word patterns, each matched in full against some word of
the invocation, and the default ships rules across the cloud CLIs, kubectl,
argocd, the forge CLIs, git credential helpers, npm, the macOS keychain,
1Password, Vault, Terraform outputs, sops, age, gpg, and talosctl.

A rule names the invocations whose output *is* the credential, not every
invocation of a sensitive resource: `kubectl get secrets -o name` and `-o wide`
list names and types, so the rule matches only the output formats that render
`.data` — `yaml`, `json`, `jsonpath=…`, `go-template=…`, `custom-columns=…`.
Bare `kubectl get secrets` was never matched. Where a host disagrees with a
shipped rule — a repository whose ordinary work is `sops -d` — the Home Manager
module's `removeSecretPrintingCommands` drops that rule before the additions are
appended, so the rest of the list, and upstream additions to it, keep applying.
Removing a rule is a decision to let that output reach the agent's context.

The scan is deliberately more eager than the group scan: it splits on
parentheses and backticks too, unwraps `sudo`, `env`, `xargs`, `timeout` and
friends (skipping their options), and recurses into `sh -c '…'` and `eval`.
Over-matching here only refuses more, whereas over-unwrapping in the group scan
would grant more. Prose stays untouched: in `git commit -m "gh auth token is
refused"` the binary is `git` and the quoted string is a single word, so no
rule's words appear, and `echo 'aws eks get-token'` is one quoted word.

A heredoc body is the exception that had to be made explicit. It is stdin text
for the next command, but the scan splits on newlines and backticks, so a line
of a commit message written with `git commit -F - <<'EOF'` parsed as the
invocation it described — documenting this guard from inside it was impossible.
The body is dropped only when every segment is a known text consumer: `cat`
or `git commit` reading its message with `-F -`, `-F-`, `--file -` or
`--file=-`. Other consumers remain scanned, including shells, wrappers such
as `env sh`, and remote execution through `ssh`. A heredoc `stripHeredocs`
cannot understand also keeps its body in the scan.

The scan sees lexical words, and zsh builds words at run time. `gh $'auth'
$'token'` and `gh ${:-auth} ${:-token}` contain neither `auth` nor `token`
until zsh expands them, so they would slip past the scan while still resolving
to the `ssh` group. The group scan therefore treats every `$` as opaque unless
it is a plain `$NAME`, `${NAME}`, a positional or `$?`-style special: those
values come from the environment OpenCode passed, which the command cannot
choose for itself (an assignment or `export` segment belongs to no group). The
one exception is `$_`, the previous segment's last word, which an inert
`echo auth` would set. Every other form runs strict, where the credential file
is denied and the variable scrubbed, so the refusal scan is a courtesy on top
of a boundary rather than the boundary itself.

Both the configured shell and the plugin's before-call hook (`tool.execute.before`
on V1, `execute.before` on V2) refuse, with one message naming the invocation.
The hook covers `files-only` mode, where no wrapper backs the plugin, and gives
a clear error before anything runs.

## Setuid binaries

`sandbox-exec` does not run setuid programs: `ps`, `top`, `sudo`, `su`,
`crontab`, `at` and `traceroute` fail with `operation not permitted`. This is
the kernel's rule, not the profile's, and there is no allow for it. `pgrep`,
`pkill`, `lsof` and `netstat` are not setuid and work. The agent-facing
guidance and failure hint name substitutes. The hint is conditional because
the command may have failed before reaching the named binary. It still appears
on status 127, which zsh uses for a sandbox-denied executable as well as a
missing one. `ping` is not setuid on current macOS and gets no such hint.

On Linux, `no_new_privs` keeps a setuid program from gaining privilege, but it
still runs. `ps` and `top` work, and `sudo` fails with its own message. The
Linux backend's `blocksSetuid` is false, so the wrapper gives no setuid hint
there. `ps` lists only the sandbox's own processes, because the command runs
in a new PID namespace.

## Per-binary relaxation

`~/.ssh`, `~/.aws`, `~/.kube` and friends are exactly the files the agent must
be able to read _indirectly_ — denying them outright breaks git-over-SSH,
`kubectl`, `aws`, and `terraform`. Each group re-allows only its own paths:

| Group   | Binaries                                                  | Re-allows                                                             | Keeps in env                    |
| ------- | --------------------------------------------------------- | --------------------------------------------------------------------- | ------------------------------- |
| `ssh`   | `git`, `ssh`, `scp`, `rsync`, `gh`, `glab`, `fj`, `jj`, … | `~/.ssh`, `~/.gnupg`, `~/.git-credentials`, `~/.netrc`, `~/.config/gh`, `~/.config/hub`, `~/.config/glab-cli`, `~/.config/fj`, … | `GH_TOKEN`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, … |
| `kube`  | `kubectl`, `helm`, `k9s`, `stern`, `flux`, `argocd`, …    | `~/.kube`                                                             | —                               |
| `aws`   | `aws`, `terraform`, `tofu`, `terragrunt`, `packer`, `sam` | `~/.aws`, `~/.terraform.d/credentials.tfrc.json`                      | `AWS_*`                         |
| `oci`   | `docker`, `podman`, `nerdctl`, `skopeo`, `crane`          | `~/.docker`                                                           | —                               |
| `npm`   | `npm`, `pnpm`, `yarn`, `bun`, `npx`                       | `~/.npmrc`                                                            | `NPM_TOKEN`, `NODE_AUTH_TOKEN`  |
| `gcp`   | `gcloud`, `gsutil`                                        | `~/.config/gcloud`                                                    | `GOOGLE_*`, `CLOUDSDK_*`        |
| `azure` | `az`                                                      | `~/.azure`                                                            | `AZURE_*`, `ARM_*`              |
| `ansible` | `ansible`, `ansible-playbook`, `ansible-inventory`      | `~/.ssh`                                                              | —                               |
| `talos` | `talosctl`                                                | `~/.talos`                                                            | —                               |

This is a credential-scoping boundary, not a capability sandbox for the group
binary itself. Once selected, the binary and its subprocesses can read that
group's paths; for example, a deliberately constructed `git diff` can ask git
to print a private-key file, and tools like `ansible` or `helmfile` can execute
repository-defined hooks or inventory scripts under their group's credentials. The resolver prevents unrelated shell segments,
expansions, filters, and injected environment options from inheriting that
access, but it cannot prove the semantic intent of every argument accepted by
git, kubectl, helm, and the other credential clients. User intent and OpenCode
ask permissions remain the control for deliberately dangerous invocations. The
opt-in `auto` [permission reviewer](permission-review.md) can replace an
eligible ask confirmation with a model-based approval; it cannot override a
deterministic deny or the sandbox.

A group applies **only when every segment of the command invokes one of its
binaries, a skippable builtin, or a filter that cannot open a file**. This closes
the compound-command hole by construction rather than by pattern matching:

```sh
kubectl get pods                      # kube group   -> ~/.kube readable
kubectl version && cat ~/.kube/config # `cat` names a path
                                      #   -> strict profile -> denied
kubectl get pods | cat                # `cat` reads only stdin -> kube group
kubectl get crd | rg gateway.networking.k8s.io
                                      # `rg` searches only stdin -> kube group
```

Command substitution, backticks, process substitution (including zsh's `=(…)`
file form), zsh evaluation flags/glob qualifiers, subshells, and unbalanced
quoting all force the strict profile. Leading environment assignments do too:
variables such as `GIT_SSH_COMMAND`, `GIT_EXTERNAL_DIFF`, and
`RIPGREP_CONFIG_PATH` can inject programs or options that the argument scan
cannot see. `rtk`, `command`, `builtin`, `nohup`, and `time` are
unwrapped first; `sudo` and `xargs` deliberately are not, so they fall through to
strict.

The substitution scan is **quote-aware**, because the same characters are
ordinary text nearly everywhere they appear. Judged per region, matching zsh:

| region            | `` ` `` and `$(`  | `<(`, `>(`, `=(`, and zsh evaluation forms |
| ----------------- | ----------------- | ------------------------------------------ |
| unquoted          | expands → strict  | expands → strict                           |
| double-quoted     | expands → strict  | literal → allowed                          |
| single-quoted     | literal → allowed | literal → allowed                          |
| backslash-escaped | literal → allowed | literal → allowed                          |

So a commit message may contain backticks — ``git commit -m 'fix `2>&1`'`` and
`git commit -m "fix \`2>&1\`"`both keep their group — while`git commit -m "$(cat ~/.ssh/id_ed25519)"`still runs strict. Verified against`/bin/zsh`: the escaped forms print literally and execute nothing, the unescaped
form runs.

`eval`, `exec`, `source`, and `.` are **not** pattern-matched. They only run
something when they lead a segment, and there they are simply the segment's
binary, which belongs to no group — the ordinary rule already returns strict.
Matching them as text only ever misfired on prose: `git commit -m "refactor eval
handling"` and even `git push origin source-maps` used to run strict, the latter
because `-` is a word boundary.

`cd`, `pushd`, `popd`, `sleep`, `echo`, `printf`, `true`, `false`, and `:` are skipped
instead: they cannot open a file, so they can neither read nor write what the
relaxation grants. Without that, `cd repo && git commit` runs strict and fails
deep inside git — as a gpg error about `~/.gnupg`, which names neither the guard
nor the cause. `git log; echo done` and `git status || true` failed the same
way. A segment containing `<` or `>` is never skipped, since a redirection can
create or truncate a file even from a builtin.

A builtin that expands a variable is judged against the group that resolves.
`aws --version && echo $AWS_SECRET_ACCESS_KEY` would print the variable the
`aws` group keeps in the environment, so it costs the group and strict scrubs
the variable. Every other name is either scrubbed before the command starts or
was never a credential, so printing it costs nothing and `echo $PWD && git
status` keeps its group — the shape is too common to spend a relaxation on. The
names are collected while the segments are scanned and matched against the
group's `allowEnvironment` once the group is known, because the same `echo` is
harmless beside `kubectl` and a leak beside `aws`. Only plain forms are
collected: anything else is an opaque construct, which has already forced
strict.

`cat`, `head`, `tail`, `wc`, `sort`, `uniq`, `tr`, `nl`, `rev`, `column`,
`cut`, `paste`, `fold`, `base64`, `xxd` and the checksum tools are skipped
**conditionally**. Their stdin is the previous segment's stdout, which the
caller could already read, so they add no reach of their own — but they can
open a file when given one. A segment is therefore only skipped when every
argument is a number or number list (`tail -n 30`, `cut -f 2,4-6`), a flag with
no `/`, `~`, or `=` in it that is not a file option (`base64 -i`, `sort -o`,
`shasum -c`, `xxd -r`, attached or separate), or a one-character delimiter
(`cut -d' '`, `sort -t:`). `cat ~/.ssh/id_ed25519`, `cat pubring.kbx`,
`sort -oout`, `base64 -i key.pem` and `cat < ~/.ssh/id_ed25519` all fail that
test and keep the strict profile. The redirection check is quote-aware, so `rg 'a>b'` is
not a redirection.

`awk` is skipped as a direct pipe consumer when it has exactly one program
operand, no `-f`, and a program that neither redirects a `print`, pipes, nor
calls `getline`, `system`, `close` or `fflush`, nor reads `ENVIRON`. `NR>1` is a comparison, not a
redirection; `{print > "x"}` is. `-F` and `-v` are accepted since their values
cannot name a file awk would open.

`rg`, `grep`, and `jq` are skipped **conditionally** too, but only as direct
pipe consumers: `kubectl get pods | rg gateway` keeps the kube group, while
`kubectl get pods && rg gateway` runs strict because rg would search the
working tree. They must have exactly their pattern/filter operands and no file
operands, recursive/files modes, leading environment assignments, or
path-bearing options (`-f`/`--file`, `--ignore-file`, `--pre`,
`--exclude-from`, jq's `--slurpfile`/`--rawfile`/`-L`). `--` also keeps the
command strict because operands after it may start with a dash and cannot be
distinguished safely. jq's `--arg`/`--argjson` value pairs are consumed as
values, so `kubectl get -o json | jq --arg p x '.items[]'` keeps the kube
group while `jq . ~/.kube/config` does not.

A file search cannot safely stay in the same compound command: a path that
looks harmless may be a parent directory or may be resolved after `cd`, and a
relaxed search process can then descend into the credential directory. Use two
shell calls instead: write to `/tmp/opencode/`, then search the
file separately under the strict profile.

`tee` and `sed` are excluded because they write files (`sed -i`, `sed w`) or run
commands (`sed e`); `less` because `LESSOPEN` lets it run a preprocessor.

Falling back to strict is always safe but not always obvious. A **heredoc** used
to do it: the segment scanner splits on newlines, so the body read as a list of
commands that belong to no group, and a subject such as `fix(policy): …` read
as a subshell. Bodies are now stripped before either scan. Behind a quoted
delimiter (`<<'EOF'`) the body is literal stdin text — the same reach as
`echo '…' | git`, which was already allowed. Behind an unquoted delimiter zsh
expands `$…` and backticks inside the body even when they sit in single quotes
(verified against `/bin/zsh`), so such a body keeps its group only when it
contains neither character. A missing terminator, a terminator with trailing
text, or two heredocs on one line still run strict. A long commit message never
needed a heredoc anyway: newlines inside quotes are not boundaries, so
`git commit -m "…"` spanning many lines keeps its group.

Redirection operators are **not** segment boundaries even though they contain
`&`: `2>&1`, `>&2`, and `&>file` stay inside their segment. Splitting there used
to invent a segment named `1`, which belongs to no group, so every git or ssh
command carrying `2>&1` silently ran strict.

## Layer 2: file tools

`read`, `write`, `edit`, `patch`, `list`, `glob`, and `grep` run the same
predicate. V1's `lsp` and V2's browser file upload, drop and preview tools also
use it for reads. V1 filters search text; V2 filters structured entries and
rebuilds the text. The adapters are described below.
A patch tool (`apply_patch` on V1, `patch` on V2) is classified against
every path named by an `Add File`, `Update File`, `Delete File` or `Move to`
header, so a patch cannot write a file its own path argument would refuse. The
predicate mirrors the
profile's ordering, resolves each target's _own_ repository root, and defaults
to **allow** for a path that falls under no rule, such as a hit outside the
current project — the opposite of the `opencode-ignore` plugin it replaces,
which defaulted to dropping and silently lost every one of those. A path whose
classification *fails* is denied.

The predicate takes the operation: `write`, `edit` and `patch` additionally
consult the tamper-protected set, so the model cannot edit `opencode.json` or
drop a file into `.opencode/plugins/` through a file tool any more than through
a command. `read` is unaffected by that set.

Ignored _directories_ classify as allow so `list` can enumerate them, matching
the profile; the files inside them stay denied.

This layer is the _only_ gate for the file tools — they run inside opencode's
process and never touch `sandbox-exec` — so it is on the hot path of every
search. Verdicts for a whole result set are resolved by `classifyPaths`, which
issues one `git check-ignore -z --stdin` per repository instead of one per
result; at ~11 ms a spawn, a hundred hits took over a second before. Repository
roots are found by walking up for a `.git` entry rather than spawning
`git rev-parse`. A unit test asserts the batch and single-path predicates return
identical verdicts, so the fast path cannot drift from the audited one.

### Two hosts, one policy

`src/guard.ts` checks tool calls for both hosts. `src/v1.ts` and `src/v2.ts`
translate host events and filter their different search formats.

| Concern        | V1 (`src/v1.ts`)                         | V2 (`src/v2.ts`)                               |
| -------------- | ---------------------------------------- | ---------------------------------------------- |
| Entry          | `server(input)`                          | `setup(ctx)`                                   |
| Shell check    | `config` validation, then a `bash` gate  | `shell` `create.before`, on every shell        |
| Before a call  | `tool.execute.before(input, output)`     | `tool` `execute.before(event)`                 |
| Filter results | parse and rebuild the `output` string    | filter structured `output`, rebuild text       |
| Base directory | `directory` passed to `server`           | `ctx.location.directory`                       |
| `cleanup_temp` | registered when configured              | registered when configured, from V2 2.0.29     |

Relative tool paths resolve against the host's directory, never the process's.
The shared call check classifies a leading `~` both literally and expanded,
because V1 leaves it literal and V2 expands it. Without an absolute host
directory, the adapters still start but refuse relative paths and all search
results. Absolute paths can still be checked.

The guard refuses file calls with unreadable arguments and withholds search
results it cannot check. Classification failures deny the affected paths.
V2's `read` may substitute a canonically equal sibling for a missing name,
normalizing NFC, no-break spaces and curly quotes. The guard checks those
siblings too.

V1's text parser lives in `src/v1.ts`. It reads the actual after-hook arguments
rather than retaining before-hook arguments in a map. Supported V1 hosts emit
absolute search paths; the relative-path fallback resolves against the search
root with literal `~` semantics. Grep parsing keeps the current file across
blank lines because ripgrep match text retains its trailing newline. It checks
file groups and match counts, withholds malformed or uncheckable output, and
rebuilds summaries and counts from the surviving results.

V2 filters structured entries, then rebuilds text and counts from the survivors.
It does not parse paths out of text, so a newline in a directory name cannot
hide a file group. Its `execute.after` hook has no failure channel; it replaces
unrecognized or uncheckable results with a notice, regardless of status.

Both hosts log plugin startup failures and continue. The entry point therefore
catches its own startup errors and installs refusing hooks. A plugin path that
does not load still leaves file tools unguarded; only the configured shell
wrapper remains in effect.

In `shell+files` mode, V1 refuses `bash` until the `config` hook successfully
validates the shell. A failed revalidation clears that state. The before-hook
also requires the wrapper file to remain present as defense in depth. V1
resolves its shell during `Tool.init`, not on every command. V2 validates the
resolved shell on every `create.before` event, before a fallback shell can run.

Neither host gives plugins control over hook order. V2 pins `event.tool`,
`event.input` and the shell event's `shell` with accessors that recheck later
assignments. Guarded inputs are frozen copies, so in-place changes throw and
getters cannot change the checked value. Unguarded inputs remain mutable.
V2's built-in input hooks and rtk run before user plugins and assign new inputs
rather than mutating checked inputs in place.
The shell environment stays writable because V2 sets it after the hooks.
V1 does not pin calls; later hooks can change their arguments.

Wrapping executors with `tool.transform` would also catch request-shaping
aliases, but V2's Promise adapter runs wrapped executors through `Effect.promise`.
That turns ordinary tool failures into defects, breaking `execute.after` error
events and the Plan agent's rewrite of refused edits. The guard therefore uses
hooks. Plugins that rename tools through request shaping, replace executors or
read files themselves remain outside this protection. Plugins run unsandboxed
and can also redirect wrapper inputs through its environment.

See [V2 migration](v2-migration.md) for source versions, compatibility details
and live verification evidence.

## Roots

`denyRoots` (for example `~/.config/secrets`, or a notes vault) are opaque:
`subpath` denies block `readdir` too, so the directory cannot even be listed.
`exemptRoots` is emitted _after_ them, which is what lets a readable subtree sit
inside an unreadable parent — a memory directory inside an otherwise private
vault, say.

This hardens a boundary that was previously enforced only by a command pattern.
The `*agent-vault*` bash rule does fire, but it matches parsed command
structure, so binding the path to a shell variable first slips past it — the
usual failure mode of string matching. The kernel rule has no such gap.

## Structured cleanup

`cleanupRoot` opts into `cleanup_temp` in `src/cleanup.ts`. The root is policy,
not a model argument. A leading `$TMPDIR` expands to `os.tmpdir()` of the
plugin process, which runs inside OpenCode, so it names the same directory
OpenCode derives its own `…/opencode` scratch path from; the randomized macOS
per-user path never has to appear in the policy. V1 validates the public Zod
schema and V2 the same schema converted to JSON Schema. The tool validates it
again inside `execute` because preceding hooks can rewrite arguments. The
package vendors only Zod, not the OpenCode SDK.

Both hosts register the tool, and both request `edit` through the host's
permission engine: V1 through the tool context's `ask`, V2 through
`ctx.permission.assert`, which V2 added in 2.0.29. A deny or a rejection fails
the call before the worker starts. Older V2 releases have no way for a plugin
tool to request permission, and the tool must not delete anything without that
check, so the V2 adapter registers it only when `assert` exists and otherwise
says so at startup.

The tool resolves every target beneath an existing root, rejects symlink
operands and traversal, inventories descendants without following symlinks,
and awaits native `edit` permission for every entry. Permission patterns
retain the configured root spelling; execution paths use the canonical root.
The root identity, resolved targets, and inventory are checked again after
approval. The edit prompt receives a path-only deletion manifest in the native
`filepath` and `diff` metadata fields.

Preflight checks provide useful errors, not a race-proof guarantee. The
deletion worker, `bin/cleanup-worker`, reads the approved inventory on
standard input: the root and every entry with the device, inode and type that
`lstat` recorded before approval. It opens each entry from the root, one
component at a time, without following symlinks, and deletes the entries
deepest first. An entry whose identity no longer matches was replaced after
approval and stays. A directory that gained an entry after approval cannot be
removed and stays too. On Linux, an entry that the deletion confinement
covers with a mount is reported as protected by the policy. Either way the
worker exits with status 1 and the tool
reports a partial cleanup. A process can still swap an entry between the check
and the deletion, and a new entry that reuses a deleted entry's inode number
passes the check, because no kernel offers an unlink conditional on the inode.

The worker runs under the backend's deletion confinement, with no credential
relaxation. On macOS that is the base profile plus deny rules that restrict
writes to the exact inventoried paths, protect the root itself, and deny data
writes and creation. They never add an allow rule, so secret denies and the
profile-cache restriction remain effective. The macOS backend passes the
profile directly with `sandbox-exec -p`; it does not introduce a
scope-dependent cache entry or nest an existing sandbox. On Linux, bubblewrap
mounts the host read-only and binds only the cleanup root writable. Each
approved entry the strict policy forbids changing becomes a mount, so the
worker cannot remove it: a secret file is masked, a directory keeps its own
node in place while its approved contents go, and any other entry, such as a
symlink, is pinned read-only. On macOS, the profile denies reading a directory
whose own name matches a secret pattern, such as `.env/`, so the worker cannot
open it, and its contents stay too. A delete-only
seccomp filter blocks everything but deletion, as described in
[Isolation beyond files](#isolation-beyond-files).

Custom tools do not inherit OpenCode's configured shell. Explicitly starting
this confined worker is therefore part of the tool's contract. The plugin
exposes it only when configured and requires successful shell validation before
execution. Cancellation and worker errors propagate; a partial cleanup may
already have removed some approved entries.

## Residual gaps

- MCP servers and the LSP run outside the sandbox. They receive their
  credentials from their own wrappers, not from the agent shell's environment.
- Network access is unrestricted, but a process that cannot read a secret cannot
  exfiltrate it.
- Credentials supplied through a relaxed binary's own extension mechanisms
  remain a deliberate trade-off: for example, a `git` alias can run a
  shell while the SSH profile is active, and the config files that arm such an
  alias — `~/.gitconfig`, `~/.terraformrc` — stay writable. That list is
  open-ended, which is why it is a documented trade-off rather than a rule;
  `~/.zshenv` is protected because it arms *every* command rather than one
  binary. The refusal list covers the invocations that print a credential by
  design, not every path through a trusted binary. Removing per-binary
  relaxations would also remove the credential access those tools need.
- Credentials in the macOS keychain are reachable through Security.framework by
  any process the keychain trusts. The `security` CLI's dump commands are
  refused, but a program linking the framework directly is not.
- `sandbox-exec` is formally deprecated by Apple. It still ships in macOS 26
  and is still used by Chrome and Claude Code.
- On Linux, protection depends on the scan. A secret file outside the scan
  roots and `denyRoots`, such as `/srv/app/.env`, is readable. So is one that
  appears while a command runs, until that command ends. The launcher and
  bubblewrap are trusted components; a bug in either can expose everything.

## Tests

```sh
nix flake check        # typecheck, unit tests, default-policy and layout checks
nix run .#integration  # + kernel tests; needs a shell sandbox backend, so it
                       #   cannot run inside a nix build
```

The tests form a matrix of the two modes and the two kinds of host, one with a
shell sandbox backend and one without. The unit tests select by capability,
not by platform, so a host's backend decides which cell it is in without
edits to them:

- The file-tool layer runs in both modes on every host. A fake backend from
  `tests/support.ts` stands in for the host's wherever a test is about what the
  guard plans rather than what a kernel enforces.
- The access plan, the macOS backend's profile text and the Linux backend's
  mount layout and specification are checked on every host
  (`tests/access-plan.test.ts`, `tests/sandbox-exec.test.ts`,
  `tests/bubblewrap.test.ts`).
- `tests/host-sandbox.test.ts` uses the host's real backend. Without one,
  `shell+files` must refuse to start and name why; with one, it must start.
- `tests/wrapper.test.ts` runs the shipped wrapper on every host, against
  crafted resolver output and a stand-in sandbox.
- The kernel suite (`tests/sandbox.test.sh`, `tests/cleanup.integration.ts`)
  runs commands under the host backend's own sandbox command. On Linux it
  regenerates the sandbox command for every case, because a specification
  runs once and reflects the files that existed when it was written. Cases
  whose documented behavior differs between the backends check the host's
  backend. One section pairs each restriction with an ordinary operation that
  must still work, so a sandbox that hid the whole project would fail it.

CI runs `nix flake check` and the kernel suite on macOS and Linux. The Linux
runner first allows unprivileged user namespaces to mount, which Ubuntu
restricts to programs with an AppArmor profile.

The kernel suite must run from a plain terminal. The kernel refuses to apply a
sandbox inside an existing one, and its fixtures (a `.env`, ignored trees) are
what an outer guard denies — so both entry points probe the host's backend
first and exit 2 with an explanation rather than failing later as an
unexplained `EPERM` during fixture setup.

### Keeping the two layers in agreement

`classifyPath` mirrors `buildProfile` by hand, and almost every other test
exercises one layer or the other. The two could therefore drift apart without a
single failure, leaving a secret guarded where the agent reads files and exposed
where it runs commands, or the reverse.

The kernel suite closes that gap directly: it enumerates every fixture file,
asks `tests/classify.ts` for the file-tool verdict, asks the kernel
for the same verdict under the generated profile, and fails on any disagreement.

One divergence is deliberate and asserted rather than excluded: the profile
makes the cache **read-only** instead of unreadable, because a command must be
able to read the profile it is running under, while an agent has no reason to
see it. The file-tool predicate hides it outright.
