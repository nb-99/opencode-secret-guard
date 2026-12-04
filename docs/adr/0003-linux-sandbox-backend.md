---
status: accepted
date: 2026-12-04
---

# Linux sandbox backend with bubblewrap, seccomp and a C launcher

## Context and Problem Statement

On Linux, only `files-only` mode is available, so shell commands run
unguarded. The guard needs a Linux backend behind the `SandboxBackend`
interface in `src/sandbox.ts`. NixOS on WSL2 is the first target. The macOS
backend defines the target behavior.

How should a Linux backend enforce the macOS rules for secret files,
Git-ignored paths, relaxation groups, tamper targets and `cleanup_temp`,
without privileges and without starting a command when a rule cannot be
applied?

This record is the specification for
[#65](https://github.com/nb-99/opencode-secret-guard/issues/65). Where the
issue description or its comments disagree with this record, this record
applies. It covers the Linux backend, the shared access plan, and the
`cleanup_temp` deletion worker, which changes on macOS as well.

## Decision Drivers

- Match macOS behavior. Document every remaining difference in
  `docs/design.md`.
- Run unprivileged, without a daemon or a setuid helper.
- Fail closed. If any setup step fails, do not start the command, and name
  the step that failed.
- Give `cleanup_temp` the same deletion boundary on macOS and Linux.
- Keep native code small, auditable and buildable with the existing Nix
  `stdenv`.
- Keep the per-command cost bounded and measured.

## Considered Options

1. bubblewrap and seccomp, set up by a C launcher, with masks expanded on
   every command
2. bubblewrap with a seccomp user-notification supervisor that checks every
   path syscall
3. gVisor (`runsc`)
4. Landlock as the main file policy
5. bubblewrap alone, started through the existing resolver protocol

## Decision Outcome

Chosen option: "bubblewrap and seccomp, set up by a C launcher, with masks
expanded on every command", because it is the only option that runs
unprivileged, needs no supervisor process, and passed the feasibility tests on
NixOS WSL2. It accepts one gap: a secret file created while a command runs
stays readable until the next command.

### Architecture

- **Access plan.** Split `buildProfile()` in `src/sandbox-exec.ts` into a
  backend-neutral access plan and one compiler per backend. The plan is an
  ordered list of rules. Each rule has a target (literal, subtree or
  pattern), the operations, and allow or deny. The `sandbox-exec` compiler
  emits SBPL as today. The bubblewrap compiler expands the plan to concrete
  paths and emits a mount layout and a seccomp filter. Consider deriving the
  file-tool predicate from the same plan.
- **Mount layout.** Resolve the final read and write access of each affected
  path first. Then build the mounts from parent to child. For a hidden
  directory with allowed descendants, prepare a private directory with the
  marker file and mount points, attach the allowed children, and apply their
  remaining restrictions. A tamper rule removes write access without making
  hidden contents readable. Create placeholders for missing paths only in the
  private view. A no-op command leaves the host home and checkout unchanged.
- **Launcher.** A C launcher owns the setup. It creates a user and mount
  namespace, pins the tamper targets, builds the seccomp filter with
  libseccomp, and starts bubblewrap. It passes the NUL-separated mount
  arguments and the compiled filter to bubblewrap as open file descriptors.
  This replaces the resolver's printed command, which is limited to 99 words
  and cannot hand over an open descriptor. The launcher preserves stdin,
  stdout, stderr, the exit status, environment scrubbing and failure hints.
  The guard's executables are pinned to trusted absolute paths, including on
  NixOS.
- **Deletion worker.** A separate C program performs `cleanup_temp` on both
  platforms. See [cleanup_temp](#cleanup_temp).
- **Language.** Both helpers are written in C and built like
  `native/path-lookup.c`. Reconsider Rust if a helper has to parse complex
  input, such as a large mount plan.

### File rules

1. **Secret patterns.** Expand the patterns on every command, and do not cache
   the expanded masks across commands. The scan roots are the active
   repository (or the working directory outside a repository), `$HOME` and the
   supported temporary directories, without duplicates. Check Git-tracked
   files too. Apply the existing policy order, including `secretExceptions`
   and the tracked Helm-template exception. A fully hidden subtree is not
   scanned unless part of it is exposed again. For a literal secret path that
   does not exist, such as `~/.aws/credentials`, mount `/dev/null` on its
   first missing component, so the command cannot create it.
2. **Git-ignored paths.** The input is the
   `git ls-files -o -i --exclude-standard --directory` output in
   `src/gitignore.ts`. Each ignored directory gets one empty read-only mount
   holding a marker file, such as `.secret-guard-hidden`, that explains the
   rule. Each ignored file gets its own mask. Allowlisted descendants are
   bound back, and secret patterns beneath them are masked again. An
   `artifactAllowlist` entry overrides Git ignore only, not a secret or tamper
   rule. Writes into a hidden ignored directory fail, and the wrapper's
   failure hint names the rule.
3. **Relaxation groups.** Allow a group's paths only for that group's command.
4. **Tamper targets.** Pin each target as a mount on itself, at both its
   symlink and its resolved path, with `open_tree(..., AT_SYMLINK_NOFOLLOW)`
   and `move_mount` without `MOVE_MOUNT_T_SYMLINKS`. bubblewrap cannot do this
   for a symlink. Pin each ancestor directory the same way. The kernel then
   refuses to delete, rename or replace a pinned entry, while its siblings
   stay editable.
5. **Renames and hard links.** A protected file cannot be moved or linked out
   from under its mask.
6. **Case-insensitive filesystems.** Test separately whether enumeration
   recognizes a stored `.ENV` as protected, and whether alternate spellings of
   a masked path stay protected, on the `/mnt/c` mount. Use the conservative
   lookup policy for unknown directories. If the safe fallback would hide the
   whole checkout, refuse with the affected path and a remedy.

### Process and host boundary

- Run the command in a new PID namespace with a fresh `/proc`.
- Deny with seccomp: `io_uring_setup`, `io_uring_enter`, `io_uring_register`,
  `keyctl`, `add_key`, `request_key`, `perf_event_open`, `AF_VSOCK` sockets,
  and `unshare` or `clone` with `CLONE_NEWUSER`. Return `ENOSYS` for `clone3`,
  whose flags seccomp cannot inspect. Cover every supported syscall
  architecture, and refuse to run on an unsupported one.
- Set `no_new_privs`. It prevents privilege gain, not execution of a setuid
  binary, so `blocksSetuid` stays false on Linux.
- Hide host Unix socket services by default: the user runtime directory
  (`/run/user/$UID`), container daemon sockets, the system bus and credential
  agents. A relaxation group names any endpoint it needs.
- On WSL2, mount an empty tmpfs on `/run/WSL`, scrub `WSL_INTEROP`, and deny
  `AF_VSOCK`. Each of the first and last measures blocks Windows interop on
  its own.
- Keep the network open, as on macOS.
- `probe()` refuses with a clear reason when bubblewrap, user namespaces or
  any required isolation is unavailable. WSL1 is not supported.
- Resolve `zsh`, `true` and the guard's helpers without fixed paths such as
  `/bin/zsh`, which NixOS lacks.

### cleanup_temp

`cleanup_temp` keeps per-entry approval on both platforms: the existing
inventory, `edit` permission for every entry, and the recheck after approval.

- The deletion worker receives the approved inventory and deletes only those
  entries, deepest first. It walks each path from the cleanup root with
  `O_NOFOLLOW`. An entry created after approval keeps its directory non-empty.
  That entry survives, and the worker reports a partial cleanup.
- The inventory records each entry's device, inode and file type from the
  existing `lstat` call, read with `bigint: true` so that 64-bit inodes keep
  their precision. Before deleting an entry, the worker compares its `fstatat`
  result with the recorded identity. On a mismatch it keeps the entry and
  reports a partial cleanup. An entry replaced after approval, by a file, a
  directory or a symlink, therefore survives. A process can still swap an
  entry between the check and the deletion, because no kernel offers an unlink
  that is conditional on the inode.
- The worker reads the inventory from standard input or a file descriptor,
  not from command-line arguments, because 4,096 long paths can exceed the
  argument size limit.
- On Linux, the worker runs under bubblewrap. The host is read-only, the
  cleanup root is bound writable onto itself, secret files are masked, and a
  delete-only seccomp filter blocks creation, data writes, truncation,
  renames, links, and changes to modes, owners, times and extended attributes.
- On macOS, the same worker replaces `/bin/rm -rf` under the existing
  `deletionProfile`.

### Consequences

- Good, because the same access plan drives both backends, so the rule
  semantics are tested once.
- Good, because tamper pins survive into bubblewrap's view and cannot be
  unmounted from a nested user namespace.
- Good, because `cleanup_temp` has one deletion boundary on both platforms.
- Bad, because the guard ships two native programs, and the launcher becomes
  a trusted component that must be pinned.
- Bad, because every command pays for a scan of the secret roots and Git's
  ignored-path list.
- Bad, because listing is lost in hidden ignored directories, and writes to
  them fail.

These differences from macOS remain and must be documented in
`docs/design.md`:

- A secret file created while a command runs stays readable for the rest of
  that command. A file outside every scan root stays readable on every
  command unless another rule covers it. The README states this distinction.
- A masked file shows different metadata and may read as empty with a
  successful exit status.
- A new file matching an unanchored secret pattern, such as `*.env`, can be
  created. A literal secret path cannot.
- A new ignored file in a visible parent directory stays visible for the rest
  of the command.
- Masking blocks writes to Git-ignored paths, which macOS allows.
- A setuid binary runs without privilege gain. macOS refuses to run it.

### Confirmation

- Shared rule tests run against the access plan.
- The kernel cases in `tests/cleanup.integration.ts` run against the same
  deletion worker on macOS and Linux and pass on both before the Linux
  backend is called complete.
- For each restriction, an integration test pairs the denial with an
  ordinary operation that must still work. This catches a sandbox that passes
  denial tests by hiding the whole project. Required cases:
  - Commit a harmless `.env`, then change its working-tree contents to a
    marker. Strict shell and file-tool reads both withhold the marker.
    `.env.example` stays readable on a case-sensitive filesystem, and a
    tracked Helm `templates/secret.yaml` keeps its exception.
  - In `.opencode/node_modules/pkg`, `index.js` is readable, `.env` is
    hidden, and neither is writable.
  - A Home Manager policy symlink and its destination cannot be deleted,
    renamed, replaced, exchanged or written through. Siblings can be
    created, edited, atomically replaced and deleted.
  - Writes to allowlisted build output persist on the host, including atomic
    replacement.
  - Renaming or hard-linking a masked file fails.
  - An approved entry replaced after approval by a file, a directory or a
    symlink survives cleanup, and the worker reports a partial cleanup.
  - With Windows interop working outside the guard and `WSL_INTEROP` unset,
    a harmless Windows executable cannot start inside it.
  - `systemd-run --user`, the Docker daemon and the system bus are
    unreachable, while `git` and HTTPS work.
  - A no-op command leaves the host home and checkout unchanged.
- Measure end-to-end launch latency and mount counts on a large home
  directory, an allowlisted dependency tree and `/mnt/c`, and record them in
  `docs/design.md`.
- Verify the behavior on macOS, native Linux and WSL2.

## Pros and Cons of the Options

### bubblewrap and seccomp, set up by a C launcher

- Good, because it is unprivileged and uses kernel mechanisms only.
- Good, because the feasibility prototype passed on NixOS WSL2: 23 of 23
  cleanup checks and 32 of 32 tamper checks, interop blocked, and host
  sockets closed while HTTPS worked.
- Neutral, because Claude Code's `sandbox-runtime` and Codex's
  `codex-linux-sandbox` also expand deny globs before launch and accept the
  same gap for files created during a command.
- Bad, because masks are fixed at launch, which leaves that gap.

### bubblewrap with a seccomp user-notification supervisor

- Good, because it checks every path at access time, like macOS.
- Bad, because the supervisor must perform every path syscall itself to avoid
  time-of-check races. That means a native multi-threaded component that
  reimplements path resolution on each architecture and adds a round trip to
  every `open`.

### gVisor

- Bad, because it applies file policy through mounts, as bubblewrap does, so
  it does not close the gap without patching gVisor.
- Bad, because `runsc do` is documented for testing only and discards writes
  by default.

### Landlock as the main file policy

- Good, because it checks access at access time and keeps listing, metadata
  and writes.
- Bad, because its rules only grant access, so hiding one file means granting
  every sibling along the path.
- Bad, because grants are bound to inodes. A file replaced atomically, such as
  after `sed -i` or `git checkout`, becomes unreadable for the rest of the
  command.

### bubblewrap alone through the resolver protocol

- Good, because it needs no new native code.
- Bad, because the resolver protocol accepts at most 99 words, so a checkout
  with about 34 protected paths cannot start a command.
- Bad, because bubblewrap reads its seccomp filter from an open descriptor,
  which a printed command cannot hand over.
- Bad, because bubblewrap refuses a symlink as a mount destination, so it
  cannot pin a Home Manager policy symlink.

### Alternatives within the chosen option

- **Git-ignored trees.** We rejected a writable tmpfs per ignored directory,
  because writes are discarded silently. We rejected masking every ignored
  file, alone or above a per-directory budget, because the cost grows with
  file count and bubblewrap's argument limit caps a command at about 3,000
  mounts. We rejected dropping the ignored-tree layer, because local files
  without a secret-shaped name would become readable. A FUSE write-only view,
  such as bindfs, is the fallback if option A breaks real workflows. It needs
  the `/proc/<pid>/fd` exposure closed first.
- **Cleanup with `rm -rf`.** We rejected a writable mount plus `rm -rf`. In
  the prototype, it deleted a file created after approval. We rejected
  approving whole directories instead of entries, because the user would not
  see the files that get deleted.
- **Cleanup entry identity.** We rejected checking paths only, because the
  worker would delete a replacement that reuses an approved name. We rejected
  also comparing size and change time of files, because the approval prompt
  shows paths, not contents, and the check would skip files that a tool only
  touched.
- **Helper language.** Rust offers compiler-checked memory safety, but adds a
  toolchain and crates to the Nix build for helpers under 100 lines. Go's
  multi-threaded runtime conflicts with entering a user namespace, which
  requires a single thread. TypeScript cannot run the namespace and seccomp
  steps before the command starts.

## More Information

- Issue: [#65](https://github.com/nb-99/opencode-secret-guard/issues/65).
  Comments:
  [resolution of the open questions](https://github.com/nb-99/opencode-secret-guard/issues/65#issuecomment-7318799578),
  [revisions](https://github.com/nb-99/opencode-secret-guard/issues/65#issuecomment-7387009194),
  [feasibility results](https://github.com/nb-99/opencode-secret-guard/issues/65#issuecomment-7405338637)
  and [decisions](https://github.com/nb-99/opencode-secret-guard/issues/65#issuecomment-7406754987).
- Feasibility prototype:
  [`prototype/linux-backend-feasibility-65`](https://github.com/nb-99/opencode-secret-guard/tree/prototype/linux-backend-feasibility-65/prototype/linux-backend-feasibility-65).
  It was tested on NixOS WSL2 only, not on macOS or native Linux.
- [#66](https://github.com/nb-99/opencode-secret-guard/issues/66) hardens the
  macOS backend toward the same process and host boundary.
- Open points:
  - A general rule for finding host Unix socket services, instead of a fixed
    list of paths.
  - The outcome of the case-insensitive tests on `/mnt/c`.
  - The measured scan cost.
- Revisit option A for Git-ignored trees if it breaks real workflows.
