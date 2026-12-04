# Linux backend feasibility prototype (issue #65)

> [!WARNING]
> Throwaway code. It answers three feasibility questions for issue #65 and is not part of the build. Do not merge this branch.

Results: see the feasibility comment on [#65](https://github.com/nb-99/opencode-secret-guard/issues/65).

| File | Purpose |
|---|---|
| `seccomp-gen.c` | Writes a seccomp BPF program. `shell` holds the issue's syscall denials. `delete` also blocks creation, writes, truncation, renames, links and metadata changes. |
| `cleanup-worker.c` | Deletes an approved inventory below a root, deepest first, without following symlinks. |
| `pinmount.c` | Bind-mounts protected entries, including symlinks, onto themselves in a private user and mount namespace, then runs a command. |
| `test1-cleanup.sh` | Test 1: `cleanup_temp` under bubblewrap. |
| `test2-tamper.sh` | Test 2: tamper protection for a Home Manager policy symlink and its target. |
| `test3-wsl-interop.sh` | Test 3: WSL2 interop isolation. |
| `test3b-host-sockets.sh` | Test 3b: host services reachable through Unix sockets. |

## Run

Run from an unsandboxed Linux terminal with `bwrap` on `PATH`:

```sh
cd prototype/linux-backend-feasibility-65
nix-shell -p libseccomp gcc --run 'cc -std=c11 -O2 -Wall -Wextra -Werror seccomp-gen.c -o seccomp-gen -lseccomp'
./seccomp-gen shell > shell.bpf
./seccomp-gen delete > delete.bpf
cc -std=c11 -O2 -Wall -Wextra -Werror cleanup-worker.c -o cleanup-worker
cc -std=c11 -O2 -Wall -Wextra -Werror pinmount.c -o pinmount

bash test1-cleanup.sh
bash test2-tamper.sh
SECCOMP_BPF=$PWD/shell.bpf bash test3-wsl-interop.sh
BPF=$PWD/shell.bpf REPO=$(git rev-parse --show-toplevel) bash test3b-host-sockets.sh
```

Test 2 reads the target of `~/.config/opencode/secret-guard.json`. Tests 3 and 3b expect a WSL2 host with interop enabled.
