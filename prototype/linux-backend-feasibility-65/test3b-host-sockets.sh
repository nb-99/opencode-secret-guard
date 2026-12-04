#!/usr/bin/env bash
# PROTOTYPE for issue #65, feasibility test 3b: host services reachable through Unix sockets.
# Each probe runs something harmless outside the sandbox if the socket is reachable.
set -uo pipefail
BASE=(--ro-bind / / --dev /dev --proc /proc --unshare-all --share-net
  --die-with-parent --new-session --chdir /tmp --tmpfs /run/WSL)
MASK=(--tmpfs "/run/user/$(id -u)" --ro-bind /dev/null /run/docker.sock
  --ro-bind /dev/null /run/dbus/system_bus_socket)
SECCOMP=(--seccomp 9)

probe() {
  local label="$1"; shift
  echo "--- $label"
  bwrap "$@" sh -c '
    printf "user manager: "; timeout 10 systemd-run --user --wait --pipe --quiet sh -c "echo RAN OUTSIDE in \$(cut -d: -f3 /proc/self/cgroup)" 2>&1 | head -1
    printf "docker:       "; timeout 10 docker version --format "daemon {{.Server.Version}} reachable" 2>&1 | tail -1
    printf "system bus:   "; timeout 10 busctl --system list --no-pager 2>&1 | wc -l | sed "s/$/ lines from busctl/"
    printf "git:          "; git -C "$0" rev-parse --short HEAD 2>&1
    printf "https:        "; curl -sS -o /dev/null -w "http=%{http_code}\n" https://example.com 2>&1
  ' "$REPO" 9<"$BPF"
}

probe "interop hidden only" "${BASE[@]}" "${SECCOMP[@]}"
probe "interop hidden + runtime dir, docker and system bus masked" "${BASE[@]}" "${MASK[@]}" "${SECCOMP[@]}"
