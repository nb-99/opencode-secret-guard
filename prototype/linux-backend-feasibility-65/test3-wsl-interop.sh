#!/usr/bin/env bash
# PROTOTYPE for issue #65, feasibility test 3: WSL2 interop isolation under bubblewrap.
# Run from an unsandboxed terminal with bwrap on PATH.
set -uo pipefail

WIN=/mnt/c/Windows/System32/whoami.exe
BASE=(--ro-bind / / --dev /dev --proc /proc --unshare-all --share-net
  --die-with-parent --new-session --chdir /tmp)
SECCOMP_BPF="${SECCOMP_BPF:-}"

run() {
  local label="$1"; shift
  local output status
  output="$(timeout 20 "$@" 2>&1)"; status=$?
  printf '%-58s exit=%-3s %s\n' "$label" "$status" "$(printf '%s' "$output" | tr '\n' ' ' | cut -c1-110)"
}

echo "== baseline outside any sandbox"
run "host, WSL_INTEROP unset" env -u WSL_INTEROP "$WIN"

echo "== new user+PID namespace, fresh /proc, /run/WSL visible"
run "bwrap, WSL_INTEROP unset" env -u WSL_INTEROP bwrap "${BASE[@]}" "$WIN"
run "bwrap, WSL_INTEROP=/run/WSL/2_interop" env WSL_INTEROP=/run/WSL/2_interop bwrap "${BASE[@]}" "$WIN"

echo "== same, /run/WSL replaced by an empty tmpfs"
HIDE=(--tmpfs /run/WSL)
run "bwrap+hide, WSL_INTEROP unset" env -u WSL_INTEROP bwrap "${BASE[@]}" "${HIDE[@]}" "$WIN"
run "bwrap+hide, WSL_INTEROP=/run/WSL/2_interop" env WSL_INTEROP=/run/WSL/2_interop bwrap "${BASE[@]}" "${HIDE[@]}" "$WIN"
run "bwrap+hide, no PID namespace" env -u WSL_INTEROP bwrap --ro-bind / / --dev /dev --proc /proc \
  --unshare-user --die-with-parent --new-session --chdir /tmp "${HIDE[@]}" "$WIN"

echo "== hide is the only change: no user/PID namespace, /run/WSL hidden"
run "bwrap (mount ns only)+hide" env -u WSL_INTEROP bwrap --dev-bind / / --tmpfs /run/WSL --chdir /tmp "$WIN"

echo "== AF_VSOCK socket creation"
VSOCK='import socket; s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM); print("AF_VSOCK socket created")'
run "bwrap+hide, no seccomp" bwrap "${BASE[@]}" "${HIDE[@]}" python3 -c "$VSOCK"
if [[ -n "$SECCOMP_BPF" ]]; then
  run "bwrap+hide, seccomp filter" bwrap "${BASE[@]}" "${HIDE[@]}" --seccomp 9 python3 -c "$VSOCK" 9<"$SECCOMP_BPF"
  run "bwrap+hide+seccomp, Windows exe" env -u WSL_INTEROP bwrap "${BASE[@]}" "${HIDE[@]}" --seccomp 9 "$WIN" 9<"$SECCOMP_BPF"
fi

echo "== ordinary networking inside bwrap+hide"
run "DNS + HTTPS (curl example.com)" bwrap "${BASE[@]}" "${HIDE[@]}" \
  curl -sS -o /dev/null -w 'http=%{http_code}' https://example.com
if [[ -n "$SECCOMP_BPF" ]]; then
  run "DNS + HTTPS with seccomp filter" bwrap "${BASE[@]}" "${HIDE[@]}" --seccomp 9 \
    curl -sS -o /dev/null -w 'http=%{http_code}' https://example.com 9<"$SECCOMP_BPF"
fi

echo "== host Unix sockets still reachable through the shared filesystem / network namespace"
PROBE='
import socket, sys
for path in sys.argv[1:]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path); print(path, "CONNECTED")
    except OSError as e:
        print(path, type(e).__name__, e.errno)
'
run "bwrap+hide: user D-Bus, docker, gpg-agent" bwrap "${BASE[@]}" "${HIDE[@]}" python3 -c "$PROBE" \
  /run/user/1000/bus /var/run/docker.sock /run/user/1000/gnupg/S.gpg-agent
ABSTRACT='
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
names = [l.split()[-1] for l in open("/proc/net/unix") if l.split()[-1].startswith("@") and l.split()[5] == "01"]
print("abstract listeners visible:", len(names))
for n in names:
    t = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        t.connect("\0" + n[1:]); print(n, "CONNECTED")
    except OSError as e:
        print(n, type(e).__name__)
'
run "bwrap+hide: abstract listeners (shared netns)" bwrap "${BASE[@]}" "${HIDE[@]}" python3 -c "$ABSTRACT"
