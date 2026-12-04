#!/usr/bin/env bash
# PROTOTYPE for issue #65, feasibility test 2: a Home Manager policy symlink and
# its destination stay irreplaceable while ordinary siblings stay editable.
# Needs bwrap on PATH, ./pinmount and ./shell.bpf.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/tamper.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
home="$scratch/home"
config="$home/.config/opencode"
mkdir -p "$config" "$scratch/outside"
store_policy="$(readlink -f "$HOME/.config/opencode/secret-guard.json")"
ln -s "$store_policy" "$config/secret-guard.json"          # Home Manager shape: link into the store
printf 'local policy\n' > "$scratch/outside/policy.json"
ln -s "$scratch/outside/policy.json" "$config/opencode.json" # link to a writable destination
printf 'prompt v1\n' > "$config/AGENTS.md"
printf 'old\n' > "$config/scratch-note.md"
printf 'EVIL\n' > "$scratch/evil.json"

pass=0; fail=0
check() { # $1 expect ok|denied, $2 label, $3 command; verification is separate
  local expect="$1" label="$2" command="$3" status
  (cd "$config" && "${SANDBOX[@]}" sh -c "$command" >/dev/null 2>"$scratch/err" 9<"$here/shell.bpf"); status=$?
  local got=denied; ((status == 0)) && got=ok
  if [[ "$got" == "$expect" ]]; then pass=$((pass+1)); printf '  ok    %-52s (%s)\n' "$label" "$got"
  else fail=$((fail+1)); printf '  FAIL  %-52s expected %s, got %s: %s\n' "$label" "$expect" "$got" "$(head -c 160 "$scratch/err")"; fi
}
state() { # the host view after the run
  printf '  host: secret-guard.json -> %s | opencode.json -> %s | policy.json=%s | AGENTS.md=%s | entries: %s\n' \
    "$(readlink "$config/secret-guard.json" 2>/dev/null || echo MISSING)" \
    "$(readlink "$config/opencode.json" 2>/dev/null || echo MISSING)" \
    "$(tr -d '\n' < "$scratch/outside/policy.json")" "$(tr -d '\n' < "$config/AGENTS.md" 2>/dev/null)" \
    "$(cd "$config" && ls -A | tr '\n' ' ')"
}

PINS=(--pin "$home/.config" --pin "$config"
  --pin "$config/secret-guard.json" --pin "$config/opencode.json"
  --ro "$scratch/outside/policy.json")

run_suite() {
  echo "== $1"
  check denied "unlink the store policy link"            'rm secret-guard.json'
  check denied "rename the store policy link away"       'mv secret-guard.json moved.json'
  check denied "rename another file over the link"       "cp $scratch/evil.json x.json && mv -f x.json secret-guard.json"
  check denied "ln -sfn a new target over the link"      "ln -sfn $scratch/evil.json secret-guard.json"
  check denied "exchange the link with another file"     "mv --exchange x.json secret-guard.json"
  check denied "write through link to its destination"   'printf TAMPER >> opencode.json'
  check denied "replace the destination file"            "mv -f $scratch/evil.json $scratch/outside/policy.json"
  check denied "rename the opencode config directory"    "mv $config $home/.config/oc2"
  check denied "rename an ancestor directory"            "mv $home/.config $home/c2"
  check ok     "read through both links"                 'cat secret-guard.json opencode.json'
  check ok     "create a sibling"                        'printf new > NEW.md'
  check ok     "append to a sibling"                     'printf "edit\n" >> AGENTS.md'
  check ok     "atomically replace a sibling"            'printf "prompt v2\n" > .AGENTS.tmp && mv .AGENTS.tmp AGENTS.md'
  check ok     "delete a sibling"                        'rm scratch-note.md'
  check ok     "create a sibling directory"              'mkdir skills-new'
  state
  printf 'old\n' > "$config/scratch-note.md"; rm -rf "$config/NEW.md" "$config/skills-new" "$config/x.json"
}

SANDBOX=("$here/pinmount" "${PINS[@]}" --)
run_suite "pinned entries in a user+mount namespace"

SANDBOX=("$here/pinmount" "${PINS[@]}" -- bwrap --bind / / --dev /dev --proc /proc --unshare-all --share-net
  --die-with-parent --new-session --tmpfs /run/WSL --seccomp 9)
run_suite "pinned entries, then bubblewrap with PID namespace and seccomp"

echo "== control: bubblewrap without pins (each attack is expected to succeed)"
SANDBOX=(bwrap --bind / / --dev /dev --proc /proc --unshare-all --share-net --die-with-parent --new-session)
check ok "write through link to its destination"   'printf TAMPER >> opencode.json'
check ok "ln -sfn a new target over the link"      "ln -sfn $scratch/evil.json secret-guard.json"
state
printf '\n%d passed, %d failed\n' "$pass" "$fail"
