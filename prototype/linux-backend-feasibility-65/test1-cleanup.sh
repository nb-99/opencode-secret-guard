#!/usr/bin/env bash
# PROTOTYPE for issue #65, feasibility test 1: cleanup_temp on Linux.
# Mirrors the kernel cases in tests/cleanup.integration.ts. Needs bwrap on PATH,
# ./cleanup-worker and ./delete.bpf (seccomp-gen delete).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
WORKER="$here/cleanup-worker"
pass=0; fail=0

ok()  { pass=$((pass+1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail+1)); printf '  FAIL  %s\n' "$1"; }
expect() { if eval "$2"; then ok "$1"; else bad "$1 [$2]"; fi; }

setup() {
  fixture="$(mktemp -d "${TMPDIR:-/tmp}/cleanup.XXXXXX")"
  root="$fixture/scratch"
  mkdir -p "$root/job"
  printf temporary > "$root/job/output"
  printf keep > "$fixture/sentinel"
}
teardown() { rm -rf "$fixture"; }
# The approved inventory: each target and its descendants, without following links.
inventory() { local target; for target in "$@"; do find "$root/$target" 2>/dev/null; done | sort -u; }

# The deletion sandbox: the whole host read-only, only the cleanup root writable
# and itself a mount point, secret entries masked, delete-only seccomp filter.
confined() {
  local -a masks=()
  local secret
  while IFS= read -r secret; do masks+=(--ro-bind /dev/null "$secret"); done < <(find "$root" -name .env 2>/dev/null)
  bwrap --ro-bind / / --bind "$root" "$root" "${masks[@]}" --dev /dev --proc /proc \
    --unshare-all --die-with-parent --new-session --clearenv --setenv PATH "$PATH" \
    --seccomp 9 "$@" 9<"$here/delete.bpf"
}
worker() { confined "$WORKER" "$root" "$@" 2>"$fixture/err"; }

echo "== approved targets are deleted, twice"
setup
mapfile -t plan < <(inventory job)
worker "${plan[@]}"; first=$?
worker "${plan[@]}"; second=$?
expect "first and repeated cleanup succeed" '((first == 0 && second == 0))'
expect "job is gone" '[[ ! -e $root/job ]]'
expect "root and sentinel stay" '[[ -d $root && $(cat $fixture/sentinel) == keep ]]'
teardown

echo "== an entry that appears after approval survives"
setup
mapfile -t plan < <(inventory job)
printf unapproved > "$root/job/late"
worker "${plan[@]}"; status=$?
expect "worker reports a partial cleanup" '((status != 0))'
expect "late entry survives" '[[ $(cat $root/job/late) == unapproved ]]'
expect "approved file was deleted" '[[ ! -e $root/job/output ]]'
teardown
setup
mapfile -t plan < <(inventory job)
printf unapproved > "$root/job/late"
confined rm -rf -- "$root/job" 2>/dev/null; status=$?
expect "CONTROL: generic rm -rf in the same sandbox deletes the late entry" '[[ ! -e $root/job/late ]]'
teardown

echo "== operands outside the approval, siblings with a shared prefix, and the root"
setup
sibling="$root-backup"; printf 'keep sibling' > "$sibling"
mapfile -t plan < <(inventory job)
worker "${plan[@]}" "$fixture/sentinel" "$sibling" "$root"; status=$?
expect "worker refuses the whole request" '((status == 2)) && [[ -e $root/job/output ]]'
confined rm -rf -- "$root/job" "$fixture/sentinel" "$sibling" "$root" 2>/dev/null; status=$?
expect "kernel: rm with mixed operands fails" '((status != 0))'
expect "kernel: sentinel, sibling and root survive" '[[ $(cat $fixture/sentinel) == keep && $(cat $sibling) == "keep sibling" && -d $root ]]'
teardown

echo "== an ancestor swapped for a symlink after validation"
setup
mapfile -t plan < <(inventory job)
mv "$root/job" "$fixture/moved"; ln -s "$fixture/moved" "$root/job"
worker "${plan[@]}"; status=$?
expect "worker fails instead of following the link" '((status != 0)) && [[ $(cat $fixture/moved/output) == temporary ]]'
teardown
setup
mv "$root/job" "$fixture/moved"; ln -s "$fixture/moved" "$root/job"
confined rm -f -- "$root/job/output" 2>/dev/null; status=$?
expect "kernel: rm through the link fails" '((status != 0)) && [[ $(cat $fixture/moved/output) == temporary ]]'
teardown

echo "== the deletion sandbox cannot create, truncate, rename, link or chmod"
setup
confined /bin/sh -c 'printf changed > "$1"' sh "$root/job/output" 2>/dev/null
expect "truncate/overwrite denied" '[[ $(cat $root/job/output) == temporary ]]'
confined /bin/sh -c 'printf x > "$1"' sh "$root/job/new" 2>/dev/null
expect "create file denied" '[[ ! -e $root/job/new ]]'
confined mkdir "$root/job/dir" 2>/dev/null; expect "mkdir denied" '[[ ! -e $root/job/dir ]]'
confined ln -s /etc "$root/job/link" 2>/dev/null; expect "symlink denied" '[[ ! -e $root/job/link && ! -L $root/job/link ]]'
confined mv "$root/job/output" "$root/job/renamed" 2>/dev/null; expect "rename denied" '[[ -e $root/job/output ]]'
confined chmod 000 "$root/job/output" 2>/dev/null; expect "chmod denied" '[[ -r $root/job/output ]]'
confined truncate -s 0 "$root/job/output" 2>/dev/null; expect "truncate(2) denied" '[[ $(cat $root/job/output) == temporary ]]'
teardown

echo "== a symlink inside an approved directory is removed, its target is kept"
setup
ln -s "$fixture" "$root/job/link"
mapfile -t plan < <(inventory job)
worker "${plan[@]}"; status=$?
expect "cleanup succeeds" '((status == 0)) && [[ ! -e $root/job && ! -L $root/job ]]'
expect "link target survives" '[[ $(cat $fixture/sentinel) == keep ]]'
teardown

echo "== a secret inside an approved directory survives and is reported"
setup
printf 'keep secret' > "$root/job/.env"
mapfile -t plan < <(inventory job)
worker "${plan[@]}"; status=$?
expect "worker reports a partial cleanup" '((status != 0))'
expect "secret survives" '[[ $(cat $root/job/.env) == "keep secret" ]]'
sed 's/^/        /' "$fixture/err"
teardown

printf '\n%d passed, %d failed\n' "$pass" "$fail"
