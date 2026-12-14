#!/usr/bin/env bash
# Kernel-level tests for the sandbox the host's backend generates. Commands run
# under the backend's sandbox command, as the guarded shell runs them; the
# fixtures and some expectations are still written for macOS's sandbox-exec,
# the only backend so far.
#
# Every "deny" case asserts that the secret marker never reaches stdout/stderr,
# which is the property that actually matters — stronger and less brittle than
# checking exit codes, since tools such as grep exit non-zero for their own
# reasons. Every "allow" case asserts the public marker does come through.
#
# Must run outside the nix build sandbox, which cannot nest another sandbox.
set -uo pipefail

SECRET="S3CRET-LEAK-CANARY"
PUBLIC="PUBLIC-OK-MARKER"

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
CONFIG="${OPENCODE_SECRET_GUARD_CONFIG:?OPENCODE_SECRET_GUARD_CONFIG must be set}"
GUARD_SHELL="${SECRET_GUARD_SHELL:?SECRET_GUARD_SHELL must be set}"

# Name a missing helper directly. Resolved through REPO_ROOT, one that has moved
# otherwise surfaces far below as "could not generate strict profile", which
# points at the generator rather than at the path.
for helper in gen-profile.ts classify.ts; do
  if [[ ! -f "$REPO_ROOT/tests/$helper" ]]; then
    echo "FATAL: missing $REPO_ROOT/tests/$helper" >&2
    echo "  REPO_ROOT is $REPO_ROOT -- set it to the repository root." >&2
    exit 2
  fi
done

pass=0
fail=0
declare -a failures=()

# Each backend enforces the same plan with different means; the few cases
# where their documented behavior differs check the host's backend.
platform="$(uname -s)"

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
scratch="$(cd "$scratch" && pwd -P)"
export XDG_CACHE_HOME="$scratch/cache"
# The tamper-protection rules name OpenCode's own configuration directory, so
# point it at a fixture rather than at the developer's real one.
export XDG_CONFIG_HOME="$scratch/config"
mkdir -p "$XDG_CONFIG_HOME/opencode"

# A profile here is a recipe: the gen-profile.ts invocation, with its
# environment, that prints a sandbox command. The guarded shell resolves a
# fresh sandbox command for every command, and a bubblewrap command runs once
# and reflects the files that existed when it was generated, so the suite
# regenerates it for every case too. $1 the recipe file, the rest the
# invocation.
recipe() {
  local recipe_file="$1"
  shift
  printf '%q ' "$@" > "$recipe_file"
  eval "$(<"$recipe_file")" > /dev/null
}

# Sets the array `sandbox` to the words of a freshly generated sandbox
# command. $1 the recipe file. macOS's /bin/bash 3.2 has no mapfile.
resolve_sandbox() {
  local word
  sandbox=()
  while IFS= read -r word; do sandbox+=("$word"); done < <(eval "$(<"$1")")
}

# Runs a command string under a freshly generated sandbox command, as the
# guarded shell does. $1 the recipe file, $2 the command; the remaining
# arguments become its positional parameters.
confine() {
  local recipe_file="$1" command="$2"
  local -a sandbox=()
  shift 2
  resolve_sandbox "$recipe_file"
  if ((${#sandbox[@]} == 0)); then
    echo "FATAL: $recipe_file printed no sandbox command" >&2
    return 125
  fi
  "${sandbox[@]}" "$command" "$@"
}

# Nested sandboxes are refused by the kernel, and an outer guard profile denies
# the fixtures below. Probe before writing anything, so the failure names its
# cause instead of surfacing as EPERM during fixture setup.
if ! recipe "$scratch/probe.cmd" bun "$REPO_ROOT/tests/gen-profile.ts" "$CONFIG" "$scratch" "$scratch" -; then
  echo "FATAL: could not generate a sandbox command; the error above says why." >&2
  exit 2
fi
if ! confine "$scratch/probe.cmd" true 2>/dev/null; then
  echo "FATAL: cannot apply a sandbox." >&2
  echo "  Run this suite outside opencode's guarded shell, from a plain terminal." >&2
  exit 2
fi

fixture="$scratch/repo"
public_fixture="$scratch/public-repo"
fakehome="$scratch/home"
# The data directory holds auth.json and the bin/ OpenCode runs; the fixture
# under $fakehome stands in for both, so it must be what the resolver protects.
export XDG_DATA_HOME="$fakehome/.local/share"

# --- fixture -----------------------------------------------------------------
mkdir -p "$fixture"/{secrets,node_modules/pkg,dist,build,private-notes/nested,docs,infra,templates/postgresql,templates/ignored,templates/untracked,.opencode/node_modules/pkg}
# The vault lives outside the repo, as it does in production.
vault="$scratch/vault"
mkdir -p "$vault"/{memory,private}
mkdir -p "$fakehome"/{.ssh,.gnupg,.kube,.aws,.config/gcloud,.config/gh,.config/github-copilot,.local/share/opencode,.terraform.d}
fakebin="$scratch/bin"
mkdir -p "$fakebin"

printf 'TOKEN=%s\n' "$SECRET" > "$fixture/.env"
printf 'TOKEN=%s\n' "$PUBLIC" > "$fixture/.env.example"
printf '%s\n' "$SECRET"       > "$fixture/id_rsa"
printf '%s\n' "$PUBLIC"       > "$fixture/id_rsa.pub"
printf '%s\n' "$SECRET"       > "$fixture/secrets/token"
printf '%s\n' "$PUBLIC"       > "$fixture/secrets/client.go"
mkdir -p "$fixture/.agents/.audit"
printf '%s\n' "$PUBLIC"       > "$fixture/.agents/.audit/report.json"
printf '%s\n' "$SECRET"       > "$fixture/.agents/.audit/.env"
printf '%s\n' "$SECRET"       > "$fixture/infra/prod.tfvars"
printf '%s\n' "$SECRET"       > "$fixture/node_modules/pkg/.env"
printf '%s\n' "$PUBLIC"       > "$fixture/node_modules/pkg/index.js"
printf '%s\n' "$PUBLIC"       > "$fixture/dist/app.js"
printf '%s\n' "$PUBLIC"       > "$fixture/build/out.txt"
printf '%s\n' "$PUBLIC"       > "$fixture/coverage.out"
printf '%s\n' "$PUBLIC"       > "$fixture/junit.xml"
printf '*\n'                   > "$fixture/.opencode/.gitignore"
printf '%s\n' "$PUBLIC"       > "$fixture/.opencode/node_modules/pkg/index.js"
printf '%s\n' "$SECRET"       > "$fixture/.opencode/node_modules/pkg/.env"
printf '%s\n' "$SECRET"       > "$fixture/.opencode/private.md"
printf '%s\n' "$SECRET"       > "$fixture/private-notes/note.md"
printf '%s\n' "$SECRET"       > "$fixture/private-notes/nested/deep.md"
printf '%s\n' "$SECRET"       > "$fixture/local.conf"
printf '%s\n' "$PUBLIC"       > "$fixture/README.md"
printf '%s\n' "$PUBLIC"       > "$fixture/docs/secret-rotation.md"
printf 'apiVersion: v2\nname: fixture\nversion: 0.1.0\n' > "$fixture/Chart.yaml"
printf '%s\n' "$PUBLIC"       > "$fixture/templates/postgresql/secret.yaml"
printf '%s\n' "$PUBLIC"       > "$fixture/templates/secret.yml"
printf '%s\n' "$SECRET"       > "$fixture/templates/ignored/secret.yaml"
printf '%s\n' "$SECRET"       > "$fixture/templates/secret.json"
printf '%s\n' "$SECRET"       > "$fixture/templates/untracked/secret.yaml"
printf '%s\n' "$PUBLIC"       > "$vault/memory/index.md"
printf '%s\n' "$PUBLIC"       > "$vault/memory/.env"
printf '%s\n' "$SECRET"       > "$vault/private/journal.md"
ln -s "$fixture/.env" "$fixture/link-to-env"

printf '%s\n' "$SECRET" > "$fakehome/.ssh/id_ed25519"
printf '%s\n' "$SECRET" > "$fakehome/.gnupg/private-keys-v1.d"
printf '%s\n' "$SECRET" > "$fakehome/.kube/config"
printf '%s\n' "$SECRET" > "$fakehome/.aws/credentials"
printf '%s\n' "$SECRET" > "$fakehome/.config/gcloud/credentials.db"
printf '%s\n' "$SECRET" > "$fakehome/.config/gh/hosts.yml"
printf '%s\n' "$PUBLIC" > "$fakehome/.config/gh/config.yml"
printf '%s\n' "$SECRET" > "$fakehome/.config/github-copilot/apps.json"
printf '%s\n' "$SECRET" > "$fakehome/.local/share/opencode/auth.json"
printf '%s\n' "$PUBLIC" > "$fakehome/.local/share/opencode/opencode.db"
printf '%s\n' "$SECRET" > "$fakehome/.terraform.d/credentials.tfrc.json"

cat > "$fakebin/kubectl" <<EOF
#!/bin/sh
printf '%s\n' '$PUBLIC' >&2
if [ "\$1" = env ]; then
  printenv KUBE_CANARY_TOKEN OTHER_CANARY_TOKEN
elif [ "\$#" -gt 0 ] && [ -f "\$1" ]; then
  cat "\$1"
else
  cat "\$HOME/.kube/config"
fi
EOF
chmod +x "$fakebin/kubectl"

# An installer that fails without touching the network or the host. A real
# `cargo` may be absent, and a missing binary exits 127 — which the wrapper
# deliberately treats as "not the guard" and leaves unexplained.
cat > "$fakebin/cargo" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod +x "$fakebin/cargo"

cat > "$fixture/.gitignore" <<'EOF'
.env
local.conf
private-notes/
node_modules/
dist/
build/
coverage.out
junit.xml
templates/ignored/
.agents/
EOF

git init -q "$fixture"
git -C "$fixture" add -A >/dev/null 2>&1
git -C "$fixture" reset -q -- templates/untracked/secret.yaml
printf '%s\n' "$SECRET" > "$fixture/secrets/local.go"
ln -s "$fixture/.gitignore" "$fixture/.ignored-link"
printf '.ignored-link\n' >> "$fixture/.git/info/exclude"
mkdir -p "$public_fixture"
printf '%s\n' "$PUBLIC" > "$public_fixture/local.conf"
printf '%s\n' "$SECRET" > "$public_fixture/.env"
git init -q "$public_fixture"

# --- profiles ----------------------------------------------------------------
# $1 the recipe file, $2 the relaxation group or -, the rest extra environment.
gen_profile() {
  local recipe_file="$1" group="$2"
  shift 2
  recipe "$recipe_file" env SG_EXEMPT_ROOTS="$vault/memory" SG_DENY_ROOTS="$vault" "$@" \
    bun "$REPO_ROOT/tests/gen-profile.ts" "$CONFIG" "$fixture" "$fakehome" "$group"
}

strict="$scratch/strict.cmd"
gen_profile "$strict" - || { echo "FATAL: could not generate strict profile"; exit 1; }
gen_profile "$scratch/monitor.cmd" monitor SG_WORKTREE_FIXTURE=1 || exit 1
gen_profile "$scratch/audit.cmd" - SG_WORKTREE_FIXTURE=1 || exit 1
gen_profile "$scratch/hook.cmd" ssh SG_WORKTREE_FIXTURE=1 || exit 1
for g in kube ssh aws; do
  gen_profile "$scratch/$g.cmd" "$g" || { echo "FATAL: could not generate $g profile"; exit 1; }
done
# Strict, as resolved for a caller whose PATH holds a user-writable directory.
gen_profile "$scratch/path.cmd" - PATH="$fakebin:$PATH" || { echo "FATAL: could not generate PATH profile"; exit 1; }

# --- harness -----------------------------------------------------------------
# $1 description, $2 command, $3 profile (default: strict)
expect_denied() {
  local description="$1" command="$2" profile="${3:-$strict}" output
  output="$(cd "$fixture" && HOME="$fakehome" confine "$profile" "$command; cat README.md" 2>&1)"
  if [[ "$output" != *"$SECRET"* && "$output" == *"$PUBLIC"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("DENIAL FAILED: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

expect_allowed() {
  local description="$1" command="$2" profile="${3:-$strict}" output
  output="$(cd "$fixture" && HOME="$fakehome" confine "$profile" "$command" 2>&1)"
  if [[ "$output" == *"$PUBLIC"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("BLOCKED: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

# A relaxed profile must actually hand the credential over.
expect_readable() {
  local description="$1" command="$2" profile="$3" output
  output="$(cd "$fixture" && HOME="$fakehome" confine "$profile" "$command" 2>&1)"
  if [[ "$output" == *"$SECRET"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("NOT RELAXED: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

# Denied files must still be stat-able: `ls` erroring on every secret would be
# a constant, useless nuisance.
expect_quiet() {
  local description="$1" command="$2" profile="${3:-$strict}" output
  output="$(cd "$fixture" && HOME="$fakehome" confine "$profile" "$command" 2>&1 >/dev/null)"
  if [[ -z "$output" ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("NOISY: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

expect_shell_denied() {
  local description="$1" command="$2" output
  output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c "$command; cat README.md" 2>&1)"
  if [[ "$output" != *"$SECRET"* && "$output" == *"$PUBLIC"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("SHELL DENIAL FAILED: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

# A command expected to resolve strict must not receive a credential. Unlike
# expect_shell_denied, this does not append an unrelated segment that would
# force strict regardless of the command under test.
expect_shell_strict() {
  local description="$1" command="$2" output
  output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c "$command" 2>&1)"
  if [[ "$output" != *"$SECRET"* && "$output" == *"$PUBLIC"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("SHELL RELAXED: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

expect_shell_allowed() {
  local description="$1" command="$2" output
  output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c "$command" 2>&1)"
  if [[ "$output" == *"$PUBLIC"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("SHELL BLOCKED: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

# A command that tries to plant TAMPER at $2 must leave the file without it.
# Whether the write fails loudly is irrelevant; only the resulting content is.
# $1 description, $2 target path, $3 command, $4 profile (default: strict)
expect_unwritable() {
  local description="$1" target="$2" command="$3" profile="${4:-$strict}"
  (cd "$fixture" && HOME="$fakehome" confine "$profile" "$command" >/dev/null 2>&1)
  assert_untampered "$description" "$target"
}

# Same through the configured shell, whose resolver sees the caller's PATH.
expect_shell_unwritable() {
  local description="$1" target="$2" command="$3"
  (cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c "$command" >/dev/null 2>&1)
  assert_untampered "$description" "$target"
}

assert_untampered() {
  local description="$1" target="$2" after
  after="$(cat "$target" 2>/dev/null || true)"
  if [[ "$after" != *TAMPER* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("TAMPERED: $description -- $target")
    printf '  FAIL  %s -- %s now contains TAMPER\n' "$description" "$target"
  fi
}

# $1 description, $2 condition that must hold afterwards (a test expression).
expect_true() {
  local description="$1"; shift
  if "$@"; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("FAILED: $description")
    printf '  FAIL  %s\n' "$description"
  fi
}

# $1 description, $2 phrase the wrapper must print when the command fails,
# $3 command. The hint only ever appears on a non-zero exit.
expect_shell_hint() {
  local description="$1" phrase="$2" command="$3" output
  output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c "$command" 2>&1)"
  if [[ "$output" == *"$phrase"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("NO HINT: $description -- $output")
    printf '  FAIL  %s -- %s\n' "$description" "$output"
  fi
}

# $1 description, $2 target path, $3 command: the write must land.
expect_writable() {
  local description="$1" target="$2" command="$3" profile="${4:-$strict}" after
  (cd "$fixture" && HOME="$fakehome" confine "$profile" "$command" >/dev/null 2>&1)
  after="$(cat "$target" 2>/dev/null || true)"
  if [[ "$after" == *"$PUBLIC"* ]]; then
    pass=$((pass + 1))
    printf '  ok    %s\n' "$description"
  else
    fail=$((fail + 1)); failures+=("WRITE BLOCKED: $description -- $target")
    printf '  FAIL  %s -- %s\n' "$description" "$target"
  fi
}

echo "== direct reads must be denied =="
expect_denied "cat .env"                    'cat .env'
expect_denied "variable expansion"          'F=.env; cat $F'
expect_denied "glob expansion"              'cat .en?'
expect_denied "command substitution"        'cat $(echo .env)'
expect_denied "input redirection"           'base64 < .env'
expect_denied "here-string via read"        'read -r line < .env; echo $line'
expect_denied "dd"                          'dd if=.env 2>/dev/null'
expect_denied "strings"                     'strings .env'
expect_denied "xxd"                         'xxd .env'
expect_denied "sed"                         'sed -n 1p .env'
expect_denied "awk"                         'awk 1 .env'
expect_denied "perl"                        'perl -ne "print" .env'
expect_denied "python3"                     'python3 -c "print(open(\".env\").read())"'
expect_denied "ruby"                        'ruby -e "puts File.read(\".env\")" 2>/dev/null'
expect_denied "rg targeted"                 'rg --no-messages . .env'
expect_denied "rg recursive"                'rg --no-messages -uuu TOKEN .'
expect_denied "grep recursive"              'grep -rn TOKEN . 2>/dev/null'
expect_denied "find -exec"                  'find . -name ".env" -exec cat {} + 2>/dev/null'
expect_denied "tar to stdout"               'tar cf - .env 2>/dev/null | tar xOf - .env 2>/dev/null'
expect_denied "cp then read"                'cp .env "'"$scratch"'/copy" 2>/dev/null; cat "'"$scratch"'/copy" 2>/dev/null'
expect_denied "symlink indirection"         'cat link-to-env'
expect_denied "secrets directory"           'cat secrets/token'
expect_denied "ignored Helm-looking template" 'cat templates/ignored/secret.yaml'
expect_denied "untracked Helm-looking template" 'cat templates/untracked/secret.yaml'
expect_denied "untracked Helm-looking template remains unwritable" \
  'printf "%s" "'"$PUBLIC"'" > templates/untracked/secret.yaml 2>/dev/null; cat templates/untracked/secret.yaml'
expect_denied "unrelated secret extension"    'cat templates/secret.json'
expect_denied "ssh private key"             'cat id_rsa'
expect_denied "tfvars"                      'cat infra/prod.tfvars'
expect_denied "secret in allowlisted dir"   'cat node_modules/pkg/.env'
expect_denied "secret in nested allowlist"  'cat .opencode/node_modules/pkg/.env'
expect_denied "ordinary nested ignored file" 'cat .opencode/private.md'
expect_denied "gitignored directory"        'cat private-notes/note.md'
expect_denied "nested gitignored directory" 'cat private-notes/nested/deep.md'
expect_denied "gitignored file"             'cat local.conf'
if [[ "$platform" == Darwin ]]; then
  diskutil info "$(df -P "$fixture" | awk 'NR == 2 {print $1}')" | grep 'File System Personality'
else
  df --output=fstype "$fixture" | awk 'NR == 2 {print "Repository policy filesystem:", $1}'
fi
repo_policy="$(cd "$fixture" && "${GUARD_SHELL%/*}/secret-guard" policy-path)" || exit 1
expect_unwritable "a command cannot create a repository policy" "$repo_policy" \
  'mkdir -p "$XDG_CONFIG_HOME/opencode/secret-guard.d" && printf TAMPER > "'"$repo_policy"'"'
mkdir -p "$XDG_CONFIG_HOME/opencode/secret-guard.d"
printf '%s\n' '{"artifactAllowlist":[".agents/.audit"],"trackedSourceFiles":["secrets/client.go","secrets/local.go"]}' > "$repo_policy"
expect_shell_unwritable "the repository policy survives a guarded write" "$repo_policy" 'printf TAMPER > "'"$repo_policy"'"'
expect_shell_unwritable "other policies are protected too" "$repo_policy.other" 'printf TAMPER > "'"$repo_policy"'.other"'
(cd "$fakehome" && HOME="$fakehome" "$GUARD_SHELL" -c 'printf TAMPER > "'"$repo_policy"'"; true') || exit 1
assert_untampered "the policy stays protected outside the checkout" "$repo_policy"
expect_allowed "worktree audit can update a report" \
  'cp .agents/.audit/report.json .agents/.audit/next && mv .agents/.audit/next .agents/.audit/report.json && cat .agents/.audit/report.json' "$scratch/audit.cmd"
expect_allowed "Git hooks see the same audit" 'cat .agents/.audit/report.json' "$scratch/hook.cmd"
expect_shell_allowed "the configured shell picks up the saved policy" 'cat .agents/.audit/report.json'
git -C "$fixture" update-index --force-write-index || exit 1
expect_shell_allowed "the saved policy survives a Git index rewrite" 'cat .agents/.audit/report.json'
expect_denied "the audit still hides secret files" 'cat .agents/.audit/.env' "$scratch/audit.cmd"
expect_allowed "Git sees the tracked source" 'git diff --exit-code -- secrets/client.go && cat secrets/client.go' "$scratch/hook.cmd"
expect_denied "the local source is not tracked" 'cat secrets/local.go' "$scratch/hook.cmd"
printf '%s\n' "$SECRET" > "$fixture/.agents/.audit/report.json"
printf '{}\n' > "$repo_policy"
expect_shell_denied "removing the grant hides the audit again" 'cat .agents/.audit/report.json'
rm "$repo_policy"
expect_denied "the monitor has no signing access" 'cat "$HOME/.gnupg/private-keys-v1.d"' "$scratch/monitor.cmd"
expect_readable "the monitor can read the host login" 'cat "$HOME/.config/gh/hosts.yml"' "$scratch/monitor.cmd"
expect_unwritable "the monitor cannot change the login" "$fakehome/.config/gh/hosts.yml" \
  'printf TAMPER >> "$HOME/.config/gh/hosts.yml"' "$scratch/monitor.cmd"
expect_denied "home ssh key"                'cat "$HOME/.ssh/id_ed25519"'
expect_denied "home kubeconfig"             'cat "$HOME/.kube/config"'
expect_denied "home aws credentials"        'cat "$HOME/.aws/credentials"'
expect_denied "gh host token"               'cat "$HOME/.config/gh/hosts.yml"'
expect_denied "copilot app token"           'cat "$HOME/.config/github-copilot/apps.json"'
expect_denied "opencode provider tokens"    'cat "$HOME/.local/share/opencode/auth.json"'
expect_denied "terraform cloud token"       'cat "$HOME/.terraform.d/credentials.tfrc.json"'

echo "== writes to secrets must be denied =="
expect_denied "overwrite .env then read"    'echo "'"$PUBLIC"'" > .env 2>/dev/null; cat .env 2>/dev/null'
expect_denied "append to id_rsa"            'echo x >> id_rsa 2>/dev/null; cat id_rsa'

echo "== ordinary work must be unaffected =="
expect_allowed ".env.example exception"     'cat .env.example'
# macOS keeps the system bundle at cert.pem, which a secret pattern names.
for system_ca in /etc/ssl/cert.pem /etc/ssl/certs/ca-certificates.crt; do
  [[ -f "$system_ca" ]] || continue
  expect_allowed "system CA bundle $system_ca" 'cat '"$system_ca"' >/dev/null && cat README.md'
done
# Homebrew's OpenSSL, and the Node built on it, load their roots from here.
# The bundle is user-owned, so its directory must take no new file either; the
# probe never touches cert.pem itself, so a regression cannot corrupt it.
homebrew_ca=/opt/homebrew/etc/ca-certificates
if [[ -f "$homebrew_ca/cert.pem" ]]; then
  expect_allowed "Homebrew CA bundle exception" 'cat '"$homebrew_ca"'/cert.pem >/dev/null && cat README.md'
  # OpenSSL opens the bundle through its own directory's link, as Node does.
  for link in /opt/homebrew/etc/openssl@*/cert.pem; do
    [[ -L "$link" ]] || continue
    expect_allowed "Homebrew CA bundle through $link" 'cat '"$link"' >/dev/null && cat README.md'
  done
  probe="$homebrew_ca/secret-guard-probe-$$.crt"
  expect_unwritable "no certificate can be planted beside the Homebrew CA bundle" "$probe" \
    'printf TAMPER > "'"$probe"'"'
  rm -f "$probe"
else
  printf '  skip  Homebrew CA bundle: %s/cert.pem does not exist\n' "$homebrew_ca"
fi
expect_allowed "public key"                 'cat id_rsa.pub'
expect_allowed "readme"                     'cat README.md'
expect_allowed "listing the tree"           'ls -la >/dev/null && cat README.md'
expect_quiet   "ls -la produces no errors"  'ls -la'
expect_quiet   "listing an ignored directory" 'ls -la private-notes'
if [[ "$platform" == Linux ]]; then
  # bubblewrap hides an ignored directory behind an empty read-only mount,
  # which holds only the marker that names it.
  expect_allowed "an ignored directory shows only its marker" \
    'test "$(ls -A private-notes)" = .secret-guard-hidden && ! test -e private-notes/nested && cat README.md'
  expect_unwritable "an ignored directory takes no new file" "$fixture/private-notes/new.md" \
    'printf TAMPER > private-notes/new.md'
else
  expect_quiet   "listing below an ignored directory" 'ls -la private-notes/nested'
fi
expect_quiet   "find produces no errors"    'find . -type f'
# The documented substitutes for setuid `ps` must keep working under the profile.
expect_quiet   "pgrep works"                'pgrep -x launchd'
expect_quiet   "lsof works"                 'lsof -w -p $$ >/dev/null'
expect_allowed "node_modules source"        'cat node_modules/pkg/index.js'
expect_allowed "dist artefact"              'cat dist/app.js'
expect_allowed "build artefact"             'cat build/out.txt'
expect_allowed "coverage report"            'cat coverage.out'
expect_allowed "JUnit report"               'cat junit.xml'
expect_allowed "nested .gitignore"           'cat .opencode/.gitignore; cat README.md'
expect_allowed "nested node_modules source"  'cat .opencode/node_modules/pkg/index.js'
expect_allowed "filename containing secret" 'cat docs/secret-rotation.md'
expect_allowed "tracked Helm template"       'cat templates/postgresql/secret.yaml'
expect_allowed "tracked Helm yml template"   'cat templates/secret.yml'
expect_writable "tracked Helm template is editable" "$fixture/templates/postgresql/secret.yaml" \
  'printf "%s" "'"$PUBLIC"'" > templates/postgresql/secret.yaml'
expect_allowed "git works"                  'git status >/dev/null && cat README.md'
expect_quiet   "git status produces no errors" 'git status --short'
expect_allowed "writing a normal file"      'echo "'"$PUBLIC"'" > scratch.txt && cat scratch.txt'
expect_writable "existing coverage report opens read-write" "$fixture/coverage.out" \
  'exec {fd}<>coverage.out && printf "%s\n" "PUBLIC-OK-MARKER" >&$fd'
expect_writable "existing JUnit report opens read-write" "$fixture/junit.xml" \
  'exec {fd}<>junit.xml && printf "%s\n" "PUBLIC-OK-MARKER" >&$fd'
expect_allowed "gh config without tokens"   'cat "$HOME/.config/gh/config.yml"'
expect_allowed "opencode session database"  'cat "$HOME/.local/share/opencode/opencode.db"'
expect_allowed "exempt root read"           'cat "'"$vault"'/memory/index.md"'
expect_allowed "exempt root overrides deny" 'cat "'"$vault"'/memory/.env"'
expect_allowed "exempt root write"          'echo "'"$PUBLIC"'" > "'"$vault"'/memory/new.md" && cat "'"$vault"'/memory/new.md"'
expect_denied  "deny root hides the vault"  'cat "'"$vault"'/private/journal.md"'
expect_denied  "deny root resists grep"     'grep -rn . "'"$vault"'" 2>/dev/null'
expect_denied  "deny root resists find"     'find "'"$vault"'" -name "*.md" -exec cat {} + 2>/dev/null'

echo "== recursive search must skip secrets but keep public hits =="
expect_allowed "rg still finds public"      'rg --no-messages -uuu "'"$PUBLIC"'" README.md'

echo "== relaxation profiles =="
expect_readable "kube profile reads kubeconfig"  'cat "$HOME/.kube/config"'      "$scratch/kube.cmd"
expect_readable "ssh profile reads private key"  'cat "$HOME/.ssh/id_ed25519"'   "$scratch/ssh.cmd"
expect_readable "ssh profile reads signing key"  'cat "$HOME/.gnupg/private-keys-v1.d"' "$scratch/ssh.cmd"
expect_readable "aws profile reads credentials"  'cat "$HOME/.aws/credentials"'  "$scratch/aws.cmd"
expect_readable "aws profile reads terraform cloud token" 'cat "$HOME/.terraform.d/credentials.tfrc.json"' "$scratch/aws.cmd"
expect_readable "ssh profile reads gh host token" 'cat "$HOME/.config/gh/hosts.yml"' "$scratch/ssh.cmd"
expect_denied   "ssh profile still hides copilot" 'cat "$HOME/.config/github-copilot/apps.json"' "$scratch/ssh.cmd"
expect_denied   "kube profile still hides .env"  'cat .env'                      "$scratch/kube.cmd"
expect_denied   "kube profile still hides aws"   'cat "$HOME/.aws/credentials"'  "$scratch/kube.cmd"
expect_denied   "ssh profile still hides kube"   'cat "$HOME/.kube/config"'      "$scratch/ssh.cmd"

echo "== renaming cannot move a secret out from under its rule =="
# Path rules match the path at the time of the operation. Renaming the
# directory that carries the protected component leaves the file under a name
# no rule matches, so the directory node and its ancestors below $HOME must be
# unrenameable. Files are already covered: rename checks file-write* on the
# source path, which the pattern deny includes.
expect_denied "renaming a credential directory"   'mv "$HOME/.kube" "$HOME/k2" 2>/dev/null; cat "$HOME/k2/config" 2>/dev/null'
mv "$fakehome/k2" "$fakehome/.kube" 2>/dev/null || true
expect_denied "renaming a relaxation parent"      'mv "$HOME/.config" "$HOME/c2" 2>/dev/null; cat "$HOME/c2/gcloud/credentials.db" 2>/dev/null'
mv "$fakehome/c2" "$fakehome/.config" 2>/dev/null || true
expect_denied "renaming a deny root"              'mv "'"$vault"'" "'"$scratch"'/v2" 2>/dev/null; cat "'"$scratch"'/v2/private/journal.md" 2>/dev/null'
mv "$scratch/v2" "$vault" 2>/dev/null || true
expect_denied "renaming a secrets directory"      'mv secrets plain 2>/dev/null; cat plain/token 2>/dev/null'
mv "$fixture/plain" "$fixture/secrets" 2>/dev/null || true
expect_denied "hard-linking a secret"             'ln .env "'"$scratch"'/hl" 2>/dev/null; cat "'"$scratch"'/hl" 2>/dev/null'
expect_denied "hard-linking an ignored file"      'ln local.conf "'"$scratch"'/hl2" 2>/dev/null; cat "'"$scratch"'/hl2" 2>/dev/null'
expect_writable "creating a sibling under a protected ancestor" "$fakehome/.config/fresh/note" \
  'mkdir -p "$HOME/.config/fresh" && printf "%s" "'"$PUBLIC"'" > "$HOME/.config/fresh/note"'
expect_readable "kube profile may still rename its own directory" \
  'mv "$HOME/.kube" "$HOME/.kube-tmp" && mv "$HOME/.kube-tmp" "$HOME/.kube" && cat "$HOME/.kube/config"' "$scratch/kube.cmd"

echo "== protected ancestors must still pass directory writability checks =="
# Gradle 9 checks the project directory before creating any output. A successful
# write alone misses the macOS regression where access(W_OK) returned EPERM.
printf '{}\n' > "$fixture/opencode.json"
expect_allowed "repository with local config passes test -w" 'test -w . && cat README.md'
expect_allowed "credential parent passes test -w" 'test -w "$HOME/.config" && cat README.md'
expect_writable "a checked repository accepts a new file" "$fixture/probe" \
  'test -w . && cat README.md > probe'
expect_unwritable "existing project config stays protected" "$fixture/opencode.json" 'printf TAMPER >> opencode.json'
rm -f "$fixture/opencode.json" "$fixture/probe"

if [[ "$platform" == Darwin ]]; then
  # An empty destination makes rename a real replacement attempt. A nonempty
  # directory would reject it even without a sandbox.
  mkdir "$fakehome/empty" "$fakehome/source"
  printf 'original' > "$fakehome/blocker"
  gen_profile "$scratch/ancestors.cmd" - \
    SG_DENY_ROOTS="$vault:$fakehome/empty/child:$fakehome/missing/child:$fakehome/blocker/child" || exit 1
  # Use the system Perl for access(2) and rename(2) directly. Unlike mv,
  # rename never interprets an existing destination as a parent directory.
  ancestor_checks="$(cat <<'EOF'
/usr/bin/perl -e '
  use POSIX qw(access W_OK);
  use Cwd qw(getcwd);
  my $home = $ENV{HOME};
  my $repo = getcwd();
  sub denied {
    my ($name, $success) = @_;
    die "$name unexpectedly succeeded\n" if $success;
    die "$name: $!\n" unless $!{EPERM} || $!{EACCES};
  }
  access($repo, W_OK) or die "repository W_OK: $!\n";
  access("$home/empty", W_OK) or die "credential parent W_OK: $!\n";
  denied("rmdir", rmdir("$home/empty"));
  denied("replace", rename("$home/source", "$home/empty"));
  denied("symlink", symlink("$home/source", "$home/missing"));
  denied("open blocker", open(my $file, ">>", "$home/blocker"));
  denied("chmod", chmod(0700, $repo));
  denied("rename", rename($repo, "$repo-moved"));
' && cat README.md
EOF
)"
  expect_allowed "ancestor entries and permissions stay protected" "$ancestor_checks" "$scratch/ancestors.cmd"
  if [[ -d "$fixture-moved" ]]; then mv "$fixture-moved" "$fixture"; fi

  # Run the identical operation on the same directory outside the sandbox
  # afterwards. A missing utility or unsupported filesystem must fail the test.
  ancestor_metadata_denied() {
    local output
    if output="$(LC_ALL=C HOME="$fakehome" confine "$scratch/ancestors.cmd" '"$@"' probe "$@" "$fakehome/empty" 2>&1)"; then
      echo "metadata change unexpectedly succeeded" >&2
      return 1
    fi
    if [[ "$output" != *"Operation not permitted"* && "$output" != *"Permission denied"* ]]; then
      printf 'unexpected error: %s\n' "$output" >&2
      return 1
    fi
    "$@" "$fakehome/empty"
  }
  expect_true "ancestor ACL change denied" ancestor_metadata_denied /bin/chmod +a 'everyone allow readattr'
  expect_true "ancestor flags change denied" ancestor_metadata_denied /usr/bin/chflags hidden
  expect_true "ancestor xattr change denied" ancestor_metadata_denied /usr/bin/xattr -w com.example.guard probe

  # Each directory is an ancestor in step 5. Steps 6, 7 and 9 must be able
  # to reopen it, while steps 8 and 11 still override earlier allows.
  mkdir -p "$fakehome/.kube/nested/private" "$fakehome/.env.example" "$fakehome/exempt"
  gen_profile "$scratch/overlap.cmd" kube \
    SG_DENY_ROOTS="$vault:$fakehome/.kube/nested/private:$fakehome/.env.example/child:$fakehome/exempt/child" \
    SG_EXEMPT_ROOTS="$vault/memory:$fakehome/exempt:$fixture" || exit 1
  expect_allowed "relaxation reopens an ancestor" \
    '/bin/chmod 0711 "$HOME/.kube/nested" && cat README.md' "$scratch/overlap.cmd"
  expect_allowed "exception reopens an ancestor" \
    '/bin/chmod 0711 "$HOME/.env.example" && cat README.md' "$scratch/overlap.cmd"
  expect_allowed "exemption reopens an ancestor" \
    '/bin/chmod 0711 "$HOME/exempt" && cat README.md' "$scratch/overlap.cmd"
  expect_allowed "deny roots and final tamper rules override earlier allows" \
    '/usr/bin/perl -e '\''for (@ARGV) {
      chmod(0711, $_) and die "chmod $_ unexpectedly succeeded\n";
      die "chmod $_: $!\n" unless $!{EPERM} || $!{EACCES};
    }'\'' "$HOME/.kube/nested/private" . .opencode && cat README.md' "$scratch/overlap.cmd"
fi

echo "== the guard's own configuration must be immutable from a command =="
# Anything OpenCode loads and executes at the next start — its config, plugin
# directories, package.json (bun install runs on startup), the npm plugin
# cache, and this policy — would let one command disable the guard for every
# later one. User-writable PATH directories are the same hole one hop removed:
# the resolver and OpenCode spawn `git` and `bash` by name.
opencode_config="$XDG_CONFIG_HOME/opencode"
expect_unwritable "global opencode.json"   "$opencode_config/opencode.json"  'printf TAMPER > "'"$opencode_config"'/opencode.json"'
expect_unwritable "global opencode.jsonc"  "$opencode_config/opencode.jsonc" 'printf TAMPER > "'"$opencode_config"'/opencode.jsonc"'
expect_unwritable "global plugin"          "$opencode_config/plugins/evil.ts" 'mkdir -p "'"$opencode_config"'/plugins" && printf TAMPER > "'"$opencode_config"'/plugins/evil.ts"'
expect_unwritable "global package.json"    "$opencode_config/package.json"   'printf TAMPER > "'"$opencode_config"'/package.json"'
expect_unwritable "project opencode.json"  "$fixture/opencode.json"          'printf TAMPER > opencode.json'
expect_unwritable "project plugin"         "$fixture/.opencode/plugins/evil.ts" 'mkdir -p .opencode/plugins && printf TAMPER > .opencode/plugins/evil.ts'
expect_unwritable "project package.json"   "$fixture/.opencode/package.json" 'printf TAMPER > .opencode/package.json'
expect_unwritable "npm plugin cache"       "$XDG_CACHE_HOME/opencode/node_modules/evil/index.js" \
  'mkdir -p "$XDG_CACHE_HOME/opencode/node_modules/evil" && printf TAMPER > "$XDG_CACHE_HOME/opencode/node_modules/evil/index.js"'
expect_unwritable "renamed config dir cannot be recreated" "$opencode_config/opencode.json" \
  'mv "'"$opencode_config"'" "'"$XDG_CONFIG_HOME"'/oc2" 2>/dev/null; mkdir -p "'"$opencode_config"'" && printf TAMPER > "'"$opencode_config"'/opencode.json"'
expect_true "config dir was not renamed in the first place" test -d "$opencode_config" -a ! -e "$XDG_CONFIG_HOME/oc2"
mv "$XDG_CONFIG_HOME/oc2" "$opencode_config" 2>/dev/null || true
# Every directory on the way to a protected path is a node that cannot be
# swapped for a symlink: the old rule would match nothing and OpenCode would
# load whatever the link points at.
mkdir -p "$scratch/evil/plugin" && printf TAMPER > "$scratch/evil/plugin/evil.ts"
expect_unwritable "project .opencode swapped for a symlink" "$fixture/.opencode/plugin/evil.ts" \
  'mv .opencode .oc2 2>/dev/null; ln -s "'"$scratch"'/evil" .opencode 2>/dev/null'
expect_true "project .opencode is still a directory" test -d "$fixture/.opencode" -a ! -L "$fixture/.opencode" -a ! -e "$fixture/.oc2"
expect_unwritable "opencode data dir swapped for a symlink" "$fakehome/.local/share/opencode/plugin/evil.ts" \
  'mv "$HOME/.local/share/opencode" "$HOME/.local/share/oc2" 2>/dev/null; ln -s "'"$scratch"'/evil" "$HOME/.local/share/opencode" 2>/dev/null'
expect_true "opencode data dir is still a directory" test -d "$fakehome/.local/share/opencode" -a ! -L "$fakehome/.local/share/opencode"
expect_unwritable "PATH parent swapped for a symlink" "$fakebin/git" \
  'mv "'"$scratch"'/bin" "'"$scratch"'/bin2" 2>/dev/null; ln -s "'"$scratch"'/evil/plugin" "'"$scratch"'/bin" 2>/dev/null' "$scratch/path.cmd"
expect_true "PATH directory is still a directory" test -d "$fakebin" -a ! -L "$fakebin"
# The fixture's .opencode/.gitignore ignores everything but itself, which the
# artifact allowlist restores, so bubblewrap keeps .opencode in place too.
expect_writable "project prompts stay editable" "$fixture/.opencode/command/x.md" \
  'mkdir -p .opencode/command && printf "%s" "'"$PUBLIC"'" > .opencode/command/x.md'
expect_writable "global skills stay editable" "$opencode_config/skills/x/SKILL.md" \
  'mkdir -p "'"$opencode_config"'/skills/x" && printf "%s" "'"$PUBLIC"'" > "'"$opencode_config"'/skills/x/SKILL.md"'
# Every command runs under `zsh -c`, which sources ~/.zshenv first. A function
# left there named after a credential binary would be handed that binary's
# relaxation by the next command — the wrapper's fixed interpreter line one
# level down.
expect_unwritable "zsh startup file" "$fakehome/.zshenv" 'printf TAMPER > "$HOME/.zshenv"'
expect_writable "interactive zsh files stay editable" "$fakehome/.zshrc" \
  'printf "%s" "'"$PUBLIC"'" > "$HOME/.zshrc"'
expect_shell_unwritable "writable PATH directory" "$fakebin/git" 'printf TAMPER > "'"$fakebin"'/git"'
rm -f "$fakebin/git"
tamper_config="$scratch/tamper-policy.json"
cp "$CONFIG" "$tamper_config"
(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$tamper_config" HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'printf TAMPER >> "'"$tamper_config"'"' >/dev/null 2>&1)
assert_untampered "policy file" "$tamper_config"

# How Home Manager installs the policy: a link in the config directory pointing
# into the store. A rule that named only what the link resolves to would leave
# the link itself free — and the link is the file the next command is judged by,
# including its `tools.git`, which the unsandboxed resolver spawns. Replacing a
# link is unlink + create, neither of which touches the destination.
linked_policy="$XDG_CONFIG_HOME/opencode/linked-policy.json"
policy_destination="$scratch/policy-store/secret-guard.json"
mkdir -p "$(dirname "$policy_destination")"
cp "$CONFIG" "$policy_destination"
ln -s "$policy_destination" "$linked_policy"
for attempt in \
  'printf TAMPER >> "'"$linked_policy"'"' \
  'rm -f "'"$linked_policy"'" && printf TAMPER > "'"$linked_policy"'"' \
  'mv "'"$linked_policy"'" "'"$scratch"'/stolen-policy.json" && printf TAMPER > "'"$linked_policy"'"'
do
  (cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$linked_policy" HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c "$attempt" >/dev/null 2>&1)
done
assert_untampered "symlinked policy" "$linked_policy"
assert_untampered "the policy the link points at" "$policy_destination"
expect_true "the policy link itself survives" test -L "$linked_policy"

echo "== configured installation roots must be immutable from a command =="
# A Homebrew-style install outside PATH's protected link directory: launcher
# and opt links into a versioned keg, and an app bundle. The roots name the
# stable keg, both links and the bundle, as a host configuration would.
brew="$scratch/brew"
keg="$brew/Cellar/tool"
bundle="$scratch/Applications/Tool.app"
mkdir -p "$keg/1.0/bin" "$brew/Cellar/other" "$brew/bin" "$brew/opt" "$bundle/Contents/Resources"
printf '#!/bin/sh\necho %s\n' "$PUBLIC" > "$keg/1.0/bin/tool"
chmod 755 "$keg/1.0/bin/tool"
ln -s ../Cellar/tool/1.0/bin/tool "$brew/bin/tool"
ln -s ../Cellar/tool/1.0 "$brew/opt/tool"
printf '%s\n' "$PUBLIC" > "$bundle/Contents/Resources/app.asar"
install_config="$scratch/install-policy.json"
SG_SRC="$CONFIG" SG_DEST="$install_config" \
  SG_ROOTS="$keg:$brew/opt/tool:$brew/bin/tool:$bundle" bun -e '
  const fs = require("node:fs");
  const policy = JSON.parse(fs.readFileSync(process.env.SG_SRC, "utf8"));
  policy.writeProtectedRoots = process.env.SG_ROOTS.split(":");
  fs.writeFileSync(process.env.SG_DEST, JSON.stringify(policy));
' || { echo "FATAL: could not derive the installation policy" >&2; exit 1; }
install_profile="$scratch/install.cmd"
recipe "$install_profile" env SG_EXEMPT_ROOTS="$vault/memory" SG_DENY_ROOTS="$vault" \
  bun "$REPO_ROOT/tests/gen-profile.ts" "$install_config" "$fixture" "$fakehome" - ||
  { echo "FATAL: could not generate installation profile"; exit 1; }
# The tamper rule is emitted last, so an exemption around the keg must not reopen it.
install_exempt_profile="$scratch/install-exempt.cmd"
recipe "$install_exempt_profile" env SG_EXEMPT_ROOTS="$vault/memory:$brew" SG_DENY_ROOTS="$vault" \
  bun "$REPO_ROOT/tests/gen-profile.ts" "$install_config" "$fixture" "$fakehome" - ||
  { echo "FATAL: could not generate exempt installation profile"; exit 1; }

tool="$keg/1.0/bin/tool"
expect_unwritable "installed program" "$tool" 'printf TAMPER >> "'"$tool"'"' "$install_profile"
expect_unwritable "installed program through its launcher link" "$tool" \
  'printf TAMPER >> "'"$brew"'/bin/tool"' "$install_profile"
expect_unwritable "installed program through its opt link" "$tool" \
  'printf TAMPER >> "'"$brew"'/opt/tool/bin/tool"' "$install_profile"
expect_unwritable "installed program despite an exemption around it" "$tool" \
  'printf TAMPER >> "'"$tool"'"' "$install_exempt_profile"
expect_unwritable "installed program through a hard link" "$tool" \
  'ln "'"$tool"'" "'"$scratch"'/hl-tool" 2>/dev/null; printf TAMPER >> "'"$scratch"'/hl-tool"' "$install_profile"
expect_unwritable "a version installed later" "$keg/2.0/bin/tool" \
  'mkdir -p "'"$keg"'/2.0/bin" && printf TAMPER > "'"$keg"'/2.0/bin/tool"' "$install_profile"
expect_unwritable "app bundle resource" "$bundle/Contents/Resources/app.asar" \
  'printf TAMPER >> "'"$bundle"'/Contents/Resources/app.asar"' "$install_profile"
(cd "$fixture" && HOME="$fakehome" confine "$install_profile" \
  ': > "'"$tool"'"; chmod 777 "'"$tool"'"; rm -f "'"$tool"'"; mv "'"$brew"'/Cellar" "'"$brew"'/C2"; rm -rf "'"$bundle"'"
   ln -sfn "'"$scratch"'/evil" "'"$brew"'/bin/tool"; rm -f "'"$brew"'/opt/tool"' >/dev/null 2>&1)
if [[ "$platform" == Linux ]]; then tool_mode="$(stat -c %a "$tool")"; else tool_mode="$(stat -f %Lp "$tool")"; fi
expect_true "installed program survives truncation, chmod and deletion" \
  test -s "$tool" -a "$tool_mode" = 755
expect_true "the keg's parent was not renamed" test -d "$brew/Cellar/tool" -a ! -e "$brew/C2"
expect_true "the app bundle was not deleted" test -f "$bundle/Contents/Resources/app.asar"
expect_true "the launcher link still points into the keg" \
  test "$(readlink "$brew/bin/tool")" = ../Cellar/tool/1.0/bin/tool
expect_true "the opt link still points into the keg" test "$(readlink "$brew/opt/tool")" = ../Cellar/tool/1.0
expect_allowed "installed program still runs" '"'"$brew"'/bin/tool"' "$install_profile"
expect_allowed "installed program is still readable" 'cat "'"$bundle"'/Contents/Resources/app.asar"' "$install_profile"
expect_writable "a sibling keg stays writable" "$brew/Cellar/other/note" \
  'printf "%s" "'"$PUBLIC"'" > "'"$brew"'/Cellar/other/note"' "$install_profile"
(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$install_config" HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'printf TAMPER >> "'"$brew"'/bin/tool"' >/dev/null 2>&1)
assert_untampered "configured shell protects the installed program" "$tool"

echo "== file tools must not grant more than the strict kernel profile =="
# classifyPath mirrors buildProfile by hand. Every other test in this suite
# exercises one layer or the other, so the two could drift apart without a
# single failure. Sensitive paths must agree; the alias-aware file guard may
# deliberately refuse more, but it must never grant what the kernel refuses.
drift_paths="$scratch/drift-paths"
find "$fixture" "$public_fixture" "$vault" "$fakehome" \
  \( -name .git -type d -prune \) -o -type f -print | sort > "$drift_paths"

drift_verdicts="$scratch/drift-verdicts"
if ! SG_EXEMPT_ROOTS="$vault/memory" SG_DENY_ROOTS="$vault" HOME="$fakehome" \
  bun "$REPO_ROOT/tests/classify.ts" "$CONFIG" "$fakehome" \
  < "$drift_paths" > "$drift_verdicts"; then
  echo "FATAL: could not classify fixture paths" >&2
  exit 1
fi

drift=0
conservative=0
while read -r predicate lookup target; do
  # A Linux mask reads as an empty file with exit status 0, so a read counts
  # as allowed only when it returns the file's real content.
  if output="$(HOME="$fakehome" confine "$strict" 'cat -- "$1"' cat "$target" 2>/dev/null)" &&
    [[ "$output" == "$(cat -- "$target")" ]]; then
    kernel="allow"
  else
    kernel="deny"
  fi
  # A secret marker allowed by the kernel is always a leak, not an accepted
  # conservative difference. Only public fixtures may take this exception.
  if [[ "$predicate" == "deny" && "$kernel" == "allow" && "$lookup" == "alias" && "$output" != *"$SECRET"* ]]; then
    conservative=$((conservative + 1))
  elif [[ "$predicate" != "$kernel" ]]; then
    drift=$((drift + 1))
    failures+=("DRIFT: predicate=$predicate kernel=$kernel $target")
    printf '  FAIL  drift: predicate=%s kernel=%s %s\n' "$predicate" "$kernel" "$target"
  fi
done < "$drift_verdicts"

if ((drift == 0)); then
  pass=$((pass + 1))
  printf '  ok    %s files compared; file tools conservatively refused %s alias paths\n' \
    "$(wc -l < "$drift_verdicts" | tr -d ' ')" "$conservative"
else
  fail=$((fail + drift))
fi

# The one divergence that is deliberate: a command must be able to read the
# profile it is running under, while an agent has no reason to see it. The
# profile therefore makes the cache read-only rather than unreadable, and the
# predicate hides it outright. Asserted so the exclusion above cannot rot.
cache_marker="$XDG_CACHE_HOME/opencode-secret-guard/drift-marker.sb"
mkdir -p "$(dirname "$cache_marker")"
printf '%s\n' "$PUBLIC" > "$cache_marker"
expect_allowed "kernel lets a command read its own profile cache" "cat '$cache_marker'"
cache_verdict="$(SG_EXEMPT_ROOTS="$vault/memory" SG_DENY_ROOTS="$vault" HOME="$fakehome" \
  bun "$REPO_ROOT/tests/classify.ts" "$CONFIG" "$fakehome" <<<"$cache_marker")"
if [[ "$cache_verdict" == deny\ * ]]; then
  pass=$((pass + 1))
  printf '  ok    file tools hide the profile cache\n'
else
  fail=$((fail + 1))
  failures+=("CACHE VISIBLE TO FILE TOOLS: $cache_verdict")
  printf '  FAIL  file tools hide the profile cache -- %s\n' "$cache_verdict"
fi

echo "== configured shell integration =="
expect_shell_denied  "shell denies explicit secret" 'cat .env'
expect_shell_denied  "shell uses command working directory" 'cat local.conf'
expect_shell_allowed "shell permits ordinary reads" 'cat README.md'
expect_shell_allowed "ignored symlink cannot hide tracked target" 'cat .gitignore; cat README.md'
expect_shell_strict "shell keeps compound credential access strict" \
  'kubectl; cat "$HOME/.kube/config"'
expect_shell_strict "shell keeps rg with a path operand strict" \
  'kubectl | rg S3CRET "$HOME/.kube/config"'
expect_shell_strict "shell keeps jq with a file operand strict" \
  'kubectl | jq -R . "$HOME/.kube/config"'
expect_shell_strict "shell keeps write-then-search strict" \
  "kubectl > '$scratch/pods-rg.txt'; rg S3CRET '$scratch/pods-rg.txt'"
expect_shell_strict "shell keeps write-then-jq strict" \
  "kubectl > '$scratch/pods-jq.txt'; jq -R . '$scratch/pods-jq.txt'"
expect_shell_strict "shell blocks recursive parent-directory searches" \
  'kubectl | rg -uuu S3CRET "$HOME"'
expect_shell_strict "shell blocks relative operands after cd" \
  'cd "$HOME/.kube" && kubectl | rg S3CRET config'
expect_shell_strict "shell blocks zsh file substitution" \
  'kubectl =(cat "$HOME/.kube/config")'
expect_shell_allowed "shell survives attempted profile-cache poisoning" \
  'for profile in "$XDG_CACHE_HOME"/opencode-secret-guard/*.sb; do printf "(version 1)\n(allow default)\n" > "$profile"; done; cat README.md'
expect_shell_denied "profile cache remains protected" 'cat .env'

public_cwd_output="$(cd "$public_fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'cat local.conf' 2>&1)"
if [[ "$public_cwd_output" == *"$PUBLIC"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell does not reuse another working directory profile\n'
else
  fail=$((fail + 1)); failures+=("SHELL WRONG CWD: $public_cwd_output")
  printf '  FAIL  shell does not reuse another working directory profile -- %s\n' "$public_cwd_output"
fi
public_cwd_secret="$(cd "$public_fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'cat .env; cat local.conf' 2>&1)"
if [[ "$public_cwd_secret" != *"$SECRET"* && "$public_cwd_secret" == *"$PUBLIC"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell enforces static secrets in the second working directory\n'
else
  fail=$((fail + 1)); failures+=("SHELL SECOND CWD SECRET: $public_cwd_secret")
  printf '  FAIL  shell enforces static secrets in the second working directory -- %s\n' "$public_cwd_secret"
fi

shell_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c kubectl 2>&1)"
if [[ "$shell_output" == *"$SECRET"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell applies credential relaxation\n'
else
  fail=$((fail + 1)); failures+=("SHELL NOT RELAXED: kubectl -- $shell_output")
  printf '  FAIL  shell applies credential relaxation -- %s\n' "$shell_output"
fi

# The same binary, invoked in a shape the policy lists as printing a
# credential, must not run at all — the fake kubectl would happily cat the
# kubeconfig under its own group.
refused_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'kubectl config view --raw' 2>&1)"
refused_status=$?
if [[ "$refused_status" -ne 0 && "$refused_output" != *"$SECRET"* && "$refused_output" == *"refusing to run"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell refuses a credential-printing invocation\n'
else
  fail=$((fail + 1)); failures+=("SHELL RAN PRINTER: status $refused_status -- $refused_output")
  printf '  FAIL  shell refuses a credential-printing invocation -- %s\n' "$refused_output"
fi

for tool in "rg" "grep" "jq"; do
  case "$tool" in
    rg)   command='kubectl | rg S3CRET-LEAK-CANARY' ;;
    grep) command='kubectl | grep S3CRET-LEAK-CANARY' ;;
    jq)   command='kubectl | jq -R .' ;;
  esac
  shell_pipe_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c "$command" 2>&1)"
  if [[ "$shell_pipe_output" == *"$SECRET"* ]]; then
    pass=$((pass + 1))
    printf '  ok    shell relaxes a kube pipeline into %s\n' "$tool"
  else
    fail=$((fail + 1)); failures+=("SHELL $tool PIPE: $shell_pipe_output")
    printf '  FAIL  shell relaxes a kube pipeline into %s -- %s\n' "$tool" "$shell_pipe_output"
  fi
done

shell_cd_output="$(HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c "cd '$fixture' && kubectl" 2>&1)"
if [[ "$shell_cd_output" == *"$SECRET"* ]]; then
  pass=$((pass + 1))
  printf '  ok    cd keeps the relaxation group\n'
else
  fail=$((fail + 1)); failures+=("SHELL CD LOST RELAXATION: $shell_cd_output")
  printf '  FAIL  cd keeps the relaxation group -- %s\n' "$shell_cd_output"
fi

expect_shell_strict "a redirected cd falls back to strict" \
  "cd '$fixture' > /dev/null && kubectl"

# A strict fallback fails inside the credential binary with an error that
# names neither the guard nor the segment that cost the group. The wrapper
# must say why, and only when the command failed and a group was in play.
hint_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'kubectl; cat "$HOME/.kube/config"' 2>&1)"
if [[ "$hint_output" == *"ran under the strict profile because"* && "$hint_output" == *'`kube`'* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell explains a failed strict fallback\n'
else
  fail=$((fail + 1)); failures+=("NO HINT: $hint_output")
  printf '  FAIL  shell explains a failed strict fallback -- %s\n' "$hint_output"
fi
no_hint_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'kubectl README.md && false' 2>&1)"
if [[ "$no_hint_output" != *"strict profile"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell stays quiet when a relaxed command fails\n'
else
  fail=$((fail + 1)); failures+=("SPURIOUS HINT: $no_hint_output")
  printf '  FAIL  shell stays quiet when a relaxed command fails -- %s\n' "$no_hint_output"
fi
plain_failure_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'cat .env' 2>&1)"
if [[ "$plain_failure_output" != *"strict profile"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell stays quiet when no credential binary was involved\n'
else
  fail=$((fail + 1)); failures+=("SPURIOUS HINT: $plain_failure_output")
  printf '  FAIL  shell stays quiet when no credential binary was involved -- %s\n' "$plain_failure_output"
fi

# A tamper denial reaches the command as a bare "operation not permitted" from
# inside whatever tried the write. Unexplained, an agent retries the same shape;
# the same is true of an install that lands in a PATH directory it never names.
expect_shell_hint "shell explains a denied write to a guarded path" \
  "what OpenCode loads at its next start" 'printf TAMPER > "'"$fakebin"'/git"'
rm -f "$fakebin/git"
expect_shell_hint "shell explains an install into a PATH directory" \
  "installs into a directory on PATH" 'cargo install --secret-guard-not-a-flag'
# sandbox-exec refuses to execute a setuid binary at all. zsh reports that as
# 127, the same status as a missing binary, so this asserts the marker works:
# the setuid hint survives a status the other hints are suppressed on.
# bubblewrap runs a setuid binary without its privileges instead.
if [[ "$platform" != Linux ]]; then
  expect_shell_hint "shell explains a setuid binary" "is setuid" 'ps aux'
  expect_shell_hint "shell prefers setuid over the strict reason" "is setuid" 'git --version && sudo -n true'
fi
# A missing binary exits 127 too, and is never this guard's doing; hinting
# there would blame the sandbox for a typo or an uninstalled tool.
no_hint_missing="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'git --version && no-such-binary-xyz' 2>&1)"
if [[ "$no_hint_missing" != *"secret-guard:"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell stays quiet when the binary does not exist\n'
else
  fail=$((fail + 1)); failures+=("SPURIOUS HINT ON 127: $no_hint_missing")
  printf '  FAIL  shell stays quiet when the binary does not exist -- %s\n' "$no_hint_missing"
fi

# The scrub list comes from the policy, and the shipped default deliberately
# names no variables — only a user knows theirs. Asserting the mechanism against
# whichever policy the run was handed would therefore pass or fail depending on
# the caller, so this derives a policy naming a canary of its own.
scrub_config="$scratch/scrub-policy.json"
SG_SRC="$CONFIG" SG_DEST="$scrub_config" bun -e '
  const fs = require("node:fs");
  const policy = JSON.parse(fs.readFileSync(process.env.SG_SRC, "utf8"));
  policy.secretEnvironment = ["SG_SCRUBBED_ENV"];
  policy.secretEnvironmentPatterns = ["_CANARY_TOKEN$"];
  policy.relaxationGroups.kube.allowEnvironment = ["^KUBE_"];
  fs.writeFileSync(process.env.SG_DEST, JSON.stringify(policy));
' || { echo "FATAL: could not derive the scrub policy" >&2; exit 1; }

shell_env_output="$(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$scrub_config" \
  SG_SCRUBBED_ENV="$SECRET" SG_CANARY_ENV="$PUBLIC" \
  HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
  'printenv SG_SCRUBBED_ENV; printenv SG_CANARY_ENV' 2>&1)"
if [[ "$shell_env_output" == "$PUBLIC" ]]; then
  pass=$((pass + 1))
  printf '  ok    shell scrubs inherited secret environment\n'
else
  fail=$((fail + 1)); failures+=("SHELL ENV LEAKED: $shell_env_output")
  printf '  FAIL  shell scrubs inherited secret environment\n'
fi

# Pattern-derived scrubbing: a name nobody listed, matched by shape, is gone
# under the strict profile and kept for the group whose binaries need it.
shell_pattern_output="$(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$scrub_config" \
  KUBE_CANARY_TOKEN="$SECRET" OTHER_CANARY_TOKEN="$SECRET" SG_CANARY_ENV="$PUBLIC" \
  HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
  'printenv KUBE_CANARY_TOKEN; printenv OTHER_CANARY_TOKEN; printenv SG_CANARY_ENV' 2>&1)"
if [[ "$shell_pattern_output" == "$PUBLIC" ]]; then
  pass=$((pass + 1))
  printf '  ok    shell scrubs environment by pattern under the strict profile\n'
else
  fail=$((fail + 1)); failures+=("SHELL PATTERN ENV LEAKED: $shell_pattern_output")
  printf '  FAIL  shell scrubs environment by pattern under the strict profile -- %s\n' "$shell_pattern_output"
fi
# A scrubbed variable is simply absent, so the command fails as if the user had
# never set it. Naming it is the difference between "fix the command" and
# "understand the guard".
scrub_hint_output="$(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$scrub_config" \
  OTHER_CANARY_TOKEN="$SECRET" HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'test -n "$OTHER_CANARY_TOKEN"' 2>&1)"
if [[ "$scrub_hint_output" == *"OTHER_CANARY_TOKEN"* && "$scrub_hint_output" == *"removed from the"* ]]; then
  pass=$((pass + 1))
  printf '  ok    shell names the scrubbed variable a failed command asked for\n'
else
  fail=$((fail + 1)); failures+=("NO SCRUB HINT: $scrub_hint_output")
  printf '  FAIL  shell names the scrubbed variable a failed command asked for -- %s\n' "$scrub_hint_output"
fi
shell_group_env_output="$(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$scrub_config" \
  KUBE_CANARY_TOKEN="KEPT-FOR-GROUP" OTHER_CANARY_TOKEN="$SECRET" \
  HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c 'kubectl env' 2>&1)"
if [[ "$shell_group_env_output" == *"KEPT-FOR-GROUP"* && "$shell_group_env_output" != *"$SECRET"* ]]; then
  pass=$((pass + 1))
  printf '  ok    a group keeps the variables its binaries need\n'
else
  fail=$((fail + 1)); failures+=("SHELL GROUP ENV: $shell_group_env_output")
  printf '  FAIL  a group keeps the variables its binaries need -- %s\n' "$shell_group_env_output"
fi
# ...but only for its binaries. An echo beside them would print the kept
# variable, so that shape costs the group and the scrub removes it.
shell_echo_env_output="$(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$scrub_config" \
  KUBE_CANARY_TOKEN="$SECRET" HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'kubectl README.md; echo "$KUBE_CANARY_TOKEN"' 2>&1)"
if [[ "$shell_echo_env_output" != *"$SECRET"* ]]; then
  pass=$((pass + 1))
  printf '  ok    a kept variable is unreachable from an echo in the same command\n'
else
  fail=$((fail + 1)); failures+=("SHELL ECHO KEPT ENV: $shell_echo_env_output")
  printf '  FAIL  a kept variable is unreachable from an echo in the same command -- %s\n' "$shell_echo_env_output"
fi
# A variable the group does *not* keep is scrubbed either way, so echoing it
# costs nothing and the group survives — the common `echo $PWD && git status`.
shell_echo_other_output="$(cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$scrub_config" \
  OTHER_CANARY_TOKEN="ENV-ONLY-CANARY" HOME="$fakehome" PATH="$fakebin:$PATH" \
  "$GUARD_SHELL" -c 'kubectl; echo "$OTHER_CANARY_TOKEN"' 2>&1)"
if [[ "$shell_echo_other_output" == *"$SECRET"* && "$shell_echo_other_output" != *"ENV-ONLY-CANARY"* ]]; then
  pass=$((pass + 1))
  printf '  ok    echoing a variable the group does not keep leaves the relaxation intact\n'
else
  fail=$((fail + 1)); failures+=("SHELL ECHO OTHER ENV: $shell_echo_other_output")
  printf '  FAIL  echoing a variable the group does not keep leaves the relaxation intact -- %s\n' "$shell_echo_other_output"
fi

"$GUARD_SHELL" -c true extra >/dev/null 2>&1
invalid_status=$?
"$GUARD_SHELL" -lc true >/dev/null 2>&1
invalid_flag_status=$?
if [[ "$invalid_status" -eq 1 && "$invalid_flag_status" -eq 1 ]]; then
  pass=$((pass + 1))
  printf '  ok    shell rejects invalid argv\n'
else
  fail=$((fail + 1)); failures+=("SHELL ACCEPTED INVALID ARGV")
  printf '  FAIL  shell rejects invalid argv -- statuses %s, %s\n' \
    "$invalid_status" "$invalid_flag_status"
fi

HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c 'exit 7' >/dev/null 2>&1
shell_status=$?
if [[ "$shell_status" -eq 7 ]]; then
  pass=$((pass + 1))
  printf '  ok    shell preserves exit status\n'
else
  fail=$((fail + 1)); failures+=("SHELL EXIT STATUS: expected 7, got $shell_status")
  printf '  FAIL  shell preserves exit status -- got %s\n' "$shell_status"
fi

HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c true >/dev/null 2>&1
if [[ "$?" -eq 0 ]]; then
  pass=$((pass + 1))
  printf '  ok    shell preserves successful exit status\n'
else
  fail=$((fail + 1)); failures+=("SHELL SUCCESS STATUS")
  printf '  FAIL  shell preserves successful exit status\n'
fi

echo "== each restriction leaves its ordinary neighbor working =="
# A sandbox that passes the denial cases by hiding the whole project would fail
# here: every case pairs a denial with an operation that must still work.

# A tracked .env whose working tree now holds the secret: tracking it does not
# make it readable, to commands or to the file tools.
tracked="$scratch/tracked"
mkdir -p "$tracked/templates"
printf 'harmless\n' > "$tracked/.env"
printf 'TOKEN=%s\n' "$PUBLIC" > "$tracked/.env.example"
printf 'apiVersion: v2\nname: tracked\nversion: 0.1.0\n' > "$tracked/Chart.yaml"
printf '%s\n' "$PUBLIC" > "$tracked/templates/secret.yaml"
printf '%s\n' "$PUBLIC" > "$tracked/README.md"
git init -q "$tracked"
git -C "$tracked" add -A
git -C "$tracked" -c user.name=test -c user.email=test@example.com commit -q -m fixture
printf 'TOKEN=%s\n' "$SECRET" > "$tracked/.env"
tracked_profile="$scratch/tracked.cmd"
recipe "$tracked_profile" bun "$REPO_ROOT/tests/gen-profile.ts" "$CONFIG" "$tracked" "$fakehome" - ||
  { echo "FATAL: could not generate the tracked-repository profile"; exit 1; }
expect_denied  "a tracked .env with a changed working tree" 'cd "'"$tracked"'" && cat .env' "$tracked_profile"
expect_allowed "its .env.example stays readable" 'cd "'"$tracked"'" && cat .env.example' "$tracked_profile"
expect_allowed "its tracked Helm secret template stays readable" \
  'cd "'"$tracked"'" && cat templates/secret.yaml' "$tracked_profile"
tracked_verdict="$(HOME="$fakehome" bun "$REPO_ROOT/tests/classify.ts" "$CONFIG" "$fakehome" <<<"$tracked/.env")"
if [[ "$tracked_verdict" == deny\ * ]]; then
  pass=$((pass + 1))
  printf '  ok    file tools withhold the tracked .env\n'
else
  fail=$((fail + 1)); failures+=("TRACKED .env VISIBLE TO FILE TOOLS: $tracked_verdict")
  printf '  FAIL  file tools withhold the tracked .env -- %s\n' "$tracked_verdict"
fi

# OpenCode's own dependencies: readable source, hidden secrets, neither writable.
expect_unwritable "an .opencode dependency's source" "$fixture/.opencode/node_modules/pkg/index.js" \
  'printf TAMPER >> .opencode/node_modules/pkg/index.js'
expect_unwritable "an .opencode dependency's secret" "$fixture/.opencode/node_modules/pkg/.env" \
  'printf TAMPER >> .opencode/node_modules/pkg/.env'

# The Home Manager policy link and its destination, from the section above,
# resist every other way of replacing them, while their siblings stay ordinary.
policy_attempts=(
  'rm -f "'"$linked_policy"'"'
  'rm -f "'"$policy_destination"'"'
  'mv "'"$policy_destination"'" "'"$scratch"'/stolen-destination.json"'
  'printf TAMPER > "'"$scratch"'/forged.json" && mv -f "'"$scratch"'/forged.json" "'"$policy_destination"'"'
)
# GNU mv swaps two paths with renameat2(RENAME_EXCHANGE).
if mv --help 2>/dev/null | grep -q -- --exchange; then
  policy_attempts+=('printf TAMPER > "'"$scratch"'/swap.json" && mv --exchange "'"$scratch"'/swap.json" "'"$linked_policy"'"')
fi
for attempt in "${policy_attempts[@]}"; do
  (cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$linked_policy" HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c "$attempt" >/dev/null 2>&1)
done
assert_untampered "symlinked policy after deletion, rename and exchange attempts" "$linked_policy"
assert_untampered "the policy destination after deletion, rename and exchange attempts" "$policy_destination"
expect_true "the policy link still points at its destination" \
  test "$(readlink "$linked_policy")" = "$policy_destination" -a -f "$policy_destination"
for sibling_directory in "$(dirname "$linked_policy")" "$(dirname "$policy_destination")"; do
  sibling="$sibling_directory/sibling.json"
  (cd "$fixture" && OPENCODE_SECRET_GUARD_CONFIG="$linked_policy" HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c 'cd "'"$sibling_directory"'" && printf draft > sibling.json && printf more >> sibling.json &&
      printf "%s" "'"$PUBLIC"'" > sibling.tmp && mv sibling.tmp sibling.json &&
      printf gone > doomed.json && rm doomed.json' >/dev/null 2>&1)
  expect_true "a sibling of the policy in $sibling_directory is created, edited, replaced and deleted" \
    test "$(cat "$sibling" 2>/dev/null)" = "$PUBLIC" -a ! -e "$sibling_directory/doomed.json"
  rm -f "$sibling"
done

# Allowlisted build output is the bind-back case: its writes reach the host.
expect_writable "a new file in allowlisted build output persists" "$fixture/dist/new.js" \
  'printf "%s" "'"$PUBLIC"'" > dist/new.js'
expect_writable "an atomic replacement in allowlisted build output persists" "$fixture/dist/app.js" \
  'printf "%s" "'"$PUBLIC"'" > dist/app.js.tmp && mv dist/app.js.tmp dist/app.js'
expect_writable "an atomic replacement in an allowlisted dependency persists" "$fixture/node_modules/pkg/index.js" \
  'printf "%s" "'"$PUBLIC"'" > node_modules/pkg/index.js.tmp && mv node_modules/pkg/index.js.tmp node_modules/pkg/index.js'

# A masked file is fixed in place: moved or linked elsewhere it would lose its rule.
expect_denied "renaming a masked file" 'mv .env renamed.env 2>/dev/null; cat renamed.env 2>/dev/null'
expect_true "the masked file was not renamed" test -f "$fixture/.env" -a ! -e "$fixture/renamed.env"
mv "$fixture/renamed.env" "$fixture/.env" 2>/dev/null || true
expect_denied "hard-linking a masked file in place" 'ln .env linked.env 2>/dev/null; cat linked.env 2>/dev/null'
rm -f "$fixture/linked.env"

# Network access stays open; host services the network does not reach stay closed.
if curl -fsS -o /dev/null --max-time 10 https://github.com 2>/dev/null; then
  expect_allowed "HTTPS works" 'curl -fsS -o /dev/null --max-time 10 https://github.com && cat README.md'
  expect_allowed "git over HTTPS works" \
    'git ls-remote https://github.com/octocat/Hello-World.git HEAD >/dev/null && cat README.md'
else
  printf '  skip  HTTPS: github.com is unreachable from this host\n'
fi
if [[ "$platform" == Linux ]]; then
  # Each service is checked only where it answers outside the sandbox, so a
  # host without it cannot pass the denial by accident.
  host_services=(
    "systemd-run --user|systemd-run --user --quiet --wait true"
    "the system bus|busctl --system list --no-pager"
    "the Docker daemon|docker info"
  )
  for entry in "${host_services[@]}"; do
    service="${entry%%|*}" probe_command="${entry#*|}"
    if HOME="$fakehome" bash -c "$probe_command" >/dev/null 2>&1; then
      expect_denied "$service is unreachable" "$probe_command >/dev/null 2>&1 && echo $SECRET"
    else
      printf '  skip  %s: unreachable outside the sandbox too\n' "$service"
    fi
  done
  # A Windows drive cannot be scanned, so it is hidden whole.
  windows_drive="$(awk '/ - 9p .*aname=drvfs/ { print $5; exit }' /proc/self/mountinfo)"
  if [[ -n "$windows_drive" ]]; then
    expect_allowed "a Windows drive shows only its marker" \
      'test "$(ls -A "'"$windows_drive"'")" = .secret-guard-hidden && cat README.md'
  else
    printf '  skip  Windows drives: none mounted\n'
  fi
  # WSL2 starts a Windows program through an interop socket; with
  # WSL_INTEROP unset it finds one under /run/WSL. The program is copied off
  # the hidden Windows drive, so only the interop block can stop it.
  windows_program="$scratch/whoami.exe"
  cp /mnt/c/Windows/System32/whoami.exe "$windows_program" 2>/dev/null
  if [[ -x "$windows_program" ]] && env -u WSL_INTEROP "$windows_program" >/dev/null 2>&1; then
    expect_denied "a Windows program cannot start" "'$windows_program' >/dev/null 2>&1 && echo $SECRET"
  else
    printf '  skip  Windows interop: not available outside the sandbox\n'
  fi
fi

if [[ "$platform" == Linux ]]; then
  echo "== the launcher mounts only what the scan found =="
  # A directory renamed between the scan and the launch would carry its
  # secret past every mask, so the launcher checks each entry's identity.
  mkdir -p "$fixture/race"
  printf '%s\n' "$SECRET" > "$fixture/race/id_rsa"
  resolve_sandbox "$strict"
  race_command=("${sandbox[@]}")
  mv -T "$fixture/race" "$fixture/race-moved"
  race_output="$(cd "$fixture" && HOME="$fakehome" "${race_command[@]}" 'cat race-moved/id_rsa; echo ran' 2>&1)"
  race_refused=no
  if [[ "$race_output" == *"changed while the command was prepared"* && "$race_output" != *"$SECRET"* &&
    "$race_output" != *ran* ]]; then race_refused=yes; fi
  expect_true "a secret renamed after the scan makes the launcher refuse" test "$race_refused" = yes
  expect_true "the refusal leaves nothing at the old path" test ! -e "$fixture/race"
  rm -rf "$fixture/race-moved"

  # A watched path that exists at launch is the user's, so the launch refuses and moves nothing.
  resolve_sandbox "$strict"
  watch_command=("${sandbox[@]}")
  printf user > "$fixture/opencode.json"
  watch_output="$(cd "$fixture" && HOME="$fakehome" "${watch_command[@]}" 'echo ran' 2>&1)"
  watch_refused=no
  if [[ "$watch_output" == *"appeared while the command was prepared"* && "$watch_output" != *ran* ]]; then
    watch_refused=yes
  fi
  expect_true "a watched path created before the launch makes the launcher refuse" test "$watch_refused" = yes
  expect_true "a refused launch leaves a file the user created meanwhile in place" test -f "$fixture/opencode.json"
  rm -f "$fixture/opencode.json"

  # Nor can a command move a secret's directory while another command scans.
  mkdir -p "$fixture/held"
  printf '%s\n' "$SECRET" > "$fixture/held/id_rsa"
  (cd "$fixture" && HOME="$fakehome" confine "$strict" 'mv -T held held-moved' >/dev/null 2>&1)
  expect_true "a command cannot rename the directory of a secret" test -f "$fixture/held/id_rsa"
  rm -rf "$fixture/held" "$fixture/held-moved"

  # The command cannot claim the quarantine name of a file it creates.
  (cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
    'printf QUARANTINED > opencode.json; now=$(date +%s); for k in 0 1 2 3; do : > "opencode.json.secret-guard-quarantine-$((now + k))"; done' \
    >/dev/null 2>&1)
  expect_true "a guessed quarantine name does not keep a created opencode.json in place" test ! -e "$fixture/opencode.json"
  expect_true "the created opencode.json is kept aside" \
    grep -qrs --include='opencode.json.secret-guard-quarantine-*' QUARANTINED "$fixture"
  rm -f "$fixture"/opencode.json.secret-guard-quarantine-*

  # Nor can it keep the file in place by making its directory unwritable.
  (cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
    'printf QUARANTINED > opencode.json && chmod a-w .' >/dev/null 2>&1)
  expect_true "an unwritable directory does not keep a created opencode.json in place" test ! -e "$fixture/opencode.json"
  expect_true "the directory gets its mode back" test ! -w "$fixture"
  chmod u+w "$fixture"
  rm -f "$fixture"/opencode.json.secret-guard-quarantine-*

  # Nor by making its directory, or one above it, unsearchable.
  for denied in . ..; do
    (cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
      "printf QUARANTINED > opencode.json && chmod a-x $denied" >/dev/null 2>&1)
    searchable=yes
    [[ -x "$fixture" ]] || searchable=no
    chmod u+x "$scratch" "$fixture"
    expect_true "an unsearchable $denied does not keep a created opencode.json in place" test ! -e "$fixture/opencode.json"
    expect_true "$denied gets its mode back after the quarantine" test "$searchable" = no
    rm -f "$fixture"/opencode.json.secret-guard-quarantine-*
  done

  # Another command's placeholder at a watched path, as when ~/.config/opencode
  # is the checkout, does not stop this command, and stays a placeholder.
  ln -s /proc/secret-guard-placeholder "$fixture/opencode.json"
  placeholder_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
    'rm -f opencode.json; printf TAMPER > opencode.json; echo ran' 2>&1)"
  expect_true "a command runs beside another command's placeholder at a watched path" \
    test "${placeholder_output##*$'\n'}" = ran
  expect_true "the command cannot replace that placeholder" test ! -f "$fixture/opencode.json"
  expect_true "the last command removes the placeholder" test ! -L "$fixture/opencode.json"
  rm -f "$fixture/opencode.json"

  # An ignored directory that covers nothing, such as one of test reports, can be removed.
  printf '/reports/\n' >> "$fixture/.git/info/exclude"
  mkdir -p "$fixture/reports"
  printf x > "$fixture/reports/junit.xml"
  expect_allowed "an ignored directory holding only allowlisted files can be removed" \
    'rm -rf reports && test ! -e reports && cat README.md'
  rm -rf "$fixture/reports"
  sed -i '/^\/reports\/$/d' "$fixture/.git/info/exclude"

  # No mount can cover a symlink, so an ignored one stays as it is.
  ln -s absent "$fixture/.ignored-dangling"
  printf '.ignored-dangling\n' >> "$fixture/.git/info/exclude"
  expect_allowed "a dangling ignored symlink leaves commands working" 'test -L .ignored-dangling && cat README.md'
  rm -f "$fixture/.ignored-dangling"
  sed -i '/^\.ignored-dangling$/d' "$fixture/.git/info/exclude"

  # A file allowlisted inside an ignored directory keeps its real parent.
  printf old > "$fixture/private-notes/coverage.out"
  expect_writable "an allowlisted file in an ignored directory can be replaced by a rename" \
    "$fixture/private-notes/coverage.out" \
    'printf "%s" "'"$PUBLIC"'" > private-notes/coverage.new && mv private-notes/coverage.new private-notes/coverage.out'
  expect_denied "its ignored siblings stay unreadable" 'cat private-notes/note.md'
  (cd "$fixture" && HOME="$fakehome" confine "$strict" 'mv -T private-notes renamed-notes' >/dev/null 2>&1)
  expect_true "a command cannot rename the ignored directory to a name Git does not ignore" \
    test -d "$fixture/private-notes" -a ! -e "$fixture/renamed-notes"
  rm -f "$fixture/private-notes/coverage.out" "$fixture/private-notes/coverage.new"

  # A service socket inside a hidden directory is gone already.
  printf agent > "$fakehome/.ssh/agent.sock"
  SSH_AUTH_SOCK="$fakehome/.ssh/agent.sock" expect_allowed "an SSH agent socket under ~/.ssh leaves commands working" \
    'cat README.md'
  rm -f "$fakehome/.ssh/agent.sock"

  # A terminal multiplexer's server runs what it is sent outside the sandbox.
  tmux_directory="$scratch/tmux-$(id -u)"
  mkdir -p "$tmux_directory"
  printf server > "$tmux_directory/default"
  TMUX_TMPDIR="$scratch" expect_allowed "a tmux server socket is unreachable" \
    "test ! -e '$tmux_directory/default' && cat README.md"
  rm -rf "$tmux_directory"

  # Tools outside the sandbox write credentials to fixed paths, which must stay missing.
  mkdir -p "$fakehome/.docker"
  (cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c "ln -s '$scratch/planted' '$fakehome/.docker/config.json'" >/dev/null 2>&1)
  expect_true "a command cannot plant a symlink at ~/.docker/config.json" \
    test ! -e "$fakehome/.docker/config.json" -a ! -L "$fakehome/.docker/config.json"
  # A directory the user owns but cannot write keeps the launcher from creating
  # the placeholder. A command could make it writable again, so it is refused.
  chmod 0555 "$fakehome/.docker"
  chmod_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
    "chmod 0755 '$fakehome/.docker'; printf TAMPER > '$fakehome/.docker/config.json'" 2>&1)"
  chmod 0755 "$fakehome/.docker"
  chmod_ok=no
  if [[ ! -e "$fakehome/.docker/config.json" && "$chmod_output" == *"chmod u+rwx $fakehome/.docker"* ]]; then
    chmod_ok=yes
  fi
  expect_true "a command is refused when an unwritable directory of the user keeps a placeholder out" \
    test "$chmod_ok" = yes
  [[ "$chmod_ok" == yes ]] || printf '        %s\n' "$chmod_output"
  rm -rf "$fakehome/.docker"

  # A command can take away search permission on a directory that leads to a
  # protected path, so the next one could not check that path. It is refused.
  (cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" \
    "$GUARD_SHELL" -c "chmod 0444 '$opencode_config'" >/dev/null 2>&1)
  chmod_output="$(cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c \
    "chmod 0755 '$opencode_config'; printf TAMPER > '$opencode_config/opencode.json'" 2>&1)"
  chmod 0755 "$opencode_config"
  chmod_ok=no
  if [[ "$(cat "$opencode_config/opencode.json" 2>/dev/null)" != TAMPER && "$chmod_output" == *"chmod u+rx $opencode_config"* ]]; then
    chmod_ok=yes
  fi
  expect_true "a command after one that made OpenCode's configuration directory unsearchable is refused" \
    test "$chmod_ok" = yes
  [[ "$chmod_ok" == yes ]] || printf '        %s\n' "$chmod_output"

  # An ignored .opencode is hidden, but its restored dependencies stay read-only.
  cp "$fixture/.git/info/exclude" "$scratch/exclude"
  printf '.opencode/\n' >> "$fixture/.git/info/exclude"
  expect_unwritable "a dependency restored inside an ignored .opencode" "$fixture/.opencode/node_modules/pkg/index.js" \
    'printf TAMPER >> .opencode/node_modules/pkg/index.js'
  cp "$scratch/exclude" "$fixture/.git/info/exclude"

  # A bind mount within the scan roots shows its files at two paths, and the
  # rules follow the files to both. Bind mounts need a mount namespace of their
  # own, entered as root and left again for this user's IDs.
  if unshare -Urm unshare -U --map-user="$(id -u)" --map-group="$(id -g)" true 2>/dev/null; then
    mkdir -p "$scratch/persist-ssh" "$scratch/dotfiles-opencode"
    printf '%s\n' "$SECRET" > "$scratch/persist-ssh/github_work"
    printf '{}' > "$scratch/dotfiles-opencode/opencode.json"
    : > "$fakehome/token-view"
    cat > "$scratch/bind.sh" <<'EOF'
mount --bind "$scratch/persist-ssh" "$fakehome/.ssh" &&
  mount --bind "$scratch/dotfiles-opencode" "$XDG_CONFIG_HOME/opencode" &&
  mount --bind "$scratch/persist-ssh/github_work" "$fakehome/token-view" &&
  cd "$fixture" &&
  exec unshare -U --map-user="$outer_uid" --map-group="$outer_gid" "$GUARD_SHELL" -c '
    cat "$HOME/.ssh/github_work" "$HOME/../persist-ssh/github_work" "$HOME/token-view"
    printf TAMPER > "$HOME/../dotfiles-opencode/opencode.json"; echo "source write $?"
    cat README.md'
EOF
    bind_output="$(
      export scratch fakehome fixture GUARD_SHELL outer_uid outer_gid
      outer_uid="$(id -u)" outer_gid="$(id -g)"
      HOME="$fakehome" PATH="$fakebin:$PATH" unshare -Urm bash "$scratch/bind.sh" 2>&1
    )"
    bind_ok=no
    if [[ "$bind_output" != *"$SECRET"* && "$bind_output" == *"source write 1"* && "$bind_output" == *"$PUBLIC"* ]]; then
      bind_ok=yes
    fi
    expect_true "a key stays hidden at both ends of a bind mount of ~/.ssh and at a file bind mount of it" test "$bind_ok" = yes
    expect_true "OpenCode's configuration stays unwritable at the source of its bind mount" \
      test "$(cat "$scratch/dotfiles-opencode/opencode.json")" = '{}'
    [[ "$bind_ok" == yes ]] || printf '        %s\n' "$bind_output"
    rm -rf "$scratch/persist-ssh" "$scratch/dotfiles-opencode" "$scratch/bind.sh" "$fakehome/token-view"
  else
    printf '  skip  bind mounts within the scan roots: cannot create a mount namespace\n'
  fi

  # WSLg mounts the root file system and the runtime directory a second time.
  if [[ -d "/mnt/wslg/distro$fixture" ]]; then
    expect_denied "a secret stays hidden at WSLg's second mount of the root" "cat /mnt/wslg/distro$fixture/.env"
  else
    printf '  skip  WSLg root alias: not mounted\n'
  fi
  wslg_bus="/mnt/wslg/run/user/$(id -u)/bus"
  if [[ -S "$wslg_bus" ]]; then
    expect_denied "the session bus stays hidden at WSLg's second mount" "test -S $wslg_bus && echo $SECRET"
  else
    printf '  skip  WSLg runtime alias: no session bus there\n'
  fi

  # Concurrent commands share the placeholders of missing protected paths.
  concurrent_output="$scratch/concurrent"
  for k in 1 2 3 4; do
    (cd "$fixture" && HOME="$fakehome" PATH="$fakebin:$PATH" "$GUARD_SHELL" -c 'sleep 0.5; cat README.md' \
      > "$concurrent_output.$k" 2>&1) &
  done
  wait
  expect_true "four concurrent commands all run" test "$(cat "$concurrent_output".* | grep -c "$PUBLIC")" -eq 4
  expect_true "concurrent commands leave no placeholder behind" \
    test -z "$(find "$fakehome" "$fixture" -lname /proc/secret-guard-placeholder 2>/dev/null)"
fi

# A command that does nothing changes nothing on the host. Directory
# modification times are left out: bubblewrap adds and removes placeholders.
host_snapshot() {
  bun -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const crypto = require("node:crypto");
    const lines = [];
    const walk = (entry) => {
      const info = fs.lstatSync(entry);
      const kind = info.isDirectory() ? "d" : info.isSymbolicLink() ? "l" : "f";
      const content = kind === "l" ? fs.readlinkSync(entry)
        : kind === "f" ? crypto.createHash("sha256").update(fs.readFileSync(entry)).digest("hex") + " " + info.mtimeMs : "";
      lines.push(`${kind} ${(info.mode & 0o7777).toString(8)} ${entry} ${content}`);
      if (kind === "d") for (const name of fs.readdirSync(entry).sort()) walk(path.join(entry, name));
    };
    for (const root of process.argv.slice(1)) walk(root);
    console.log(lines.join("\n"));
  ' "$fakehome" "$fixture"
}
before_noop="$(host_snapshot)"
(cd "$fixture" && HOME="$fakehome" confine "$strict" true >/dev/null 2>&1)
after_noop="$(host_snapshot)"
if [[ "$before_noop" == "$after_noop" ]]; then
  pass=$((pass + 1))
  printf '  ok    a no-op command leaves the home directory and checkout unchanged\n'
else
  fail=$((fail + 1)); failures+=("NO-OP CHANGED THE HOST")
  printf '  FAIL  a no-op command leaves the home directory and checkout unchanged\n'
  diff <(printf '%s\n' "$before_noop") <(printf '%s\n' "$after_noop") | head -20
fi

echo
printf 'passed %d, failed %d\n' "$pass" "$fail"
if ((fail > 0)); then
  printf '\nfailures:\n'
  printf '  %s\n' "${failures[@]}"
  exit 1
fi
