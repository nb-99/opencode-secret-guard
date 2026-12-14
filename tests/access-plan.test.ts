/**
 * The access plan both backends compile. These tests pin the rule semantics
 * once: what a path may do follows from the plan, whatever kernel enforces it.
 */
import { afterAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { accessEvaluator, buildAccessPlan, evaluateAccess } from "../src/access-plan.ts";
import type { GitignoreRules } from "../src/gitignore.ts";
import { validateConfig } from "../src/policy.ts";
import defaultPolicy from "../policy/default.json";

// Policy validation inspects the home path. The macOS Nix sandbox denies /home.
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-plan-")));
afterAll(() => fs.rmdirSync(home));
const repo = `${home}/repo`;
const config = validateConfig(
  { ...defaultPolicy, denyRoots: ["~/.config/secrets"], exemptRoots: ["~/repo/vault"], writeProtectedRoots: [] },
  "test",
  home,
);
const gitignore: GitignoreRules = {
  repoRoot: repo,
  subpaths: [`${repo}/.cache-dir`, `${repo}/tmp`],
  literals: [`${repo}/debug.log`],
  directories: [`${repo}/tmp/sub`],
  helmSecretTemplates: [`${repo}/chart/templates/secret.yaml`],
};
const tamper = {
  literals: [`${home}/.zshenv`, `${repo}/.opencode`, repo],
  ancestorOnly: [repo],
  subpaths: [`${repo}/.opencode/node_modules`],
};

function access(target: string, group: string | null = null) {
  return evaluateAccess(buildAccessPlan({ config, home, group, gitignore, tamper }), target);
}

describe("access plan", () => {
  test("an ordinary file can be read and written", () => {
    expect(access(`${repo}/src/index.ts`)).toEqual({ read: true, write: true });
  });

  test("a secret file can be neither read nor written", () => {
    expect(access(`${repo}/.env`)).toEqual({ read: false, write: false });
    expect(access(`${home}/.ssh/id_ed25519`)).toEqual({ read: false, write: false });
  });

  test("an exception reopens a secret pattern", () => {
    expect(access(`${repo}/.env.example`)).toEqual({ read: true, write: true });
  });

  test("a tracked Helm template keeps its narrow exception", () => {
    expect(access(`${repo}/chart/templates/secret.yaml`)).toEqual({ read: true, write: true });
    expect(access(`${repo}/other/secret.yaml`)).toEqual({ read: false, write: false });
  });

  test("an ignored path is unreadable but writable", () => {
    expect(access(`${repo}/debug.log`)).toEqual({ read: false, write: true });
    expect(access(`${repo}/tmp/file`)).toEqual({ read: false, write: true });
    // The ignored directory itself and its sub-directories stay enumerable.
    expect(access(`${repo}/tmp`)).toEqual({ read: true, write: true });
    expect(access(`${repo}/tmp/sub`)).toEqual({ read: true, write: true });
  });

  test("an allowlisted artefact inside an ignored tree is readable, but its secrets are not", () => {
    expect(access(`${repo}/tmp/node_modules/pkg/index.js`)).toEqual({ read: true, write: true });
    expect(access(`${repo}/tmp/node_modules/pkg/.env`)).toEqual({ read: false, write: false });
  });

  test("a relaxation group opens its own paths for its own command only", () => {
    expect(access(`${home}/.aws/credentials`, "aws")).toEqual({ read: true, write: true });
    expect(access(`${home}/.aws/credentials`, "ssh")).toEqual({ read: false, write: false });
    expect(access(`${home}/.aws/credentials`)).toEqual({ read: false, write: false });
  });

  test("empty login lists emit no unfiltered profile rules", () => {
    const empty = { binaries: [], readOnly: true, allowPaths: [], allowSockets: [], allowEnvironment: [] };
    const policy = { ...config, relaxationGroups: { empty } };
    const plan = (group: string | null) => buildAccessPlan({ config: policy, home, group, gitignore, tamper });
    expect(plan("empty")).toEqual(plan(null));
  });

  test("read-only logins protect ancestor nodes even in an exempt directory, but not siblings", () => {
    const login = "repo/vault/cli/login";
    const monitor = { binaries: [], readOnly: true, allowPaths: [login], allowSockets: [], allowEnvironment: [] };
    const policy = { ...config, relaxationGroups: { monitor } };
    const check = accessEvaluator(buildAccessPlan({ config: policy, home, group: "monitor", gitignore, tamper }));
    expect(check(`${home}/${login}`)).toEqual({ read: true, write: false });
    expect(check(`${repo}/vault/cli`).write).toBe(false);
    expect(check(`${repo}/vault`).write).toBe(false);
    expect(check(`${repo}/vault/cli/cache`).write).toBe(true);
  });

  test("guards fgj, macOS glab-cli, talos configs, and scopes ansible to ssh only", () => {
    const forGroup = (group: string | null) => accessEvaluator(buildAccessPlan({ config, home, group, gitignore, tamper }));
    const strict = forGroup(null);
    const ssh = forGroup("ssh");
    const talos = forGroup("talos");
    const kube = forGroup("kube");
    const ansible = forGroup("ansible");

    expect(strict(`${home}/.config/fgj/config.yaml`)).toEqual({ read: false, write: false });
    expect(ssh(`${home}/.config/fgj/config.yaml`)).toEqual({ read: true, write: true });
    expect(strict(`${home}/Library/Application Support/glab-cli/config.yml`)).toEqual({ read: false, write: false });
    expect(ssh(`${home}/Library/Application Support/glab-cli/config.yml`)).toEqual({ read: true, write: true });
    expect(strict(`${home}/.talos/config`)).toEqual({ read: false, write: false });
    expect(talos(`${home}/.talos/config`)).toEqual({ read: true, write: true });
    expect(kube(`${home}/.talos/config`)).toEqual({ read: false, write: false });
    expect(strict(`${repo}/talosconfig`)).toEqual({ read: false, write: false });
    expect(strict(`${repo}/cluster.talosconfig`)).toEqual({ read: false, write: false });
    expect(ansible(`${home}/.ssh/id_ed25519`)).toEqual({ read: true, write: true });
    expect(ansible(`${home}/.gnupg/secring.gpg`)).toEqual({ read: false, write: false });
    expect(ansible(`${home}/.config/gh/hosts.yml`)).toEqual({ read: false, write: false });
  });

  test("a deny root is never relaxed or excepted", () => {
    expect(access(`${home}/.config/secrets/.env.example`)).toEqual({ read: false, write: false });
  });

  test("an exempt root overrides secret patterns", () => {
    expect(access(`${repo}/vault/.env`)).toEqual({ read: true, write: true });
  });

  test("a tamper target stays readable but not writable, even under a group", () => {
    expect(access(`${home}/.zshenv`)).toEqual({ read: true, write: false });
    expect(access(`${repo}/.opencode/node_modules/pkg/index.js`, "npm")).toEqual({ read: true, write: false });
    expect(access(`${repo}/.opencode/node_modules/pkg/.env`)).toEqual({ read: false, write: false });
  });

  test("both kinds of ancestor stay pinned without denying writes to siblings", () => {
    for (const ancestor of [repo, `${home}/.config`]) {
      expect(access(ancestor)).toEqual({ read: true, write: false });
      expect(access(`${ancestor}/notes.txt`)).toEqual({ read: true, write: true });
    }
  });

  test("a protected directory node cannot be renamed, but its group may", () => {
    expect(access(`${home}/.ssh`)).toEqual({ read: true, write: false });
    expect(access(`${home}/.ssh`, "ssh")).toEqual({ read: true, write: true });
  });

  test("the evaluator for many paths decides like the plan", () => {
    const paths = [
      `${repo}/src/index.ts`, `${repo}/.env`, `${repo}/.env.example`, `${repo}/.cache-dir`, `${repo}/.cache-dir/a`,
      `${repo}/tmp/sub`, `${repo}/tmp/node_modules/pkg/.env`, `${repo}/debug.log`, `${repo}/chart/templates/secret.yaml`,
      `${home}/.aws`, `${home}/.aws/credentials`, `${home}/.ssh`, `${home}/.zshenv`, `${home}/.config/secrets/x`,
      repo, `${home}/.config`, `${repo}/vault/.env`, `${repo}/.opencode`, `${repo}/.opencode/node_modules/pkg/index.js`, "/", "/etc/passwd",
    ];
    for (const group of [null, "aws", "ssh", "npm"]) {
      const plan = buildAccessPlan({ config, home, group, gitignore, tamper });
      const evaluate = accessEvaluator(plan);
      for (const target of paths) expect([group, target, evaluate(target)]).toEqual([group, target, evaluateAccess(plan, target)]);
    }
  });
});
