import { afterAll, afterEach, beforeAll, beforeEach, expect, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { checkToolCall } from "../src/guard.ts";
import * as gitignore from "../src/gitignore.ts";
import * as lookup from "../src/lookup.ts";
import { configPath, loadConfig, loadPolicyCliConfig, repositoryPolicyDirectory } from "../src/policy.ts";
import { classifyPath, classifyPaths } from "../src/predicate.ts";
import { repositoryPolicies, repositoryPolicyPath } from "../src/repository-policy.ts";
import { profilePath } from "../src/sandbox-exec.ts";

const basePolicyPath = configPath();
const config = loadConfig(basePolicyPath);
const xdg = process.env.XDG_CONFIG_HOME;
let parent: string, repo: string, file: string;
const report = "module/results/report.json";
const source = "pkg/secrets/client.go";
const rules = { artifactAllowlist: ["module/results"], trackedSourceFiles: [source] };
const save = (value: unknown) => fs.writeFileSync(file, JSON.stringify(value));
const git = (cwd: string, ...args: string[]) => execFileSync(config.tools.git, ["-C", cwd, ...args], { stdio: "pipe" });

// The kernel suite exercises the real filesystem. Source-only Bun runs have no native helper.
let mode: lookup.LookupMode = "sensitive";
let verified = true;
let restore: () => void;
beforeAll(() => {
  const single = spyOn(lookup, "readDirectoryModes").mockImplementation((target) => Array(target.split("/").length).fill(mode));
  const batch = spyOn(lookup, "readDirectoryModesBatch").mockImplementation((targets) => targets.map(lookup.readDirectoryModes));
  const identity = spyOn(lookup, "readDirectoryIdentity").mockImplementation((target) =>
    verified ? { ino: String(fs.statSync(target, { bigint: true }).ino), birthtimeNs: "1000000000" } : null);
  restore = () => { single.mockRestore(); batch.mockRestore(); identity.mockRestore(); };
});
afterAll(() => restore());

function build(root: string) {
  fs.mkdirSync(path.join(root, "module/results"), { recursive: true });
  fs.writeFileSync(path.join(root, report), "{}");
  fs.writeFileSync(path.join(root, "module/results/.env"), "fixture");
}

beforeEach(() => {
  parent = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "guard-repos-")));
  process.env.XDG_CONFIG_HOME = path.join(parent, "config");
  repo = path.join(parent, "a clone");
  build(repo);
  fs.mkdirSync(path.join(repo, "pkg/secrets"), { recursive: true });
  fs.writeFileSync(path.join(repo, source), "package secrets\n");
  fs.writeFileSync(path.join(repo, ".gitignore"), "module/results/\n");
  git(repo, "init", "-q");
  git(repo, "add", ".");
  git(repo, "-c", "user.email=test@example.com", "-c", "user.name=test", "commit", "--no-gpg-sign", "-qm", "fixture");
  file = repositoryPolicyPath(config.tools.git, repo)!;
  fs.mkdirSync(repositoryPolicyDirectory(), { recursive: true });
});

afterEach(() => {
  mode = "sensitive";
  verified = true;
  if (xdg === undefined) delete process.env.XDG_CONFIG_HOME;
  else process.env.XDG_CONFIG_HOME = xdg;
  fs.rmSync(parent, { recursive: true, force: true });
});

test("unverified creation time leaves only global rules and explains why to the CLI", () => {
  save(rules);
  verified = false;
  expect(repositoryPolicies(config)(repo)).toBe(config);
  expect(() => checkToolCall("read", { path: source }, config, repo)).toThrow(/blocked.*ignored path\.$/);
  expect(() => repositoryPolicyPath(config.tools.git, repo, { requireIdentity: true })).toThrow("cannot verify the creation time");
});

test("linked worktrees share a policy, independent clones and copied pointers do not", () => {
  save(rules);
  const linked = path.join(parent, "linked");
  const other = path.join(parent, "independent");
  git(repo, "worktree", "add", "--detach", linked);
  git(repo, "clone", "-q", repo, other);
  build(linked);
  build(other);
  expect(repositoryPolicyPath(config.tools.git, linked)).toBe(file);
  expect(repositoryPolicyPath(config.tools.git, other)).not.toBe(file);
  const copied = path.join(parent, "copied");
  fs.mkdirSync(copied);
  fs.copyFileSync(path.join(linked, ".git"), path.join(copied, ".git"));
  expect(repositoryPolicyPath(config.tools.git, copied)).toBeNull();
  const targets = [repo, linked, other].flatMap((root) => [path.join(root, report), path.join(root, source)]);
  expect([...classifyPaths(targets, config).values()]).toEqual(["allow", "allow", "allow", "allow", "deny", "deny"]);
  expect(repositoryPolicies(config)(path.join(linked, "module")).artifactAllowlist).toContain("module/results");
  git(linked, "rm", "--cached", source);
  expect(classifyPath(path.join(linked, source), config)).toBe("deny");
  expect(classifyPath(path.join(repo, source), config)).toBe("allow");
});

test("a missing worktree backlink drops only local grants and gives no unusable edit advice", () => {
  save(rules);
  const linked = path.join(parent, "linked");
  git(repo, "worktree", "add", "--detach", linked);
  fs.unlinkSync(path.join(repo, ".git/worktrees/linked/gitdir"));
  expect(classifyPath(path.join(linked, ".gitignore"), config)).toBe("allow");
  expect(classifyPath(path.join(linked, source), config)).toBe("deny");
  expect(() => checkToolCall("read", { path: source }, config, linked)).toThrow(/blocked.*ignored path\.$/);
});

test("an absorbed submodule shares its own policy with linked worktrees, not its parent", () => {
  const sub = path.join(repo, "service");
  const linked = path.join(parent, "service-feature");
  git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", repo, "service");
  const subPolicy = repositoryPolicyPath(config.tools.git, sub)!;
  expect(path.basename(subPolicy)).toStartWith("service-");
  fs.writeFileSync(subPolicy, JSON.stringify(rules));
  git(sub, "worktree", "add", "--detach", linked);
  expect(repositoryPolicyPath(config.tools.git, linked)).toBe(subPolicy);
  const targets = [repo, sub, linked].map((root) => path.join(root, source));
  expect([...classifyPaths(targets, config).values()]).toEqual(["deny", "allow", "allow"]);
  const back = git(sub, "config", "--local", "--get", "core.worktree").toString().trim();
  git(sub, "config", "extensions.worktreeConfig", "true");
  git(sub, "config", "--worktree", "core.worktree", back);
  git(sub, "config", "--local", "--unset", "core.worktree");
  expect(repositoryPolicyPath(config.tools.git, sub)).toBe(subPolicy);
});

test("a search batches tracked sources per checkout and refreshes on the next call", () => {
  const second = "pkg/secrets/model.go";
  fs.writeFileSync(path.join(repo, second), "package secrets\n");
  git(repo, "add", second);
  save({ trackedSourceFiles: [source, second] });
  const files = [source, second].map((name) => path.join(repo, name));
  const checks = spyOn(gitignore, "trackedSources");
  try {
    expect([...classifyPaths(files, config).values()]).toEqual(["allow", "allow"]);
    expect(checks).toHaveBeenCalledTimes(1);
    git(repo, "rm", "--cached", second);
    expect([...classifyPaths(files, config).values()]).toEqual(["allow", "deny"]);
  } finally {
    checks.mockRestore();
  }
});

test("a root file denial does not suggest a recursive basename grant", () => {
  fs.appendFileSync(path.join(repo, ".gitignore"), "local.conf\n");
  fs.writeFileSync(path.join(repo, "local.conf"), "fixture");
  expect(() => checkToolCall("read", { path: "local.conf" }, config, repo)).toThrow(/blocked.*ignored path\.$/);
});

test("a granted subtree includes new files below a missing directory", () => {
  save(rules);
  const target = path.join(repo, "module/results/sub/new.json");
  expect(classifyPath(target, config, "write")).toBe("allow");
  expect(classifyPaths([target], config).get(target)).toBe("allow");
});

test("the next file call sees edits and revocations, with copyable help only for eligible paths", () => {
  const call = (name: string, tool = "read") => () => checkToolCall(tool, { path: name }, config, repo);
  expect(call(report)).toThrow(`{"artifactAllowlist":["${report}"]}`);
  expect(call(source)).toThrow(`{"trackedSourceFiles":["${source}"]}`);
  expect(call(source)).toThrow("secret-guard policy-edit");
  expect(call(report)).toThrow(file);
  const snapshot = repositoryPolicies(config);
  expect(snapshot(repo)).toBe(config);
  save(rules);
  expect(snapshot(repo)).toBe(config);
  expect(call(report, "edit")).not.toThrow();
  expect(call(source)).not.toThrow();
  expect(call(source, "edit")).toThrow(/blocked.*runs\.$/);
  expect(call("module/results/.env")).toThrow(/blocked.*ignored path\.$/);
  save({});
  expect(call(report)).toThrow("blocked");
  save(rules);
  expect(call(source)).not.toThrow();
  fs.unlinkSync(file);
  expect(call(source)).toThrow("blocked");
});

test("do not recommend exceptions that cannot match all case aliases", () => {
  mode = "insensitive";
  for (const target of [source, report]) {
    expect(() => checkToolCall("read", { path: target }, config, repo)).toThrow(/blocked.*ignored path\.$/);
  }
});

test("the protected tree rejects agent creation, modification and replacement from another directory", () => {
  const patch = (target: string) => checkToolCall("patch", { patchText: `*** Move to: ${target}` }, config, parent);
  fs.rmdirSync(repositoryPolicyDirectory());
  expect(() => patch(file)).toThrow("blocked");
  fs.mkdirSync(repositoryPolicyDirectory());
  save(rules);
  for (const target of [file, file + ".new", repositoryPolicyDirectory()]) expect(() => patch(target)).toThrow("blocked");
  expect(() => checkToolCall("edit", { path: file }, config, repo)).toThrow("blocked");
  const alias = path.join(parent, "alias");
  fs.symlinkSync(file, alias);
  expect(classifyPath(alias, config, "write")).toBe("deny");
});

test("an unsearchable policy parent refuses lookup with the repair command", () => {
  if (process.getuid?.() === 0) return;
  save(rules);
  for (const directory of [path.dirname(repositoryPolicyDirectory()), repositoryPolicyDirectory()]) {
    fs.chmodSync(directory, 0o444);
    try {
      expect(() => repositoryPolicies(config)(repo)).toThrow(`chmod u+rx ${directory}`);
    } finally {
      fs.chmodSync(directory, 0o755);
    }
  }
});

test("macOS reuses a fresh profile until a tracked source loses eligibility", () => {
  save(rules);
  const policy = repositoryPolicies(config)(repo);
  const profile = () => profilePath({
    config: { ...policy, cacheTtlMs: 60_000 }, home: parent, cwd: repo, group: null,
    tamper: { literals: [], subpaths: [] }, directory: path.join(parent, "profiles"),
  });
  const first = profile();
  expect(fs.readFileSync(first, "utf8")).toContain(path.join(repo, source));
  const identity = fs.statSync(first).ino;
  expect(fs.statSync(profile()).ino).toBe(identity);
  git(repo, "rm", "--cached", source);
  const revoked = profile();
  expect(revoked).not.toBe(first);
  expect(fs.readFileSync(revoked, "utf8")).not.toContain(path.join(repo, source));
});

test("a replacement clone does not inherit exceptions", () => {
  save(rules);
  fs.renameSync(repo, repo + "-old");
  git(parent, "clone", "-q", repo + "-old", repo);
  expect(classifyPath(path.join(repo, source), config)).toBe("deny");
});

test("reject invalid grants as a unit and recover after saving a valid file", () => {
  const target = path.join(repo, report);
  for (const invalid of [null, [], { ...rules, mode: "files-only" }, { ...rules, relaxationGroups: {} },
    { ...rules, trackedSourceFiles: ["../secrets/a.go"] }, { ...rules, trackedSourceFiles: ["file.go"] },
    ...["/tmp", "..", "", "a//b", ".git/config", "*.log", "folder/./x", 1].map((entry) => ({ artifactAllowlist: [entry] }))]) {
    save(invalid);
    expect(() => classifyPath(target, config)).toThrow("policy-edit");
    expect(classifyPaths([target], config).get(target)).toBe("deny");
  }
  fs.writeFileSync(file, "{");
  expect(() => classifyPath(target, config)).toThrow("valid JSON");
  save(rules);
  expect(classifyPath(target, config)).toBe("allow");
  expect(classifyPath(target, { ...config, mode: "files-only" })).toBe("deny");
  const foreign = path.join(parent, "unprotected");
  fs.renameSync(file, foreign);
  fs.symlinkSync(foreign, file);
  expect(() => classifyPath(target, config)).toThrow("without links");
  fs.unlinkSync(file);
  fs.linkSync(foreign, file);
  expect(() => classifyPath(target, config)).toThrow("without links");
});

test("loadPolicyCliConfig reads mode and tools without scanning unreadable denyRoots", () => {
  const blocked = path.join(parent, "blocked-vault");
  const exempt = path.join(blocked, "agent-memory");
  fs.mkdirSync(exempt, { recursive: true });
  const policyFile = path.join(parent, "cli-policy.json");
  const raw = JSON.parse(fs.readFileSync(basePolicyPath, "utf8")) as Record<string, unknown>;
  fs.writeFileSync(
    policyFile,
    JSON.stringify({ ...raw, denyRoots: [blocked], exemptRoots: [exempt] }),
  );

  // Simulate macOS APFS case-insensitive ancestor lookup with a sandbox-denied parent.
  mode = "insensitive";
  if (process.getuid?.() !== 0) {
    // 0o111 allows traversal into `exempt` while denying directory listing on `blocked`,
    // matching the macOS sandbox denial that hits `diskSpelling()`'s `readdirSync()`.
    fs.chmodSync(blocked, 0o111);
    try {
      expect(() => loadConfig(policyFile, parent)).toThrow(/EACCES|EPERM/);
      const loaded = loadPolicyCliConfig(policyFile);
      expect(loaded.mode).toBe("shell+files");
      expect(loaded.tools.git).toBe(config.tools.git);
      const helper = path.resolve(import.meta.dir, "../bin/path-lookup");
      if (fs.existsSync(helper)) {
        // Deny traversal too so the subprocess check catches root scanning on case-sensitive filesystems.
        fs.chmodSync(blocked, 0o000);
        const cli = path.resolve(import.meta.dir, "../src/policy-cli.ts");
        const run = Bun.spawnSync([process.execPath, cli, "policy-path"], {
          cwd: repo,
          env: { ...process.env, OPENCODE_SECRET_GUARD_CONFIG: policyFile },
          stdout: "pipe",
          stderr: "pipe",
        });
        const hasIdentity =
          Bun.spawnSync([helper, "--identity", path.join(repo, ".git")], {
            stdout: "pipe",
            stderr: "ignore",
          }).exitCode === 0;
        if (hasIdentity) {
          expect(run.exitCode).toBe(0);
          const printed = new TextDecoder().decode(run.stdout).trim();
          expect(path.dirname(printed)).toBe(repositoryPolicyDirectory());
          expect(path.basename(printed)).toMatch(/^a_clone-[0-9a-f]{24}\.json$/);
        } else {
          expect(run.exitCode).toBe(1);
          expect(new TextDecoder().decode(run.stderr)).toContain("cannot verify the creation time");
        }
      }
    } finally {
      fs.chmodSync(blocked, 0o755);
    }
  } else {
    const loaded = loadPolicyCliConfig(policyFile);
    expect(loaded.mode).toBe("shell+files");
    expect(loaded.tools.git).toBe(config.tools.git);
  }

  for (const invalid of [
    "{",
    "[]",
    JSON.stringify({ ...raw, configVersion: 999 }),
    JSON.stringify({ ...raw, mode: "invalid" }),
    JSON.stringify({ ...raw, tools: { git: "git" } }),
  ]) {
    fs.writeFileSync(policyFile, invalid);
    expect(() => loadPolicyCliConfig(policyFile)).toThrow();
  }
});
