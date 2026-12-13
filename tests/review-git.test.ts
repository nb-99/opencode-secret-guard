import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { credentialCheck } from "../src/review-evidence.ts";
import { gitDestinationFingerprint, gitEvidence } from "../src/review-git.ts";

const credentials = credentialCheck({ secretEnvironment: [], secretEnvironmentPatterns: [] });
const git = execFileSync("sh", ["-c", "command -v git"]).toString().trim();
let root: string;
let repo: string;

const sh = (cwd: string, ...args: string[]) =>
  execFileSync(git, ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { cwd, stdio: "pipe" });
const evidence = (command: string, cwd = repo, env: NodeJS.ProcessEnv = {}) =>
  gitEvidence({ command, cwd, git, signal: new AbortController().signal, credentials, env });

const originalHome = process.env.HOME;
const originalXdg = process.env.XDG_CONFIG_HOME;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "review-git-"));
  const home = join(root, "home");
  mkdirSync(home);
  process.env.HOME = home;
  process.env.XDG_CONFIG_HOME = home;
  const remote = join(root, "remote.git");
  repo = join(root, "repo");
  mkdirSync(repo);
  sh(root, "init", "-q", "--bare", "-b", "main", remote);
  sh(repo, "init", "-q", "-b", "main");
  sh(repo, "commit", "-q", "--allow-empty", "-m", "init");
  sh(repo, "remote", "add", "origin", remote);
  sh(repo, "push", "-q", "-u", "origin", "main");
  sh(repo, "remote", "set-head", "origin", "main");
  sh(repo, "switch", "-q", "-c", "feature");
  sh(repo, "push", "-q", "-u", "origin", "feature");
});
afterAll(() => {
  if (originalHome === undefined) delete process.env.HOME;
  else process.env.HOME = originalHome;
  if (originalXdg === undefined) delete process.env.XDG_CONFIG_HOME;
  else process.env.XDG_CONFIG_HOME = originalXdg;
  rmSync(root, { recursive: true, force: true });
});

describe("gitEvidence", () => {
  test("describes a named push matching the upstream", async () => {
    expect(await evidence("git push origin feature")).toEqual({
      kind: "git_push", current_branch: "feature", default_branch: "main", remote: "origin", upstream: "origin/feature",
      requested_source: "feature", source_is_current: true, requested_target: "feature", force: false, delete: false, destination_matches_upstream: true,
    });
  });

  test("leaves a bare push destination unknown", async () => {
    const result = await evidence("rtk git push");
    expect(result).toMatchObject({ current_branch: "feature", upstream: "origin/feature", default_branch: "main", force: false });
    expect(result?.remote).toBeUndefined();
    expect(result?.requested_target).toBeUndefined();
    expect(result?.destination_matches_upstream).toBeUndefined();
  });

  test("reports force, delete and a mismatched target", async () => {
    expect(await evidence("git push --force-with-lease origin HEAD:main")).toMatchObject({ requested_target: "main", force: true, destination_matches_upstream: false });
    expect(await evidence("git push --force-with-lease --force-if-includes origin feature")).toMatchObject({ force: true });
    expect(await evidence("git push --force-if-includes origin feature")).toMatchObject({ force: false, destination_matches_upstream: true });
    expect(await evidence("git push origin main:feature")).toMatchObject({ requested_source: "main", source_is_current: false, destination_matches_upstream: true });
    expect(await evidence("git push origin +main")).toMatchObject({ force: true });
    expect(await evidence("git push origin :feature")).toMatchObject({ delete: true, requested_target: "feature" });
    expect(await evidence("git push -d origin feature")).toMatchObject({ delete: true });
  });

  test.each(["cd repo && git push origin feature", "rtk git -C repo push origin feature"])("uses the checkout selected by %s", async (command) => {
    expect(await evidence(command, root)).toMatchObject({ current_branch: "feature", destination_matches_upstream: true });
  });

  test("skips unrelated and unsupported commands", async () => {
    for (const command of [
      "git status", "ls", "git push $(echo origin)", "git push origin a b c", "git -C x push", "git push --mirror",
      "git push https://example.com/x.git main", "git push nosuchremote main", "git push; rm x", "cd a && cd b && git push",
      "git push origin 'main'", "git push origin refs/heads/*:refs/heads/*", "git push origin :", "git push origin refs/tags/v1",
      "git push\norigin feature",
    ]) expect(await evidence(command)).toBeUndefined();
  });

  test("keeps a private destination fingerprint that tracks the push URL", async () => {
    const before = await evidence("git push origin feature");
    const fingerprint = gitDestinationFingerprint(before!);
    expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(before)).not.toContain(fingerprint!);
    expect(JSON.stringify(before)).not.toContain("remote.git");
    expect(gitDestinationFingerprint((await evidence("git push origin feature"))!)).toBe(fingerprint);
    sh(repo, "config", "remote.origin.pushurl", join(root, "other.git"));
    try {
      expect(await evidence("git push origin feature")).toEqual(before);
      expect(gitDestinationFingerprint((await evidence("git push origin feature"))!)).not.toBe(fingerprint);
    } finally {
      sh(repo, "config", "--unset", "remote.origin.pushurl");
    }
  });

  test.each([
    ["remote.origin.push", "refs/heads/main:refs/heads/main"], ["push.followTags", "true"], ["remote.origin.mirror", "true"],
    ["submodule.recurse", "true"], ["push.recurseSubmodules", "on-demand"], ["push.recurseSubmodules", "only"],
  ])(
    "skips a push with configured %s", async (key, value) => {
      sh(repo, "config", key, value);
      try {
        expect(await evidence("git push origin feature")).toBeUndefined();
      } finally {
        sh(repo, "config", "--unset", key);
      }
    });

  test("allows push.followTags=false", async () => {
    sh(repo, "config", "push.followTags", "false");
    try {
      expect(await evidence("git push origin feature")).toBeDefined();
    } finally {
      sh(repo, "config", "--unset", "push.followTags");
    }
  });

  test("unrelated tracking branches cannot crowd out the current push configuration", async () => {
    const checkout = join(root, "long-lived");
    sh(root, "init", "-q", "-b", "topic", checkout);
    sh(checkout, "remote", "add", "origin", join(root, "remote.git"));
    appendFileSync(join(checkout, ".git/config"), Array.from({ length: 700 }, (_, i) =>
      `[branch "feature/user-${i}-some-topic"]\n\tremote = origin\n\tmerge = refs/heads/feature/user-${i}-some-topic\n`).join(""));
    for (const command of ["git push origin topic", "git push"]) {
      expect(await evidence(command, checkout)).toMatchObject({ current_branch: "topic" });
    }
  });

  test.each(["GIT_DIR", "GIT_WORK_TREE", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT", "GIT_NAMESPACE"])("skips when the shell inherits %s", async (name) => {
    expect(await evidence("git push origin feature", repo, { [name]: "x" })).toBeUndefined();
  });

  test("skips directories with .. segments, which a symlink can redirect", async () => {
    // Lexical resolution would find the fixture repo; following the link first lands outside it.
    symlinkSync(join(root, "remote.git"), join(repo, "link"));
    for (const command of ["git -C link/.. push origin feature", "cd link/.. && git push origin feature"]) {
      expect(await evidence(command)).toBeUndefined();
    }
  });

  test("skips outside a repository", async () => {
    expect(await evidence("git push origin main", tmpdir())).toBeUndefined();
  });
});
