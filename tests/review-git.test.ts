import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { credentialCheck } from "../src/review-evidence.ts";
import { gitEvidence } from "../src/review-git.ts";

const credentials = credentialCheck({ secretEnvironment: [], secretEnvironmentPatterns: [] });
const git = execFileSync("sh", ["-c", "command -v git"]).toString().trim();
let root: string;
let repo: string;

const sh = (cwd: string, ...args: string[]) =>
  execFileSync(git, ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { cwd, stdio: "pipe" });
const evidence = (command: string, cwd = repo) =>
  gitEvidence({ command, cwd, git, signal: new AbortController().signal, credentials });

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "review-git-"));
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
afterAll(() => rmSync(root, { recursive: true, force: true }));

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

  test("skips outside a repository", async () => {
    expect(await evidence("git push origin main", tmpdir())).toBeUndefined();
  });
});
