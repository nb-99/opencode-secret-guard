import { afterAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { credentialCheck } from "../src/review-evidence.ts";
import { relatedTargets, type TargetHost } from "../src/review-targets.ts";

const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "review-targets-")));
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));
const outer = path.join(root, "outer");
const inner = path.join(outer, "inner");
fs.mkdirSync(inner, { recursive: true });
fs.mkdirSync(path.join(inner, ".git"));
const credentials = credentialCheck({ secretEnvironment: [], secretEnvironmentPatterns: [] });
const signal = new AbortController().signal;
const resolve = (host: TargetHost, users: string[] = []) => relatedTargets(host, [inner], users, credentials, signal);
const worktree = { list: async () => [{ directory: inner }] };
const location = { directory: root, project: { id: "p" } };

describe("relatedTargets", () => {
  test("an absent reference API still allows a worktree match", async () => {
    expect(await resolve({ location, worktree })).toEqual([{ directory: inner, source: "worktree" }]);
  });

  test("OpenCode 2.5.1 wraps references in a location response but returns worktrees directly", async () => {
    const reference = { list: async () => ({ location, data: [] }) };
    expect(await resolve({ location, worktree, reference })).toEqual([{ directory: inner, source: "worktree" }]);
  });

  test("an uncloned or unrelated reference cannot suppress a valid worktree match", async () => {
    const list = async () => [
      { name: "upstream-docs", path: path.join(root, "not-cloned-yet") },
      { name: "Other docs", path: fs.mkdtempSync(path.join(root, "docs-")), description: "x".repeat(501) },
    ];
    expect(await resolve({ location, worktree, reference: { list } })).toEqual([{ directory: inner, source: "worktree" }]);
  });

  test.each([
    ["rejected", async () => { throw new Error("down"); }],
    ["not a list", async () => ({ items: [] })],
    ["missing location", async () => ({ data: [] })],
    ["wrong location", async () => ({ location: { directory: inner }, data: [] })],
    ["wrong workspace", async () => ({ location: { ...location, workspaceID: "different" }, data: [] })],
    ["invalid data", async () => ({ location, data: null })],
    ["truncated", async () => Array.from({ length: 257 }, () => ({ name: "x", path: root }))],
    ["malformed entry", async () => [null]],
    ["entry without a path", async () => [{ name: "x" }]],
    ["relative path", async () => [{ name: "x", path: "relative" }]],
  ] as const)("a %s reference inventory leaves the target unresolved", async (_, list) => {
    await expect(resolve({ location, worktree, reference: { list } }, [inner])).rejects.toThrow("reference-incomplete");
  });

  test("a failed worktree inventory leaves the target unresolved", async () => {
    const failing = { list: async () => { throw new Error("down"); } };
    expect(await resolve({ location, worktree: failing }, [inner])).toBeUndefined();
  });

  test("the narrowest reference wins when enclosing ones are unrestricted", async () => {
    const list = async () => [{ name: "outer", path: outer }, { name: "inner", path: inner, description: "Read only." }];
    expect(await resolve({ reference: { list } })).toEqual([
      { directory: inner, source: "reference", name: "inner", description: "Read only." },
    ]);
  });

  test.each([
    ["narrower unrestricted", [{ name: "outer", path: outer, description: "Ask first." }, { name: "inner", path: inner }]],
    ["both restricted", [{ name: "outer", path: outer, description: "Ask first." }, { name: "inner", path: inner, description: "Read only." }]],
  ] as const)("an enclosing restriction is not dropped: %s", async (_, refs) => {
    await expect(resolve({ reference: { list: async () => refs } })).rejects.toThrow("reference-incomplete");
  });

  test("a symlinked enclosing reference keeps its restriction", async () => {
    const link = path.join(root, "link");
    fs.symlinkSync(outer, link);
    const refs = [{ name: "outer", path: link, description: "Ask first." }, { name: "inner", path: inner }];
    await expect(resolve({ reference: { list: async () => refs } })).rejects.toThrow("reference-incomplete");
  });
});
