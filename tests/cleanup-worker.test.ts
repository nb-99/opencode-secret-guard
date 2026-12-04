/**
 * The deletion worker on its own, without a sandbox around it. The kernel
 * suite (cleanup.integration.ts) runs it confined.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawnSync } from "node:child_process";
import { CLEANUP_WORKER, cleanupInventory, prepareCleanup } from "../src/cleanup.ts";

let fixture: string;
let root: string;
beforeEach(() => {
  fixture = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cleanup-worker-")));
  root = path.join(fixture, "scratch");
  fs.mkdirSync(path.join(root, "job/nested"), { recursive: true });
  fs.writeFileSync(path.join(root, "job/output"), "temporary");
  fs.writeFileSync(path.join(root, "job/nested/deep"), "temporary");
  fs.writeFileSync(path.join(fixture, "sentinel"), "keep");
});
afterEach(() => fs.rmSync(fixture, { recursive: true, force: true }));

const run = (input: string) => spawnSync(CLEANUP_WORKER, [], { encoding: "utf8", input });

describe.skipIf(!fs.existsSync(CLEANUP_WORKER))("cleanup worker", () => {
  test("deletes the approved inventory deepest first and keeps the root", () => {
    const result = run(cleanupInventory(prepareCleanup(root, ["job"])));
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
    expect(fs.existsSync(path.join(root, "job"))).toBe(false);
    expect(fs.existsSync(root)).toBe(true);
  });

  test("counts an entry that is already gone as deleted", () => {
    const plan = prepareCleanup(root, ["job"]);
    fs.rmSync(path.join(root, "job/nested"), { recursive: true });
    expect(run(cleanupInventory(plan)).status).toBe(0);
    expect(fs.existsSync(path.join(root, "job"))).toBe(false);
  });

  test("keeps an entry created after approval and its parent", () => {
    const plan = prepareCleanup(root, ["job"]);
    fs.writeFileSync(path.join(root, "job/nested/late"), "unapproved");
    const result = run(cleanupInventory(plan));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`kept ${path.join(root, "job/nested")}`);
    expect(result.stderr).toContain("partial cleanup, 2 of 4 entries kept");
    expect(fs.readFileSync(path.join(root, "job/nested/late"), "utf8")).toBe("unapproved");
    expect(fs.existsSync(path.join(root, "job/output"))).toBe(false);
  });

  test("keeps an entry swapped for another after approval", () => {
    const plan = prepareCleanup(root, ["job/output"]);
    // Moved aside rather than deleted: a freed inode number may be reused at once.
    fs.renameSync(path.join(root, "job/output"), path.join(fixture, "original"));
    fs.writeFileSync(path.join(root, "job/output"), "replacement");
    const result = run(cleanupInventory(plan));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("replaced after approval");
    expect(fs.readFileSync(path.join(root, "job/output"), "utf8")).toBe("replacement");
  });

  test("never follows an ancestor that became a symlink", () => {
    const plan = prepareCleanup(root, ["job"]);
    fs.renameSync(path.join(root, "job"), path.join(fixture, "moved"));
    fs.symlinkSync(path.join(fixture, "moved"), path.join(root, "job"));
    expect(run(cleanupInventory(plan)).status).toBe(1);
    expect(fs.readFileSync(path.join(fixture, "moved/output"), "utf8")).toBe("temporary");
    expect(fs.lstatSync(path.join(root, "job")).isSymbolicLink()).toBe(true);
  });

  test("refuses a replaced root before deleting anything", () => {
    const plan = prepareCleanup(root, ["job"]);
    fs.renameSync(root, path.join(fixture, "moved"));
    fs.mkdirSync(path.join(root, "job"), { recursive: true });
    fs.writeFileSync(path.join(root, "job/output"), "new");
    const result = run(cleanupInventory(plan));
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("replaced after approval");
    expect(fs.readFileSync(path.join(root, "job/output"), "utf8")).toBe("new");
  });

  test.each([
    ["no root line", (inventory: string) => inventory.split("\n").slice(1).join("\n")],
    ["an entry outside the root", (inventory: string) => inventory + `f 1 1 ${fixture}/sentinel\n`],
    ["a sibling with the root as prefix", (inventory: string) => inventory + `f 1 1 ${root}-backup/x\n`],
    ["a dot-dot component", (inventory: string) => inventory + `f 1 1 ${root}/job/../../sentinel\n`],
    ["an unknown type", (inventory: string) => inventory + `x 1 1 ${root}/job/output\n`],
    ["an unterminated line", (inventory: string) => inventory.slice(0, -1)],
    ["an empty inventory", () => ""],
  ])("refuses %s before deleting anything", (_, change) => {
    const result = run(change(cleanupInventory(prepareCleanup(root, ["job"]))));
    expect(result.status).toBe(2);
    expect(fs.readFileSync(path.join(root, "job/output"), "utf8")).toBe("temporary");
    expect(fs.readFileSync(path.join(fixture, "sentinel"), "utf8")).toBe("keep");
  });
});
