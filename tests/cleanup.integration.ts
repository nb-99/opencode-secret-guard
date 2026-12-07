import { afterEach, beforeAll, beforeEach, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawnSync } from "node:child_process";
import { CLEANUP_WORKER, cleanupCommand, cleanupInventory, prepareCleanup } from "../src/cleanup.ts";
import type { CleanupPlan } from "../src/cleanup.ts";
import { loadConfig } from "../src/policy.ts";
import type { GuardConfig } from "../src/policy.ts";
import { hostSandbox } from "../src/sandbox.ts";
import type { SandboxBackend } from "../src/sandbox.ts";
import { host } from "./support.ts";

const base = loadConfig(process.env.OPENCODE_SECRET_GUARD_CONFIG);
const shell = process.env.SECRET_GUARD_SHELL;
if (!shell) throw new Error("Use nix run .#integration to exercise the installed cleanup tool");
const moduleDirectory = path.join(path.dirname(path.dirname(shell)), "lib");
const { createV1Hooks } = await import(path.join(moduleDirectory, "v1.ts"));
const { setupV2 } = await import(path.join(moduleDirectory, "v2.ts"));
// Resolved from PATH rather than fixed: NixOS has no /bin/rm or /usr/bin/true.
const rm = Bun.which("rm")!;
const sh = Bun.which("sh")!;
let fixture: string;
let root: string;
let backend: SandboxBackend;

beforeAll(() => {
  const host = hostSandbox();
  if (!host.backend) throw new Error(`Cleanup integration needs a shell sandbox: ${host.reason}`);
  backend = host.backend;
  // A backend that is present may still refuse to start, for example inside
  // another sandbox; every test below would then fail without saying why.
  const empty = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cleanup-probe-")));
  try {
    const plan = prepareCleanup(empty, ["absent"]);
    const probe = confined(cleanupCommand(base, plan, backend), CLEANUP_WORKER, [], cleanupInventory(plan));
    if (probe.status !== 0) throw new Error(`Cleanup integration requires an unsandboxed terminal: ${probe.stderr}`);
  } finally {
    fs.rmSync(empty, { recursive: true, force: true });
  }
});
beforeEach(() => {
  fixture = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cleanup-kernel-")));
  root = path.join(fixture, "scratch");
  fs.mkdirSync(path.join(root, "job"), { recursive: true });
  fs.writeFileSync(path.join(root, "job/output"), "temporary");
  fs.writeFileSync(path.join(fixture, "sentinel"), "keep");
});
afterEach(() => fs.rmSync(fixture, { recursive: true, force: true }));

async function tool(cleanupRoot = root) {
  const hooks = createV1Hooks({ ...base, cleanupRoot }, moduleDirectory, fixture);
  await hooks.config({ shell });
  return hooks.tool.cleanup_temp;
}
const context = (ask = async (_input: any) => {}) => ({ abort: new AbortController().signal, ask });
/** Runs `binary` under a deletion command, as the cleanup tool runs its deletion worker. */
function confined(command: string[], binary: string, args: string[], input?: string) {
  return spawnSync(command[0]!, [...command.slice(1), binary, ...args], { encoding: "utf8", input });
}
const deletion = (config: GuardConfig, plan: CleanupPlan) => cleanupCommand(config, plan, backend);
/** Runs the deletion worker on an approved plan under that plan's deletion command. */
const worker = (plan: CleanupPlan, config: GuardConfig = { ...base, cleanupRoot: root }) =>
  confined(deletion(config, plan), CLEANUP_WORKER, [], cleanupInventory(plan));

/** The installed tool as OpenCode V2 registers it, with `assert` standing in for the permission rules. */
async function v2Tool(assert: (input: any) => Promise<void>) {
  const fake = host(fixture);
  const tools: any[] = [];
  const ctx = fake.ctx as any;
  ctx.tool.transform = async (callback: (editor: unknown) => void) => callback({ add: (tool: any) => tools.push(tool) });
  ctx.permission.assert = assert;
  await setupV2(fake.ctx, { ...base, cleanupRoot: root }, moduleDirectory);
  return tools.find((tool) => tool.name === "cleanup_temp");
}
const execution = (signal = new AbortController().signal) =>
  ({ sessionID: "ses_cleanup", agent: "build", messageID: "msg_cleanup", id: "call_cleanup", signal });

test("V2: an allowed edit request deletes the requested targets without a prompt", async () => {
  const requests: any[] = [];
  const cleanup = await v2Tool(async (input) => {
    requests.push(input);
  });
  const result = await cleanup.execute({ paths: ["job"] }, execution());
  expect(result.content).toContain("Cleanup completed");
  expect(requests.map((request) => [request.action, request.resources])).toEqual([
    ["edit", [path.join(root, "job"), path.join(root, "job/output")]],
  ]);
  expect(fs.existsSync(path.join(root, "job"))).toBe(false);
  expect(fs.readFileSync(path.join(fixture, "sentinel"), "utf8")).toBe("keep");
});

test("V2: a rejected edit request prevents the deletion worker", async () => {
  const cleanup = await v2Tool(async () => {
    throw new Error("edit rejected");
  });
  await expect(cleanup.execute({ paths: ["job"] }, execution())).rejects.toThrow("edit rejected");
  expect(fs.readFileSync(path.join(root, "job/output"), "utf8")).toBe("temporary");
});

test("V2: a descendant-specific edit denial rejects recursive cleanup", async () => {
  const protectedFile = path.join(root, "job/output");
  const cleanup = await v2Tool(async (input) => {
    if (input.resources.includes(protectedFile)) throw new Error("descendant edit denied");
  });
  await expect(cleanup.execute({ paths: ["job"] }, execution())).rejects.toThrow("descendant edit denied");
  expect(fs.readFileSync(protectedFile, "utf8")).toBe("temporary");
});

test("V2: cancellation during approval does not launch deletion", async () => {
  const controller = new AbortController();
  let asked = false;
  const cleanup = await v2Tool(async () => {
    asked = true;
    controller.abort();
  });
  await expect(cleanup.execute({ paths: ["job"] }, execution(controller.signal)))
    .rejects.toMatchObject({ name: "AbortError" });
  expect(asked).toBe(true);
  expect(fs.readFileSync(path.join(root, "job/output"), "utf8")).toBe("temporary");
});

test("installed tool deletes only requested targets and can repeat cleanup", async () => {
  const cleanup = await tool();
  await cleanup.execute({ paths: ["job"] }, context());
  await cleanup.execute({ paths: ["job"] }, context());
  expect(fs.existsSync(path.join(root, "job"))).toBe(false);
  expect(fs.readFileSync(path.join(fixture, "sentinel"), "utf8")).toBe("keep");
  expect(fs.existsSync(root)).toBe(true);
});

test("native edit denial prevents the deletion worker", async () => {
  let requested = false;
  await expect((await tool()).execute({ paths: ["job"] }, context(async (input) => {
    requested = true;
    expect(input.permission).toBe("edit");
    expect(input.always).toEqual([]);
    throw new Error("edit denied");
  }))).rejects.toThrow("edit denied");
  expect(requested).toBe(true);
  expect(fs.existsSync(path.join(root, "job/output"))).toBe(true);
});

test("invalid additional operands reject the complete call", async () => {
  await expect((await tool()).execute({ paths: ["job", "../sentinel"] }, context())).rejects.toThrow();
  expect(fs.existsSync(path.join(root, "job/output"))).toBe(true);
  expect(fs.existsSync(path.join(fixture, "sentinel"))).toBe(true);
});

test("permission requests retain the /tmp alias while kernel paths are canonical", async () => {
  const alias = root.replace(/^\/private\/tmp\//, "/tmp/").replace(/^\/private\/var\//, "/var/");
  await (await tool(alias)).execute({ paths: ["job"] }, context(async (input) => {
    expect(input.patterns).toEqual([path.join(alias, "job"), path.join(alias, "job/output")]);
    expect(input.metadata.filepath).toBe(alias);
    expect(input.metadata.diff).toContain(`-DELETE ${path.join(alias, "job/output")}`);
  }));
  expect(fs.existsSync(path.join(root, "job"))).toBe(false);
});

test("a descendant-specific native edit denial rejects recursive cleanup", async () => {
  const protectedFile = path.join(root, "job/output");
  await expect((await tool()).execute({ paths: ["job"] }, context(async (input) => {
    if (input.patterns.includes(protectedFile)) throw new Error("descendant edit denied");
  }))).rejects.toThrow("descendant edit denied");
  expect(fs.readFileSync(protectedFile, "utf8")).toBe("temporary");
});

test("kernel preserves entries that appear after the approved inventory", () => {
  const plan = prepareCleanup(root, ["job"]);
  fs.writeFileSync(path.join(root, "job/late"), "unapproved");
  const result = worker(plan);
  expect(result.status).toBe(1);
  expect(result.stderr).toContain("partial cleanup");
  expect(fs.readFileSync(path.join(root, "job/late"), "utf8")).toBe("unapproved");
  expect(fs.existsSync(path.join(root, "job/output"))).toBe(false);
});

for (const [replacement, replace] of [
  ["a file", (target: string) => fs.writeFileSync(target, "replacement")],
  ["a directory", (target: string) => fs.mkdirSync(target)],
  ["a symlink", (target: string) => fs.symlinkSync(path.join(fixture, "sentinel"), target)],
] as const) {
  test(`an approved entry replaced by ${replacement} after approval survives cleanup`, () => {
    const plan = prepareCleanup(root, ["job"]);
    const target = path.join(root, "job/output");
    // Moved aside rather than deleted: a freed inode number may be reused at once.
    fs.renameSync(target, path.join(fixture, "original"));
    replace(target);
    const result = worker(plan);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`kept ${target}: replaced after approval`);
    expect(fs.lstatSync(target)).toBeTruthy();
    expect(fs.readFileSync(path.join(fixture, "sentinel"), "utf8")).toBe("keep");
  });
}

test("a changed inventory during approval is rejected before deletion", async () => {
  await expect((await tool()).execute({ paths: ["job"] }, context(async () => {
    fs.writeFileSync(path.join(root, "job/late"), "unapproved");
  }))).rejects.toThrow("changed during approval");
  expect(fs.readFileSync(path.join(root, "job/output"), "utf8")).toBe("temporary");
});

test("descendant symlinks are unlinked without following their targets", async () => {
  fs.symlinkSync(fixture, path.join(root, "job/link"));
  await (await tool()).execute({ paths: ["job"] }, context());
  expect(fs.readFileSync(path.join(fixture, "sentinel"), "utf8")).toBe("keep");
});

test("secret denies survive cleanup confinement and report partial failure", async () => {
  fs.writeFileSync(path.join(root, "job/.env"), "keep secret");
  await expect((await tool()).execute({ paths: ["job"] }, context())).rejects
    .toThrow(process.platform === "linux" ? /may be partial[\s\S]*\.env: protected by the policy/ : /may be partial/);
  expect(fs.readFileSync(path.join(root, "job/.env"), "utf8")).toBe("keep secret");
});

test("a directory only its own name protects keeps its node; its ordinary files go on Linux only", async () => {
  fs.mkdirSync(path.join(root, "job/.env"));
  fs.writeFileSync(path.join(root, "job/.env/output"), "ordinary");
  await expect((await tool()).execute({ paths: ["job"] }, context())).rejects
    .toThrow(process.platform === "linux" ? /may be partial[\s\S]*\.env: protected by the policy/ : /may be partial/);
  expect(fs.existsSync(path.join(root, "job/.env"))).toBe(true);
  // macOS denies reading the directory itself, so the worker cannot open it to delete its contents.
  expect(fs.existsSync(path.join(root, "job/.env/output"))).toBe(process.platform !== "linux");
});

test("a protected symlink survives cleanup without blocking the rest", async () => {
  fs.symlinkSync("absent", path.join(root, "job/.env"));
  await expect((await tool()).execute({ paths: ["job"] }, context())).rejects.toThrow("may be partial");
  expect(fs.readlinkSync(path.join(root, "job/.env"))).toBe("absent");
  expect(fs.existsSync(path.join(root, "job/output"))).toBe(false);
});

test("cancellation during approval does not launch deletion", async () => {
  const controller = new AbortController();
  let asked = false;
  await expect((await tool()).execute({ paths: ["job"] }, {
    abort: controller.signal,
    ask: async () => {
      asked = true;
      controller.abort();
    },
  })).rejects.toMatchObject({ name: "AbortError" });
  expect(asked).toBe(true);
  expect(fs.existsSync(path.join(root, "job/output"))).toBe(true);
});

test("root replacement during approval is rejected", async () => {
  await expect((await tool()).execute({ paths: ["job"] }, context(async () => {
    fs.renameSync(root, path.join(fixture, "moved"));
    fs.symlinkSync(path.join(fixture, "moved"), root);
  }))).rejects.toThrow("symlink");
  expect(fs.existsSync(path.join(fixture, "moved/job/output"))).toBe(true);
});

test("kernel stops mixed operands and sibling-prefix deletion even with a broad base exemption", () => {
  const command = deletion({ ...base, cleanupRoot: root, exemptRoots: [fixture] }, prepareCleanup(root, ["job"]));
  const sibling = root + "-backup";
  fs.writeFileSync(sibling, "keep sibling");
  const result = confined(command, rm, ["-rf", "--", path.join(root, "job"), path.join(fixture, "sentinel"), sibling, root]);
  expect(result.status).not.toBe(0);
  expect(fs.readFileSync(sibling, "utf8")).toBe("keep sibling");
  expect(fs.readFileSync(path.join(fixture, "sentinel"), "utf8")).toBe("keep");
  expect(fs.existsSync(root)).toBe(true);
});

test("kernel stops an ancestor symlink swapped after target validation", () => {
  const command = deletion({ ...base, cleanupRoot: root }, prepareCleanup(root, ["job"]));
  fs.renameSync(path.join(root, "job"), path.join(fixture, "moved"));
  fs.symlinkSync(path.join(fixture, "moved"), path.join(root, "job"));
  const result = confined(command, rm, ["-f", "--", path.join(root, "job/output")]);
  expect(result.status).not.toBe(0);
  expect(fs.readFileSync(path.join(fixture, "moved/output"), "utf8")).toBe("temporary");
});

test("the worker does not follow an ancestor symlink swapped after approval", () => {
  const plan = prepareCleanup(root, ["job"]);
  fs.renameSync(path.join(root, "job"), path.join(fixture, "moved"));
  fs.symlinkSync(path.join(fixture, "moved"), path.join(root, "job"));
  const result = worker(plan, { ...base, cleanupRoot: root, exemptRoots: [fixture] });
  expect(result.status).toBe(1);
  expect(fs.readFileSync(path.join(fixture, "moved/output"), "utf8")).toBe("temporary");
  expect(fs.lstatSync(path.join(root, "job")).isSymbolicLink()).toBe(true);
});

test("the deletion command cannot truncate or create files", () => {
  const command = deletion({ ...base, cleanupRoot: root }, prepareCleanup(root, ["job"]));
  const result = confined(command, sh, ["-c", 'printf changed > "$1"; printf changed > "$2"',
    "test", path.join(root, "job/output"), path.join(root, "job/new")]);
  expect(result.status).not.toBe(0);
  expect(fs.readFileSync(path.join(root, "job/output"), "utf8")).toBe("temporary");
  expect(fs.existsSync(path.join(root, "job/new"))).toBe(false);
});
