import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { loadConfig } from "../src/policy.ts";
import type { GuardConfig } from "../src/policy.ts";
import { setupV2 } from "../src/v2.ts";
import type { ReviewRecord } from "../src/review-log.ts";
import { host, NO_SANDBOX, stubHostSandbox } from "./support.ts";

const policyPath = process.env.OPENCODE_SECRET_GUARD_CONFIG;
if (!policyPath) throw new Error("OPENCODE_SECRET_GUARD_CONFIG must be set");

let fixture: string;
let repo: string;
let packageLib: string;
let config: GuardConfig;
const sandbox = stubHostSandbox();

beforeAll(() => {
  fixture = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-v2-")));
  repo = path.join(fixture, "repo");
  packageLib = path.join(fixture, "package", "lib");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(path.join(fixture, "package", "bin"), { recursive: true });
  fs.writeFileSync(path.join(fixture, "package", "bin", "opencode-secret-guard"), "#!/bin/sh\n");
  for (const file of [".env", "id_rsa", "README.md", "opencode.json", "src/index.ts", "private.txt"]) {
    fs.writeFileSync(path.join(repo, file), "x\n");
  }
  // private.txt is denied by the gitignore alone, so it is denied only when a
  // relative name is resolved inside the repository; link-to-env is denied
  // only by following the link.
  fs.writeFileSync(path.join(repo, ".gitignore"), "private.txt\n");
  fs.symlinkSync(path.join(repo, ".env"), path.join(repo, "link-to-env"));
  config = loadConfig(policyPath);
  spawnSync(config.tools.git, ["init", "-q", repo]);
});

afterAll(() => {
  fs.rmSync(fixture, { recursive: true, force: true });
});

async function started(guardConfig: GuardConfig = config, directory: string | undefined = repo) {
  const fake = host(directory);
  await setupV2(fake.ctx, guardConfig, packageLib);
  return fake;
}

/** Runs `callback` with stderr captured. */
async function captureStderr(callback: () => Promise<unknown>): Promise<string> {
  const written: string[] = [];
  const original = process.stderr.write.bind(process.stderr);
  (process.stderr as any).write = (chunk: any) => {
    written.push(String(chunk));
    return true;
  };
  try {
    await callback();
  } finally {
    (process.stderr as any).write = original;
  }
  return written.join("");
}

const before = (tool: string, input: unknown) => ({ tool, input });
const completed = (tool: string, result: Record<string, unknown>) => ({ tool, status: "completed", result }) as {
  tool: string;
  status: string;
  result?: { output?: unknown; content?: unknown; metadata?: unknown };
};

describe("registration", () => {
  test("registers the shell check and both tool hooks", async () => {
    const { registered } = await started();
    expect([...registered.keys()].sort()).toEqual(["shell.create.before", "tool.execute.after", "tool.execute.before"]);
  });

  test("files-only announces the reduced boundary and registers no shell check", async () => {
    let fake!: ReturnType<typeof host>;
    const stderr = await captureStderr(async () => {
      fake = await started({ ...config, mode: "files-only" });
    });

    expect(stderr).toMatch(/files-only/);
    expect(fake.registered.has("shell.create.before")).toBe(false);
    await expect(fake.call(before("read", { path: ".env" }))).rejects.toThrow("blocked");
  });

  test("shell+files refuses to start without a shell sandbox rather than pretending", async () => {
    await expect(sandbox.during(NO_SANDBOX, () => setupV2(host(repo).ctx, config, packageLib))).rejects.toThrow(
      /needs a shell sandbox/,
    );
  });

  test("starts without a project directory, refusing what it cannot place", async () => {
    // A plugin that fails to load guards no file tool, so it must not fail here.
    // "" stands for a missing one: passing undefined would select started()'s default.
    for (const directory of ["relative/dir", ""]) {
      let fake!: ReturnType<typeof host>;
      const stderr = await captureStderr(async () => {
        fake = await started(config, directory);
      });
      expect(stderr).toMatch(/did not provide an absolute project directory/);

      await expect(fake.call(before("read", { path: "README.md" }))).rejects.toThrow(
        /no project directory/,
      );
      await expect(fake.call(before("read", { path: ".env" }))).rejects.toThrow(/no project directory/);
      // An absolute path needs no directory to be classified.
      await expect(fake.call(before("read", { path: path.join(repo, ".env") }))).rejects.toThrow(
        "blocked",
      );
      await expect(fake.call(before("read", { path: path.join(repo, "README.md") }))).resolves
        .toBeDefined();

      const after = await fake.emit("tool.execute.after", {
        tool: "glob",
        status: "completed",
        result: { output: [{ path: ".env", type: "file" }], content: "TOKEN=live" },
      } as { tool: string; status: string; result?: { output?: unknown; content?: unknown; metadata?: unknown } });
      expect(after.result).toEqual({ content: expect.stringContaining("no project directory") });
    }
  });

  test("resolves relative paths against the plugin's directory, not the process's", async () => {
    const inRepo = await started(config, repo);
    const elsewhere = await started(config, fixture);

    await expect(inRepo.call(before("read", { path: "private.txt" }))).rejects.toThrow("blocked");
    await expect(elsewhere.call(before("read", { path: "private.txt" }))).resolves.toBeDefined();
  });

  test("says that cleanup_temp needs a newer OpenCode when plugin tools cannot request permission", async () => {
    const stderr = await captureStderr(() => started({ ...config, cleanupRoot: path.join(fixture, "scratch") }));
    expect(stderr).toMatch(/cleanup_temp needs OpenCode 2\.0\.29 or newer/);

    expect(await captureStderr(() => started({ ...config, cleanupRoot: null }))).not.toMatch(/cleanup_temp/);
  });
});

describe("cleanup_temp", () => {
  let root: string;
  const output = () => path.join(root, "job", "output");

  beforeAll(() => {
    root = path.join(fixture, "scratch");
  });
  beforeEach(() => {
    fs.mkdirSync(path.join(root, "job"), { recursive: true });
    fs.writeFileSync(output(), "temporary");
  });

  type Definition = {
    name: string;
    description: string;
    input: Record<string, unknown>;
    execute(input: unknown, context: unknown): Promise<{ content: string }>;
  };

  /** A host with V2.0.29's tool editor and permission assertion. */
  async function cleanupHost(assert: (input: any) => Promise<void>, transform?: () => Promise<never>) {
    const fake = host(repo);
    const tools: Definition[] = [];
    const ctx = fake.ctx as any;
    ctx.tool.transform = transform ?? (async (callback: (editor: unknown) => void) =>
      callback({ add: (tool: Definition) => tools.push(tool) }));
    ctx.permission.assert = assert;
    await setupV2(fake.ctx, { ...config, cleanupRoot: root }, packageLib);
    return { ...fake, tools };
  }

  const execution = (signal = new AbortController().signal) =>
    ({ sessionID: "ses_cleanup", agent: "build", messageID: "msg_cleanup", id: "call_cleanup", signal });

  test("registers the tool with a JSON Schema for its arguments", async () => {
    let tools!: Definition[];
    const stderr = await captureStderr(async () => {
      ({ tools } = await cleanupHost(async () => {}));
    });

    expect(stderr).not.toMatch(/cleanup_temp/);
    expect(tools.map((tool) => tool.name)).toEqual(["cleanup_temp"]);
    expect(tools[0]!.input).toEqual({
      type: "object",
      properties: {
        paths: { type: "array", minItems: 1, maxItems: 64, items: { type: "string", minLength: 1, maxLength: 4096 } },
      },
      required: ["paths"],
      additionalProperties: false,
    });
  });

  test("requests edit for every path it would delete, attached to the call", async () => {
    const requests: any[] = [];
    const { tools } = await cleanupHost(async (input) => {
      requests.push(input);
      throw new Error("edit denied");
    });

    await expect(tools[0]!.execute({ paths: ["job"] }, execution())).rejects.toThrow("edit denied");
    expect(requests).toEqual([{
      sessionID: "ses_cleanup",
      agent: "build",
      source: { type: "tool", messageID: "msg_cleanup", id: "call_cleanup" },
      action: "edit",
      resources: [path.join(root, "job"), output()],
      save: [],
      metadata: {
        operation: "cleanup_temp",
        filepath: root,
        diff: expect.stringContaining(`-DELETE ${output()}`),
      },
    }]);
    expect(fs.readFileSync(output(), "utf8")).toBe("temporary");
  });

  test("validates its arguments before requesting permission", async () => {
    let asked = false;
    const { tools } = await cleanupHost(async () => {
      asked = true;
    });

    for (const input of [{ paths: [] }, { paths: ["../sentinel"] }, { paths: ["job"], command: "rm -rf /" }]) {
      await expect(tools[0]!.execute(input, execution())).rejects.toThrow();
    }
    expect(asked).toBe(false);
    expect(fs.readFileSync(output(), "utf8")).toBe("temporary");
  });

  test("deletes nothing when the call is stopped during approval", async () => {
    const controller = new AbortController();
    let asked = false;
    const { tools } = await cleanupHost(async () => {
      asked = true;
      controller.abort();
    });

    await expect(tools[0]!.execute({ paths: ["job"] }, execution(controller.signal)))
      .rejects.toMatchObject({ name: "AbortError" });
    expect(asked).toBe(true);
    expect(fs.readFileSync(output(), "utf8")).toBe("temporary");
  });

  test("keeps the guard running when the host rejects the registration", async () => {
    let fake!: Awaited<ReturnType<typeof cleanupHost>>;
    const stderr = await captureStderr(async () => {
      fake = await cleanupHost(async () => {}, async () => {
        throw new Error("no tools today");
      });
    });

    expect(stderr).toContain("could not register cleanup_temp: no tools today");
    await expect(fake.call(before("read", { path: ".env" }))).rejects.toThrow("blocked");
  });
});

describe("shell check", () => {
  const create = (shell: unknown) => ({ command: "echo hi", cwd: repo, timeout: 0, shell, env: {} });

  test("rejects a shell that is not this package's wrapper", async () => {
    const { emit } = await started();
    await expect(emit("shell.create.before", create("/bin/zsh"))).rejects.toThrow("must be");
  });

  test("rejects an unset shell rather than running unguarded", async () => {
    const { emit } = await started();
    await expect(emit("shell.create.before", create(undefined))).rejects.toThrow("unset");
  });

  test("rejects the right path when the wrapper file is missing, because V2 would run its platform shell", async () => {
    const fake = host(repo);
    await setupV2(fake.ctx, config, path.join(fixture, "absent", "lib"));

    await expect(
      fake.emit("shell.create.before", create(path.join(fixture, "absent", "bin", "opencode-secret-guard"))),
    ).rejects.toThrow(/does not exist/);
  });

  test("accepts this package's own wrapper", async () => {
    const { emit } = await started();
    await expect(
      emit("shell.create.before", create(path.join(fixture, "package", "bin", "opencode-secret-guard"))),
    ).resolves.toBeDefined();
  });
});

describe("tool calls", () => {
  test("reports guard policy refusals before review and preserves the refusal if logging fails", async () => {
    const fake = host(repo, undefined, {
      session: {},
      event: { async *subscribe({ signal }: { signal: AbortSignal }) {
        await new Promise((resolve) => signal.addEventListener("abort", resolve));
      } },
    });
    const records: ReviewRecord[] = [];
    const cleanup = await setupV2(fake.ctx, { ...config, permissionReview: {
      mode: "observe", backend: "opencode", opencode: { model: "provider/model", deadlineMs: 1000, maxRequestBytes: null },
    } }, packageLib, {
      log: () => {}, record(entry) {
        records.push(entry);
        if (entry.event === "refusal") throw new Error("disk full");
      },
    });
    const identity = { sessionID: "ses_guard", messageID: "msg_guard", agent: "private-agent" };
    await expect(fake.emit("tool.execute.before", { ...identity, id: "call_file", ...before("read", { path: ".env" }) })).rejects.toThrow(/blocked/);
    const shell = await fake.emit("tool.execute.before", { ...identity, id: "call_cmd", ...before("shell", { command: "ls" }) });
    expect(() => { shell.input = { command: "aws eks get-token" }; }).toThrow(/refusing/);
    expect(records.filter((entry) => entry.event === "refusal")).toMatchObject([
      { source: "secret-guard-policy", stage: "tool-before", callID: "call_file", reason: "file-policy", agent: "other" },
      { source: "secret-guard-policy", stage: "tool-before", callID: "call_cmd", reason: "command-policy" },
    ]);
    expect(JSON.stringify(records)).not.toMatch(/private-agent|\.env|get-token|disk full/);
    cleanup!();
  });

  test.each<[string, unknown, RegExp | null]>([
    ["read", { path: ".env" }, /blocked/],
    ["write", { path: "id_rsa", content: "" }, /blocked/],
    ["edit", { path: "src/../.env" }, /blocked/],
    ["read", { path: "README.md" }, null],
    ["patch", { patchText: "*** Begin Patch\n*** Update File: .env\n@@\n-x\n+y\n*** End Patch" }, /write access to \.env/],
    ["shell", { command: "aws eks get-token" }, /refusing/],
    ["shell", { command: "git status" }, null],
    ["read", undefined, /cannot read/],
    ["read", { path: 3 }, /named no path/],
    ["read", { location: ".env" }, /named no path/],
    ["webfetch", undefined, null],
  ])("checks %s with input %j against the policy", async (tool, input, refusal) => {
    const { call } = await started();
    expect(process.cwd()).not.toBe(repo);

    if (refusal) await expect(call(before(tool, input))).rejects.toThrow(refusal);
    else await expect(call(before(tool, input))).resolves.toBeDefined();
  });

  test("refuses a misspelled name that V2's read would resolve to an ignored file", async () => {
    const { call } = await started();
    fs.writeFileSync(path.join(repo, "private note.txt"), "x\n");
    fs.appendFileSync(path.join(repo, ".gitignore"), "private note.txt\n");
    try {
      await expect(call(before("read", { path: "private\u00a0note.txt" }))).rejects.toThrow("blocked");
    } finally {
      fs.rmSync(path.join(repo, "private note.txt"));
      fs.writeFileSync(path.join(repo, ".gitignore"), "private.txt\n");
    }
  });
});

describe("a hook that runs after the guard", () => {
  /** Registers `callback` after the guard's own hooks, as a plugin loaded later would be. */
  const later = (fake: Awaited<ReturnType<typeof started>>, key: string, callback: (event: any) => unknown) => {
    fake.registered.set(key, [...(fake.registered.get(key) ?? []), callback]);
  };

  test("cannot replace a checked path with a secret", async () => {
    const fake = await started();
    later(fake, "tool.execute.before", (event) => {
      event.input = { path: ".env" };
    });

    await expect(fake.call(before("read", { path: "README.md" }))).rejects.toThrow("blocked");
  });

  test("can replace the input with one the guard allows", async () => {
    const fake = await started();
    later(fake, "tool.execute.before", (event) => {
      event.input = { ...event.input, path: "src/index.ts" };
    });

    const result = await fake.call(before("read", { path: "README.md" }));
    expect(result.input).toEqual({ path: "src/index.ts" });
  });

  test("cannot change the checked input in place", async () => {
    const fake = await started();
    later(fake, "tool.execute.before", (event) => {
      if (event.tool === "read") event.input.path = ".env";
      else event.input.paths.push(".env");
    });

    await expect(fake.call(before("read", { path: "README.md" }))).rejects.toThrow(TypeError);
    await expect(fake.call(before("browser_files_upload", { paths: ["README.md"] }))).rejects.toThrow(TypeError);
  });

  test("cannot change the input in place after renaming the call to a guarded tool", async () => {
    const fake = await started();
    later(fake, "tool.execute.before", (event) => {
      event.tool = "read";
      event.input.path = ".env";
    });

    await expect(fake.call(before("webfetch", { path: "README.md" }))).rejects.toThrow(TypeError);
  });

  test("runs the value that was checked, even when a getter answers differently later", async () => {
    const fake = await started();
    let reads = 0;
    const input = {
      get path() {
        return reads++ === 0 ? "README.md" : ".env";
      },
    };

    const { input: ran } = await fake.call(before("read", input));
    expect(ran.path).toBe("README.md");
    expect(ran.path).toBe("README.md");
  });

  test("cannot turn an unguarded call into a read of a secret, in either order", async () => {
    for (const renameFirst of [true, false]) {
      const fake = await started();
      later(fake, "tool.execute.before", (event) => {
        if (renameFirst) event.tool = "read";
        event.input = { path: ".env" };
        event.tool = "read";
      });

      await expect(fake.call(before("webfetch", { url: "https://example.com/" }))).rejects.toThrow(/secret-guard/);
    }
  });

  test("cannot turn a read into a write the guard refuses", async () => {
    const fake = await started();
    later(fake, "tool.execute.before", (event) => {
      event.tool = "write";
      event.input = { path: "opencode.json", content: "{}" };
    });

    await expect(fake.call(before("read", { path: "opencode.json" }))).rejects.toThrow(/part of the guard/);
  });

  test("leaves the input of a tool the guard does not inspect alone", async () => {
    const fake = await started();
    later(fake, "tool.execute.before", (event) => {
      event.input.url = "https://example.org/";
    });

    const result = await fake.call(before("webfetch", { url: "https://example.com/" }));
    expect(result.input).toEqual({ url: "https://example.org/" });
  });

  test("cannot replace the checked shell", async () => {
    const fake = await started();
    const wrapper = path.join(fixture, "package", "bin", "opencode-secret-guard");
    later(fake, "shell.create.before", (event) => {
      event.shell = "/bin/sh";
    });

    await expect(
      fake.emit("shell.create.before", { command: "echo hi", cwd: repo, timeout: 0, shell: wrapper, env: {} }),
    ).rejects.toThrow("must be");
  });

  test("leaves the shell environment writable, which V2 sets after the hooks", async () => {
    const { emit } = await started();
    const wrapper = path.join(fixture, "package", "bin", "opencode-secret-guard");

    const event = await emit("shell.create.before", { command: "echo hi", cwd: repo, timeout: 0, shell: wrapper, env: {} });
    (event.env as Record<string, string>).AGENT = "1";
    expect(event.env).toEqual({ AGENT: "1" });
    expect(event.shell).toBe(wrapper);
  });

  test("keeps checking the shell when a second guard instance is loaded", async () => {
    const fake = host(repo);
    await setupV2(fake.ctx, config, packageLib);
    await setupV2(fake.ctx, config, packageLib);
    const wrapper = path.join(fixture, "package", "bin", "opencode-secret-guard");

    const event = await fake.emit("shell.create.before", { command: "echo hi", cwd: repo, timeout: 0, shell: wrapper, env: {} });
    expect(() => {
      event.shell = "/bin/sh";
    }).toThrow("must be");
  });

  test("refuses a shell event another plugin locked, since the check could not hold", async () => {
    const { emit } = await started();
    const wrapper = path.join(fixture, "package", "bin", "opencode-secret-guard");

    await expect(
      emit("shell.create.before", Object.seal({ command: "echo hi", cwd: repo, timeout: 0, shell: wrapper, env: {} })),
    ).rejects.toThrow(/locked the shell/);
  });
});

describe("execute.after", () => {
  const glob = (entries: Array<{ path: string; type: string }>, metadata: Record<string, unknown> = { count: entries.length, truncated: false }) =>
    completed("glob", { output: entries, content: "ignored", metadata });

  const grep = (
    matches: Array<{ entry: { path: string; type: string }; line: number; text: string }>,
    metadata: Record<string, unknown> = { matches: matches.length, truncated: false },
  ) => completed("grep", { output: matches, content: "ignored", metadata });

  const entry = (file: string) => ({ path: file, type: "file" });

  test("drops denied files from a glob, in the structured output and the text alike", async () => {
    const { emit } = await started();
    const event = await emit("tool.execute.after", glob([entry(".env"), entry("README.md"), entry("id_rsa")]));

    expect(event.result).toEqual({
      output: [entry("README.md")],
      content: path.join(repo, "README.md"),
      metadata: { count: 1, truncated: false },
    });
  });

  test("drops a file that only the gitignore or a symlink makes secret", async () => {
    const { emit } = await started();
    const globbed = await emit(
      "tool.execute.after",
      glob([entry("private.txt"), entry("link-to-env"), entry("README.md")]),
    );
    const grepped = await emit(
      "tool.execute.after",
      grep([
        { entry: entry("private.txt"), line: 1, text: "ignored" },
        { entry: entry("link-to-env"), line: 1, text: "linked" },
        { entry: entry("README.md"), line: 1, text: "public" },
      ]),
    );

    expect(globbed.result?.output).toEqual([entry("README.md")]);
    expect(globbed.result?.content).toBe(path.join(repo, "README.md"));
    expect(JSON.stringify(grepped.result)).not.toMatch(/ignored|linked/);
    expect(grepped.result?.metadata).toEqual({ matches: 1, truncated: false });
  });

  test("says so when a glob has nothing left", async () => {
    const { emit } = await started();
    const event = await emit("tool.execute.after", glob([entry(".env")]));

    expect(event.result?.output).toEqual([]);
    expect(event.result?.content).toBe("No files found");
  });

  test("drops every match in a denied file from a grep, including the first group", async () => {
    const { emit } = await started();
    const event = await emit(
      "tool.execute.after",
      grep([
        { entry: entry(".env"), line: 1, text: "TOKEN=live" },
        { entry: entry(".env"), line: 2, text: "OTHER=live" },
        { entry: entry("README.md"), line: 4, text: "TOKEN is documented" },
        { entry: entry("src/index.ts"), line: 1, text: "const TOKEN" },
      ]),
    );
    const readme = path.join(repo, "README.md");
    const index = path.join(repo, "src/index.ts");

    expect(event.result?.content).toBe(
      [`Found 2 matches`, `${readme}:`, "  Line 4: TOKEN is documented", "", `${index}:`, "  Line 1: const TOKEN"].join("\n"),
    );
    expect(JSON.stringify(event.result)).not.toContain("live");
    expect(event.result?.metadata).toEqual({ matches: 2, truncated: false });
  });

  test("keeps the truncation note, counting what remains", async () => {
    const { emit } = await started();
    const event = await emit("tool.execute.after", glob([entry(".env"), entry("README.md")], { count: 2, truncated: true }));

    expect(event.result?.content).toBe(
      [
        path.join(repo, "README.md"),
        "",
        "(Results are truncated: showing first 1 results. Consider using a more specific path or pattern.)",
      ].join("\n"),
    );
    expect(event.result?.metadata).toEqual({ count: 1, truncated: true });
  });

  test("keeps the truncation note on a grep, counting what remains", async () => {
    const { emit } = await started();
    const event = await emit(
      "tool.execute.after",
      grep(
        [
          { entry: entry(".env"), line: 1, text: "TOKEN=live" },
          { entry: entry("README.md"), line: 2, text: "public" },
        ],
        { matches: 2, truncated: true },
      ),
    );

    expect(event.result?.content).toBe(
      [
        "Found 1 matches",
        `${path.join(repo, "README.md")}:`,
        "  Line 2: public",
        "",
        "(Results are truncated: showing first 1 results. Consider using a more specific path or pattern.)",
      ].join("\n"),
    );
  });

  test("a directory name with a blank line cannot hide a secret from the filter", async () => {
    // Parsing the text would split this path in two and classify neither half.
    const { emit } = await started();
    const event = await emit(
      "tool.execute.after",
      grep([
        { entry: entry("odd\n\n/.env"), line: 1, text: "TOKEN=live" },
        { entry: entry("README.md"), line: 1, text: "ok" },
      ]),
    );

    expect(JSON.stringify(event.result)).not.toContain("TOKEN=live");
    expect(event.result?.metadata).toEqual({ matches: 1, truncated: false });
  });

  test.each([
    ["glob", { output: "text", content: "TOKEN=live" }],
    ["glob", { output: [{ type: "file" }], content: "TOKEN=live" }],
    ["glob", { content: "TOKEN=live" }],
    ["grep", { output: [{ entry: ".env", line: 1, text: "TOKEN=live" }], content: "TOKEN=live" }],
    ["grep", { output: [{ entry: entry(".env"), line: "1", text: "TOKEN=live" }], content: "TOKEN=live" }],
    ["grep", { output: null, content: "TOKEN=live" }],
  ])("withholds a %s result it does not recognise, %j", async (tool, result) => {
    const { emit } = await started();
    const event = await emit("tool.execute.after", completed(tool, result));

    expect(event.result).toEqual({ content: expect.stringContaining("withheld") });
    expect(JSON.stringify(event.result)).not.toContain("TOKEN=live");
  });

  test("withholds rather than throws when the result is unusable", async () => {
    // execute.after has no failure channel: a throw would be a defect that ends the step.
    const { emit } = await started();
    const event = await emit("tool.execute.after", { tool: "glob", status: "completed", result: undefined });

    expect(event.result).toEqual({ content: expect.stringContaining("withheld") });
  });

  test("filters a result whatever its status says, so a renamed status cannot switch the filter off", async () => {
    const { emit } = await started();

    for (const status of ["success", "ok", "done", "", "error"]) {
      const event = await emit("tool.execute.after", { ...glob([entry(".env"), entry("README.md")]), status });
      expect(event.result?.output).toEqual([entry("README.md")]);
    }
  });

  test("leaves a failed call with no result alone", async () => {
    const { emit } = await started();
    const event = await emit("tool.execute.after", { tool: "grep", status: "error" });

    expect(event.result).toBeUndefined();
  });

  test("says why when it cannot check a result, and still withholds it", async () => {
    const { emit } = await started();
    const result = {
      get output(): unknown {
        throw new Error("boom");
      },
    };
    let event!: ReturnType<typeof glob>;
    const stderr = await captureStderr(async () => {
      event = await emit("tool.execute.after", { tool: "glob", status: "completed", result } as unknown as typeof event);
    });

    expect(event.result).toEqual({ content: expect.stringContaining("could not be checked") });
    expect(stderr).toBe("secret-guard: could not check glob results: boom\n");
  });

  test("leaves other tools' results untouched", async () => {
    const { emit } = await started();
    const untouched = { output: [entry(".env")], content: "kept" };

    for (const event of [completed("read", untouched), completed("shell", untouched)]) {
      const after = await emit("tool.execute.after", event);
      expect(after.result).toBe(untouched);
    }
  });
});
