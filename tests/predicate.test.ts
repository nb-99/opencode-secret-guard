import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { findRepoRoot, gitignoreRules, ignoreCache } from "../src/gitignore.ts";
import { checkToolCall } from "../src/guard.ts";
import { configPath, loadConfig, validateConfig } from "../src/policy.ts";
import type { GuardConfig } from "../src/policy.ts";
import { classifyPath, classifyPaths } from "../src/predicate.ts";
import { setupV2 } from "../src/v2.ts";
import * as lookup from "../src/lookup.ts";
import { host as fakeHost, NO_SANDBOX, stubHostSandbox, withoutVersion9Keys } from "./support.ts";

const policyPath = process.env.OPENCODE_SECRET_GUARD_CONFIG;
if (!policyPath) {
  throw new Error("OPENCODE_SECRET_GUARD_CONFIG must point at the generated config JSON");
}
// Loaded through the validator rather than JSON.parse, so the real policy is
// checked against the schema on every run.
const baseConfig = loadConfig(policyPath);

let repo: string;
let config: GuardConfig;
let restoreModes: () => void;
let setMode: (mode: lookup.LookupMode) => void;
const host = stubHostSandbox();

/** Writes a file, creating parents. */
function put(relative: string, contents = "x\n"): string {
  const target = path.join(repo, relative);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, contents);
  return target;
}

beforeAll(() => {
  // These tests describe the legacy sensitive-path policy. Other lookup modes
  // have explicit coverage rather than depending on the CI host's filesystem.
  const modes = spyOn(lookup, "readDirectoryModes").mockImplementation((target) =>
    Array(target.split(path.sep).filter(Boolean).length + 1).fill("sensitive"));
  const batchModes = spyOn(lookup, "readDirectoryModesBatch").mockImplementation((targets) => targets.map(lookup.readDirectoryModes));
  restoreModes = () => { batchModes.mockRestore(); modes.mockRestore(); };
  setMode = (mode) => modes.mockImplementation((target) =>
    Array(target.split(path.sep).filter(Boolean).length + 1).fill(mode));
  repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-")));

  put(".env", "TOKEN=live\n");
  put(".env.example", "TOKEN=\n");
  put(".env.local", "TOKEN=live\n");
  put("README.md", "# readme\n");
  put("id_rsa", "PRIVATE\n");
  put("id_rsa.pub", "PUBLIC\n");
  put("server.pem", "CERT\n");
  put("secrets/token", "s\n");
  put("secrets/chart/Chart.yaml", "apiVersion: v2\nname: guarded\nversion: 0.1.0\n");
  put("secrets/chart/templates/secret.yaml", "s\n");
  put("Chart.yaml", "apiVersion: v2\nname: test\nversion: 0.1.0\n");
  put("templates/postgresql/secret.yaml", "kind: Secret\n");
  put("templates/secret.yml", "kind: Secret\n");
  put("templates/secret.json", "s\n");
  put("other/secret.yaml", "s\n");
  put("templates/ignored/secret.yaml", "s\n");
  put("charts/inner/Chart.yaml", "apiVersion: v2\nname: inner\nversion: 0.1.0\n");
  put("charts/inner/templates/secret.yaml", "kind: Secret\n");
  put("config/credentials", "c\n");
  put("infra/terraform.tfstate", "{}\n");
  put("infra/prod.tfvars", "x = 1\n");
  put("node_modules/pkg/index.js", "module.exports = 1\n");
  put("node_modules/pkg/.env", "TOKEN=live\n");
  put(".opencode/.gitignore", "*\n");
  put(".opencode/node_modules/pkg/index.js", "module.exports = 1\n");
  put(".opencode/node_modules/pkg/.env", "TOKEN=live\n");
  put(".opencode/private.md", "private\n");
  put("dist/app.js", "console.log(1)\n");
  put("build/out.txt", "artifact\n");
  put("coverage.out", "coverage\n");
  put("junit.xml", "<testsuites/>\n");
  put("private-notes/note.md", "personal\n");
  put("private-notes/nested/deep.md", "personal\n");
  put("private-notes/nested/node_modules/pkg/index.js", "module.exports = 1\n");
  put("mixed-ignored/private.md", "personal\n");
  put("mixed-ignored/tracked.md", "tracked\n");
  put("local.conf", "local\n");
  put("docs/secret-rotation.md", "# rotation\n");
  put("lib/secrets.nix", "{}\n");
  put(".gitignore", "local.conf\nbuild/\nprivate-notes/\nmixed-ignored/\nnode_modules/\ndist/\ncoverage.out\njunit.xml\n.env\n.env.local\ntemplates/ignored/\n");

  fs.symlinkSync(path.join(repo, ".env"), path.join(repo, "link-to-env"));
  fs.mkdirSync(path.join(repo, "templates", "linked"));
  fs.symlinkSync(path.join(repo, ".env"), path.join(repo, "templates", "linked", "secret.yaml"));
  fs.symlinkSync(path.join(repo, "local.conf"), path.join(repo, "tracked-link-to-local"));

  spawnSync("git", ["init", "-q", repo], { encoding: "utf8" });
  spawnSync("git", ["-C", repo, "add", "-A"], { encoding: "utf8" });
  spawnSync("git", ["-C", repo, "add", "-f", "mixed-ignored/tracked.md"], { encoding: "utf8" });
  fs.symlinkSync(path.join(repo, ".gitignore"), path.join(repo, ".ignored-link"));
  fs.writeFileSync(path.join(repo, ".git/info/exclude"), ".ignored-link\n");

  // Mirrors production: the exempt memory root is nested inside the denied
  // vault root, so the two rules must be evaluated in the right order.
  config = {
    ...baseConfig,
    exemptRoots: [path.join(repo, "vault/memory")],
    denyRoots: [path.join(repo, "vault")],
  };
  put("vault/memory/index.md", "# index\n");
  put("vault/memory/.env", "not-really-a-secret\n");
  put("vault/private/journal.md", "n\n");
});

afterAll(() => {
  restoreModes();
  fs.rmSync(repo, { recursive: true, force: true });
});

const verdict = (relative: string) => classifyPath(path.join(repo, relative), config);

test.each(["insensitive", "unknown"] as const)("%s lookup does not reuse sensitive-only naming grants", (mode) => {
  setMode(mode);
  try {
    for (const relative of [".env.example", "node_modules/pkg/index.js", "dist/app.js", "templates/postgresql/secret.yaml"]) {
      expect(verdict(relative)).toBe("deny");
    }
  } finally {
    setMode("sensitive");
  }
});

test("a worktree artifact is relative to its root and never overrides secret rules", () => {
  const scoped = { ...config, artifactAllowlist: ["private-notes/nested"] };
  const report = path.join(repo, "private-notes/nested/deep.md");
  const privateFile = put("private-notes/nested/.env");
  const sibling = put("private-notes/other/private-notes/nested/report.txt");
  expect(classifyPath(report, scoped, "write")).toBe("allow");
  expect(classifyPath(privateFile, scoped)).toBe("deny");
  expect(classifyPath(sibling, scoped)).toBe("deny");
  expect(classifyPaths([report, privateFile, sibling], scoped).get(report)).toBe("allow");
});

test("only a named regular source tracked by the worktree is readable under secrets", () => {
  const file = put("lib/secrets/client.go");
  const local = put("lib/secrets/local.go");
  const key = put("lib/secrets/client.key");
  expect(spawnSync(config.tools.git, ["-C", repo, "add", "lib/secrets/client.go", "lib/secrets/client.key"]).status).toBe(0);
  const scoped = { ...config, trackedSourceFiles: ["lib/secrets/client.go", "lib/secrets/local.go", "lib/secrets/client.key"] };
  expect(classifyPath(file, scoped)).toBe("allow");
  expect(classifyPath(file, scoped, "write")).toBe("deny");
  expect(classifyPath(local, scoped)).toBe("deny");
  expect(classifyPath(key, scoped)).toBe("deny");
  expect(classifyPath(file, config)).toBe("deny");
});

test("tracked-source reads exclude ignored, linked and unmerged entries", () => {
  const names = ["lib/secrets/ignored.go", "lib/secrets/linked.go", "lib/secrets/conflict.go"];
  const [ignored, linked, conflict] = names.map((name) => put(name));
  const git = (args: string[], input?: string) => {
    const result = spawnSync(config.tools.git, ["-C", repo, ...args], { input, encoding: "utf8" });
    expect(result.status).toBe(0);
    return result.stdout.trim();
  };
  git(["add", ...names]);
  put("lib/secrets/.gitignore", "ignored.go\n");
  fs.unlinkSync(linked);
  fs.symlinkSync("local-source.go", linked);
  put("lib/secrets/local-source.go");
  const blob = git(["rev-parse", `:${names[2]}`]);
  git(["update-index", "--index-info"], `0 ${"0".repeat(blob.length)}\t${names[2]}\n100644 ${blob} 2\t${names[2]}\n`);
  const scoped = { ...config, trackedSourceFiles: names };
  try {
    for (const file of [ignored, linked, conflict]) expect(classifyPath(file, scoped)).toBe("deny");
    expect(gitignoreRules(config.tools.git, repo, [], 0, names).trackedSources).toEqual([]);
  } finally {
    git(["add", names[2]]);
  }
});

describe("configuration loading", () => {
  /** Writes a candidate policy and returns its path. */
  const policy = (name: string, value: unknown): string => {
    const target = path.join(repo, "policies", name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, typeof value === "string" ? value : JSON.stringify(value));
    return target;
  };
  const valid = (): Record<string, unknown> => ({
    ...baseConfig,
    denyRoots: [],
    exemptRoots: [],
  });

  test("the generated policy validates", () => {
    expect(baseConfig.configVersion).toBe(12);
    expect(baseConfig.secretPatterns.length).toBeGreaterThan(0);
  });

  test("the policy names the git the guard spawns, and it exists", () => {
    // The whole point of tools.git is not resolving through PATH; a policy
    // whose git is missing would make every profile generation fail closed.
    expect(path.isAbsolute(baseConfig.tools.git)).toBe(true);
    expect(fs.existsSync(baseConfig.tools.git)).toBe(true);
  });

  test("a missing policy names the path it looked at", () => {
    const absent = path.join(repo, "policies", "absent.json");
    expect(() => loadConfig(absent)).toThrow(absent);
  });

  test("malformed JSON is rejected", () => {
    expect(() => loadConfig(policy("bad.json", "{"))).toThrow(/invalid JSON/);
  });

  test.each([
    ["a newer configVersion", { configVersion: 13 }, /unsupported configVersion 13/],
    ["an unpinned tool", { relaxationGroups: { watch: { binaries: [], allowPaths: [], trustedExecutables: ["/tmp/watch"] } } }, /canonical Nix store/],
    ["an old policy with a read-only group", { configVersion: 10, relaxationGroups: { watch: { binaries: [], allowPaths: [], readOnly: true } } }, /configVersion 11/],
    ["a parent artifact", { artifactAllowlist: ["work/../output"] }, /repository-relative/],
    ["an absolute source", { trackedSourceFiles: ["/other/secrets/module.go"] }, /repository-relative/],
    ["a relative scan exclusion", { scanExcludedRoots: ["go/pkg/mod"] }, /absolute path/],
    [
      "a relative socket",
      { relaxationGroups: { oci: { binaries: ["docker"], allowPaths: [], allowSockets: ["run/docker.sock"] } } },
      /"relaxationGroups.oci.allowSockets" entry must be an absolute path/,
    ],
    ["an unknown permissionReview mode", { permissionReview: { mode: "on" } }, /"permissionReview.mode" must be one of/],
    ["a null permissionReview mode", { permissionReview: { mode: null } }, /"permissionReview.mode" must be one of/],
    ["an unknown permissionReview key", { permissionReview: { mode: "auto", model: "x" } }, /unknown keys: model/],
    ["a non-object permissionReview", { permissionReview: "auto" }, /"permissionReview" must be an object/],
    ["removed logPayloads key", { permissionReview: { mode: "off", logPayloads: true } }, /"permissionReview" has keys removed in configVersion 12: logPayloads/],
    ["removed confidenceThreshold key", { permissionReview: { mode: "off", confidenceThreshold: 0.9 } }, /"permissionReview" has keys removed in configVersion 12: confidenceThreshold/],
    ["active mode without backend", { permissionReview: { mode: "auto" } }, /"permissionReview.backend" is required when mode is not "off"/],
    ["a missing configVersion", { configVersion: undefined }, /unsupported configVersion/],
    ["a non-string list entry", { artifactAllowlist: ["dist", 7] }, /must be an array of strings/],
    ["a negative cacheTtlMs", { cacheTtlMs: -1 }, /"cacheTtlMs"/],
    ["a non-numeric cacheTtlMs", { cacheTtlMs: "2000" }, /"cacheTtlMs"/],
    ["a relative deny root", { denyRoots: ["relative/secrets"] }, /absolute path/],
    ["a relative write-protected root", { writeProtectedRoots: ["Applications/OpenCode.app"] }, /absolute path/],
    [
      "a write-protected root in a policy older than version 4",
      { configVersion: 3, permissionReview: undefined, writeProtectedRoots: ["/Applications/OpenCode.app"] },
      /"writeProtectedRoots" requires configVersion 4/,
    ],
    [
      "a scan exclusion in a policy older than version 9",
      { configVersion: 8, scanExcludedRoots: ["/var/cache"] },
      /"scanExcludedRoots" requires configVersion 9/,
    ],
    [
      "allowSockets in a policy older than version 9",
      { configVersion: 8, relaxationGroups: { oci: { binaries: ["docker"], allowPaths: [], allowSockets: ["/run/docker.sock"] } } },
      /"relaxationGroups.oci.allowSockets" requires configVersion 9/,
    ],
    ["a non-object relaxationGroups", { relaxationGroups: [] }, /must be an object/],
    ["a relative tools.git", { tools: { git: "git" } }, /"tools.git" must be an absolute path/],
    ["a non-object tools", { tools: "git" }, /"tools" must be an object/],
    [
      "an environment name carrying a newline",
      { secretEnvironment: ["TOKEN\nEXTRA"] },
      /invalid variable name/,
    ],
    ["an environment name with a shell metacharacter", { secretEnvironment: ["A-B"] }, /invalid variable name/],
    ["an unknown mode", { mode: "files" }, /"mode" must be one of/],
    ["an uncompilable environment pattern", { secretEnvironmentPatterns: ["("] }, /invalid regular expression/],
  ])("%s is rejected", (name, patch, expected) => {
    const older = typeof patch.configVersion === "number" && patch.configVersion < 9;
    expect(() => loadConfig(policy(`${name}.json`, { ...(older ? withoutVersion9Keys(valid()) : valid()), ...patch }))).toThrow(expected);
  });

  test("a version-2 policy loads with the fixed git and no environment patterns", () => {
    const { tools, secretEnvironmentPatterns, writeProtectedRoots, permissionReview, ...rest } = withoutVersion9Keys(valid());
    const loaded = loadConfig(policy("v2.json", { ...rest, configVersion: 2 }));
    expect(loaded.tools.git).toBe("/usr/bin/git");
    expect(loaded.secretEnvironmentPatterns).toEqual([]);
    expect(loaded.writeProtectedRoots).toEqual([]);
    expect(loaded.permissionReview).toEqual({ mode: "off" });
    expect(loaded.configVersion).toBe(12);
    expect(loaded.scanExcludedRoots).toContain(path.join(os.homedir(), "go/pkg/mod"));
  });

  test("scan exclusions and sockets expand a leading ~", () => {
    const loaded = validateConfig({
      ...valid(),
      scanExcludedRoots: ["~/.npm", "/var/cache"],
      relaxationGroups: { oci: { binaries: ["docker"], allowPaths: [], allowSockets: ["$DOCKER_SOCK", "~/.docker/run", "/run/docker.sock"] } },
    }, "test", "/home/example");
    expect(loaded.scanExcludedRoots).toEqual(["/home/example/.npm", "/var/cache"]);
    expect(loaded.relaxationGroups.oci!.allowSockets).toEqual(["$DOCKER_SOCK", "~/.docker/run", "/run/docker.sock"]);
  });

  test("permissionReview needs configVersion 5 and defaults to off", () => {
    expect(loadConfig(policy("review-off.json", { ...valid(), permissionReview: undefined })).permissionReview)
      .toEqual({ mode: "off" });
    expect(loadConfig(policy("review-empty.json", { ...valid(), permissionReview: {} })).permissionReview)
      .toEqual({ mode: "off" });
    expect(
      loadConfig(
        policy("review-auto.json", {
          ...valid(),
          permissionReview: { mode: "auto", backend: "opencode", opencode: { model: "github-copilot/gpt-6-luna#low" } },
        }),
      ).permissionReview,
    ).toEqual({
      mode: "auto",
      backend: "opencode",
      opencode: { model: "github-copilot/gpt-6-luna#low", deadlineMs: 10_000, maxRequestBytes: null },
    });
    expect(() =>
      loadConfig(
        policy("review-v4.json", {
          ...valid(),
          configVersion: 4,
          permissionReview: { mode: "auto", backend: "opencode", opencode: { model: "github-copilot/gpt-6-luna#low" } },
        }),
      ),
    ).toThrow(/requires configVersion 5/);
  });

  test("an uncompilable secret pattern is rejected", () => {
    // matchesAny treats an invalid pattern as "no match", so an unchecked typo
    // would silently stop denying rather than fail.
    expect(() =>
      loadConfig(policy("regex.json", { ...valid(), secretPatterns: ["/\\.env$", "([a-z"] })),
    ).toThrow(/invalid regular expression/);
  });

  test("an absolute allowPaths entry is rejected", () => {
    // path.join would fold it under $HOME and grant nothing.
    const relaxationGroups = { kube: { binaries: ["kubectl"], allowPaths: ["/etc/kube"] } };
    expect(() => loadConfig(policy("allow.json", { ...valid(), relaxationGroups }))).toThrow(
      /relative to \$HOME/,
    );
  });

  test("roots expand ~ against the given home", () => {
    const source = policy("home.json", {
      ...valid(),
      denyRoots: ["~/.config/secrets"],
      exemptRoots: ["~/.config/secrets/public"],
      writeProtectedRoots: ["~/Applications/OpenCode.app"],
    });
    const loaded = loadConfig(source, "/fixture/home");
    expect(loaded.denyRoots).toEqual(["/fixture/home/.config/secrets"]);
    expect(loaded.exemptRoots).toEqual(["/fixture/home/.config/secrets/public"]);
    expect(loaded.writeProtectedRoots).toEqual(["/fixture/home/Applications/OpenCode.app"]);
  });

  test("an exempt root above a deny root or a group's allowPaths is rejected", () => {
    // The exempt allow is the last rule and covers renames, so it would reopen
    // moving the credential directory out from under its pattern.
    expect(() =>
      loadConfig(policy("exempt-deny.json", { ...valid(), denyRoots: ["~/vault/private"], exemptRoots: ["~"] }), "/fixture/home"),
    ).toThrow(/contains the guarded path \/fixture\/home\/vault\/private/);
    expect(() =>
      loadConfig(policy("exempt-group.json", { ...valid(), exemptRoots: ["~/.config"] }), "/fixture/home"),
    ).toThrow(/contains the guarded path/);
  });

  test("the default path follows XDG_CONFIG_HOME, and the override wins", () => {
    const previousBase = process.env.XDG_CONFIG_HOME;
    const previousOverride = process.env.OPENCODE_SECRET_GUARD_CONFIG;
    try {
      delete process.env.OPENCODE_SECRET_GUARD_CONFIG;
      process.env.XDG_CONFIG_HOME = "/fixture/config";
      expect(configPath()).toBe("/fixture/config/opencode/secret-guard.json");
      process.env.OPENCODE_SECRET_GUARD_CONFIG = "/fixture/override.json";
      expect(configPath()).toBe("/fixture/override.json");
    } finally {
      if (previousBase === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = previousBase;
      if (previousOverride === undefined) delete process.env.OPENCODE_SECRET_GUARD_CONFIG;
      else process.env.OPENCODE_SECRET_GUARD_CONFIG = previousOverride;
    }
  });

  test("the policy at the default path is readable by the guard itself", () => {
    // It sits beside opencode's config and its name contains "secret", which
    // the generic secret-container patterns must not catch — otherwise the
    // guard would deny the agent every look at its own policy.
    expect(classifyPath("/fixture/home/.config/opencode/secret-guard.json", config)).toBe("allow");
  });

  test("an omitted mode keeps the strong boundary", () => {
    // A policy predating the field must not silently weaken.
    const { mode, ...rest } = valid();
    expect(loadConfig(policy("nomode.json", rest)).mode).toBe("shell+files");
  });

  test("files-only is accepted when asked for explicitly", () => {
    const loaded = loadConfig(policy("filesonly.json", { ...valid(), mode: "files-only" }));
    expect(loaded.mode).toBe("files-only");
  });
});

describe("guard modes", () => {
  test('files-only announces the reduced boundary and skips the shell check', async () => {
    const written: string[] = [];
    const original = process.stderr.write.bind(process.stderr);
    (process.stderr as any).write = (chunk: any) => {
      written.push(String(chunk));
      return true;
    };
    try {
      const fake = fakeHost(repo);
      await setupV2(fake.ctx, { ...config, mode: "files-only" }, path.join(repo, "package", "lib"));
      expect(fake.registered.has("shell.create.before")).toBe(false);
    } finally {
      (process.stderr as any).write = original;
    }

    expect(written.join("")).toMatch(/files-only/);
    expect(written.join("")).toMatch(/shell commands are NOT/);
  });

  test("files-only still guards the file tools", async () => {
    const fake = fakeHost(repo);
    await setupV2(fake.ctx, { ...config, mode: "files-only" }, path.join(repo, "package", "lib"));

    await expect(
      fake.call({ tool: "read", input: { path: path.join(repo, ".env") } }),
    ).rejects.toThrow("blocked");
  });

  test("shell+files refuses to start without a shell sandbox rather than pretending", async () => {
    await expect(
      host.during(NO_SANDBOX, () => setupV2(fakeHost(repo).ctx, config, path.join(repo, "package", "lib"))),
    ).rejects.toThrow(/needs a shell sandbox/);
  });

  test("files-only starts without a shell sandbox", async () => {
    await expect(
      host.during(NO_SANDBOX, () => setupV2(fakeHost(repo).ctx, { ...config, mode: "files-only" }, path.join(repo, "package", "lib"))),
    ).resolves.toBeUndefined();
  });
});

describe("secret patterns", () => {
  test.each([
    ".env",
    ".env.local",
    "id_rsa",
    "server.pem",
    "secrets/token",
    "config/credentials",
    "infra/terraform.tfstate",
    "infra/prod.tfvars",
    "node_modules/pkg/.env",
    ".opencode/node_modules/pkg/.env",
  ])("denies %s", (relative) => {
    expect(verdict(relative)).toBe("deny");
  });
});

describe("Helm secret templates", () => {
  test.each(["templates/postgresql/secret.yaml", "templates/secret.yml", "charts/inner/templates/secret.yaml"])("allows reads and edits of tracked %s", (relative) => {
    const target = path.join(repo, relative);
    expect(classifyPath(target, config)).toBe("allow");
    expect(classifyPath(target, config, "write")).toBe("allow");
  });

  test.each(["templates/secret.json", "other/secret.yaml", "templates/ignored/secret.yaml", "secrets/chart/templates/secret.yaml"])("keeps %s denied", (relative) => {
    expect(verdict(relative)).toBe("deny");
  });

  test("does not allow an untracked template or a symlink to a credential", () => {
    put("templates/local/secret.yaml", "local\n");
    expect(verdict("templates/local/secret.yaml")).toBe("deny");
    expect(verdict("templates/linked/secret.yaml")).toBe("deny");
  });

  test("deny roots still take precedence", () => {
    const restricted = { ...config, denyRoots: [path.join(repo, "templates")] };
    expect(classifyPath(path.join(repo, "templates/secret.yml"), restricted, "write")).toBe("deny");
  });

  test("a custom secret pattern still denies a tracked template", () => {
    const restricted = { ...config, secretPatterns: [...config.secretPatterns, "/templates/postgresql/"] };
    expect(classifyPath(path.join(repo, "templates/postgresql/secret.yaml"), restricted, "write")).toBe("deny");
  });
});

describe("false positives the narrowed patterns must avoid", () => {
  test.each([
    "README.md",
    "id_rsa.pub",
    "docs/secret-rotation.md",
    "lib/secrets.nix",
    "node_modules/pkg/index.js",
    ".opencode/.gitignore",
    ".opencode/node_modules/pkg/index.js",
    "dist/app.js",
  ])("allows %s", (relative) => {
    expect(verdict(relative)).toBe("allow");
  });
});

describe("exceptions", () => {
  test("allows .env.example even though .env.* is denied", () => {
    expect(verdict(".env.example")).toBe("allow");
  });

  test.each([
    "/nix/store/00000000000000000000000000000000-source/root.key",
    "/nix/store/00000000000000000000000000000000-source/test/server.pem",
    "/nix/store/00000000000000000000000000000000-source/fixtures/.env",
  ])("allows %s, since store paths are public regardless of the profile", (target) => {
    expect(classifyPath(target, config)).toBe("allow");
  });

  // Homebrew's OpenSSL, and the Node built on it, load their root certificates
  // from this file, so denying it breaks every HTTPS request they make.
  const homebrewCaBundle = "/opt/homebrew/etc/ca-certificates/cert.pem";

  test.skipIf(!fs.existsSync(homebrewCaBundle))("allows reading Homebrew's CA bundle", () => {
    expect(classifyPath(homebrewCaBundle, config)).toBe("allow");
  });

  test.each([homebrewCaBundle, "/private/etc/ssl/cert.pem"])("reads only the existing %s bundle on insensitive lookup", (bundle) => {
    setMode("insensitive");
    try {
      const directory = path.dirname(bundle);
      const link = path.join(repo, `${path.basename(directory)}-bundle.pem`);
      fs.symlinkSync(bundle, link);
      const expected = fs.lstatSync(bundle, { throwIfNoEntry: false })?.isFile() ? "allow" : "deny";
      expect(classifyPath(bundle, config)).toBe(expected);
      expect(classifyPath(link, config)).toBe(expected);
      expect(classifyPaths([bundle, link], config)).toEqual(new Map([[bundle, expected], [link, expected]]));

      expect(classifyPath(link, config, "write")).toBe("deny");
      const withoutBundle = config.secretExceptions.filter((pattern) => pattern !== `^${directory}/cert\\.pem$`);
      expect(classifyPath(link, { ...config, secretExceptions: withoutBundle })).toBe("deny");
      expect(classifyPath(link, { ...config, denyRoots: [directory] })).toBe("deny");
      expect(classifyPath(put(`${path.basename(directory)}/cert.pem`), config)).toBe("deny");

      setMode("unknown");
      expect(classifyPath(bundle, config)).toBe("deny");
    } finally {
      setMode("sensitive");
    }
  });

  test("denies writes to Homebrew's CA bundle and to new files beside it", () => {
    expect(classifyPath(homebrewCaBundle, config, "write")).toBe("deny");
    expect(classifyPath("/opt/homebrew/etc/ca-certificates/planted.crt", config, "write")).toBe("deny");
  });
});

describe("gitignore layer", () => {
  test("denies an ignored file", () => {
    expect(verdict("local.conf")).toBe("deny");
  });

  test("denies a file inside an ignored directory", () => {
    expect(verdict("private-notes/note.md")).toBe("deny");
  });

  test("allows an ignored artefact directory on the allowlist", () => {
    expect(verdict("node_modules/pkg/index.js")).toBe("allow");
    expect(verdict("build/out.txt")).toBe("allow");
  });

  test("allows ignored test report files used as read-write outputs", () => {
    expect(verdict("coverage.out")).toBe("allow");
    expect(verdict("junit.xml")).toBe("allow");
  });

  test("allows metadata and artefacts nested below an ignored parent", () => {
    expect(verdict(".opencode/.gitignore")).toBe("allow");
    expect(verdict(".opencode/node_modules/pkg/index.js")).toBe("allow");
  });

  test("still denies ordinary content below the ignored parent", () => {
    expect(verdict(".opencode/private.md")).toBe("deny");
  });

  test("still denies a secret inside an allowlisted artefact directory", () => {
    expect(verdict("node_modules/pkg/.env")).toBe("deny");
    expect(verdict(".opencode/node_modules/pkg/.env")).toBe("deny");
  });

  test("keeps ignored directories listable at every depth", () => {
    expect(verdict("private-notes")).toBe("allow");
    expect(verdict("private-notes/nested")).toBe("allow");
  });

  test("listable directories do not make their contents readable", () => {
    expect(verdict("private-notes/nested/deep.md")).toBe("deny");
  });
});

describe("roots", () => {
  test("an exempt root overrides every deny above it", () => {
    expect(verdict("vault/memory/index.md")).toBe("allow");
    expect(verdict("vault/memory/.env")).toBe("allow");
  });

  test("a deny root hides everything else under it", () => {
    expect(verdict("vault/private/journal.md")).toBe("deny");
  });

  test("the exempt root is carved out of the enclosing deny root", () => {
    expect(verdict("vault")).toBe("deny");
    expect(verdict("vault/memory")).toBe("allow");
  });
});

describe("path resolution", () => {
  test("follows a symlink to its canonical target", () => {
    expect(verdict("link-to-env")).toBe("deny");
  });

  test("resolves .. before matching", () => {
    expect(verdict("docs/../.env")).toBe("deny");
  });

  test("allows a path with no enclosing repository", () => {
    expect(classifyPath(path.join(os.tmpdir(), "no-repo-here.txt"), config)).toBe("allow");
  });
});

describe("gitignoreRules", () => {
  test("collapses ignored directories and skips the artefact allowlist", () => {
    const rules = gitignoreRules(config.tools.git, repo, config.artifactAllowlist);
    // Compare repo-relative paths: the absolute prefix may itself contain a
    // name such as "build" (nix builds under /nix/var/nix/builds).
    const relative = [...rules.subpaths, ...rules.literals].map((p) => path.relative(repo, p));
    expect(relative).toContain("private-notes");
    expect(relative).toContain("local.conf");
    expect(relative).toContain("mixed-ignored/private.md");
    expect(relative).not.toContain("mixed-ignored/tracked.md");
    expect(relative).not.toContain(".gitignore");
    expect(relative).not.toContain("node_modules");
    expect(relative).not.toContain("dist");
    expect(relative).not.toContain("build");
    expect(relative).not.toContain("coverage.out");
    expect(relative).not.toContain("junit.xml");
  });

  test("collects the directories inside a collapsed ignored tree", () => {
    const rules = gitignoreRules(config.tools.git, repo, config.artifactAllowlist);
    const relative = rules.directories.map((p: string) => path.relative(repo, p));
    expect(relative).toContain("private-notes/nested");
    // Already re-allowed wholesale by the artefact rule, so walking into it
    // would only inflate the profile.
    expect(relative).not.toContain("private-notes/nested/node_modules");
  });

  test("stops collecting directories at the limit", () => {
    const rules = gitignoreRules(config.tools.git, repo, config.artifactAllowlist, 1);
    expect(rules.directories).toHaveLength(1);
    expect(rules.subpaths.length).toBeGreaterThan(0);
  });
});

describe("classifyPaths", () => {
  test.each([128, null])("does not cache a Git failure with status %s as allowed", async (status) => {
    const target = path.join(repo, "private-notes", `git-error-${status}.txt`);
    const git = put(`git-error-${status}.js`, `#!${process.execPath}\n${status === null
      ? 'process.kill(process.pid, "SIGTERM");'
      : `process.exit(${status});`}\n`);
    fs.chmodSync(git, 0o755);
    const broken = { ...config, tools: { git } };

    expect(() => classifyPath(target, broken)).toThrow(/check-ignore failed/);
    expect(classifyPaths([target], broken).get(target)).toBe("deny");
    expect(() => checkToolCall("read", { path: target }, broken, repo)).toThrow();
    expect(ignoreCache.has(target)).toBe(false);
    expect(classifyPath(target, config)).toBe("deny");
  });

  test("refuses a Git executable that cannot be started", () => {
    const git = put("git-noexec", "not executable\n");
    fs.chmodSync(git, 0o644);
    expect(() => gitignoreRules(git, repo, [])).toThrow(/could not run git/);
  });

  test("denies a path it fails to classify, as the before-call check refuses the same call", () => {
    const target = path.join(repo, "never-classified-before.txt");
    const broken = { ...config, tools: { ...config.tools, git: "/nonexistent/git" } };

    expect(() => classifyPath(target, broken)).toThrow();
    expect(classifyPaths([target], broken).get(target)).toBe("deny");
  });

  // The batch path exists purely for speed: one `git check-ignore` per
  // repository instead of one per result. Any divergence from the audited
  // single-path predicate would be a silent hole, so assert equality directly.
  test("agrees with classifyPath for every fixture path", () => {
    const relatives = [
      ".env",
      ".env.example",
      "README.md",
      "local.conf",
      "private-notes/note.md",
      "private-notes/nested",
      "private-notes/nested/deep.md",
      "node_modules/pkg/index.js",
      "node_modules/pkg/.env",
      ".opencode/private.md",
      ".opencode/.gitignore",
      "mixed-ignored/tracked.md",
      "mixed-ignored/private.md",
      "vault/memory/index.md",
      "vault/private/journal.md",
      "docs/secret-rotation.md",
    ];
    const targets = relatives.map((relative) => path.join(repo, relative));

    const batch = classifyPaths(targets, config);

    for (const target of targets) {
      expect(batch.get(target)).toBe(classifyPath(target, config));
    }
  });

  test("classifies paths spread across repositories and outside any repository", () => {
    const outside = path.join(os.tmpdir(), "secret-guard-no-repo.txt");
    const verdicts = classifyPaths([path.join(repo, "local.conf"), outside], config);

    expect(verdicts.get(path.join(repo, "local.conf"))).toBe("deny");
    expect(verdicts.get(outside)).toBe("allow");
  });

  test("returns a verdict for every requested path", () => {
    const targets = [path.join(repo, "README.md"), path.join(repo, "missing.md")];
    expect([...classifyPaths(targets, config).keys()].sort()).toEqual([...targets].sort());
  });
});

describe("findRepoRoot", () => {
  test("finds the root from a nested directory", () => {
    expect(findRepoRoot(path.join(repo, "docs"))).toBe(repo);
  });

  test("finds the root from a file path", () => {
    expect(findRepoRoot(path.join(repo, "docs/secret-rotation.md"))).toBe(repo);
  });

  test("treats a .git file as a root, so worktrees and submodules resolve", () => {
    const worktree = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-wt-")));
    fs.writeFileSync(path.join(worktree, ".git"), `gitdir: ${repo}/.git/worktrees/wt\n`);
    fs.mkdirSync(path.join(worktree, "src"));

    expect(findRepoRoot(path.join(worktree, "src"))).toBe(worktree);

    fs.rmSync(worktree, { recursive: true, force: true });
  });

  test("returns null when there is no enclosing repository", () => {
    const orphan = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-orphan-")));
    // /tmp itself is not a repository, so the walk must reach the root and stop.
    expect(findRepoRoot(orphan)).toBeNull();
    fs.rmSync(orphan, { recursive: true, force: true });
  });
});
