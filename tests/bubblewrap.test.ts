/**
 * The Linux backend's planning: the scan prefilter, the mount layout it
 * expands the access plan into, and the specification the launcher reads.
 * Everything here runs on every host; the kernel cases live in the
 * integration suites.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { buildAccessPlan } from "../src/access-plan.ts";
import type { FileLayout, ScanRequest, ScanResult } from "../src/bubblewrap.ts";
import {
  aliasMounts,
  allowedSockets,
  deletionSpecification,
  fileLayout,
  firstMissing,
  HIDDEN_MARKER,
  hiddenServices,
  LAUNCHER,
  layoutMounts,
  literalSecretPaths,
  PLACEHOLDER_TARGET,
  scan,
  scanLiterals,
  serviceArguments,
  windowsDrives,
  writeSpecification,
} from "../src/bubblewrap.ts";
import { gitignoreRules } from "../src/gitignore.ts";
import type { TamperTargets } from "../src/tamper.ts";
import type { GuardConfig } from "../src/policy.ts";
import { validateConfig } from "../src/policy.ts";

const policyPath = process.env.OPENCODE_SECRET_GUARD_CONFIG;
if (!policyPath) throw new Error("OPENCODE_SECRET_GUARD_CONFIG must be set");
const rawPolicy = JSON.parse(fs.readFileSync(policyPath, "utf8"));

/** The scan as the launcher defines it, with real regexes instead of literals. */
function referenceScan(request: ScanRequest): ScanResult {
  const patterns = request.patterns.map((pattern) => new RegExp(pattern));
  const pruning = request.pruning.map((pattern) => new RegExp(pattern));
  const result: ScanResult = { files: [], directories: [], pruned: [], unreadable: [], insensitive: [], unknown: [] };
  const walk = (directory: string) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const child = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (request.excluded.includes(child)) continue;
        if (pruning.some((pattern) => pattern.test(`${child}/`))) {
          result.pruned.push(child);
          continue;
        }
        if (patterns.some((pattern) => pattern.test(child) || pattern.test(`${child}/`))) result.directories.push(child);
        walk(child);
      } else if (patterns.some((pattern) => pattern.test(child))) {
        result.files.push(child);
      }
    }
  };
  for (const root of request.roots) walk(root);
  return result;
}

function literalHolds(literal: { kind: string; text: string }, candidate: string): boolean {
  if (literal.kind === "starts") return candidate.startsWith(literal.text);
  if (literal.kind === "ends") return candidate.endsWith(literal.text);
  return candidate.includes(literal.text);
}

describe("scan literals", () => {
  test.each([
    ["/\\.env$", [{ kind: "ends", text: "/.env" }], false],
    ["/\\.ssh/", [{ kind: "contains", text: "/.ssh/" }], true],
    ["/secret\\.(json|ya?ml)$", [{ kind: "contains", text: "/secret." }], false],
    ["^/nix/store/", [{ kind: "starts", text: "/nix/store/" }], true],
    ["^/exact$", [{ kind: "starts", text: "/exact" }, { kind: "ends", text: "/exact" }], false],
    ["ab?c", [{ kind: "contains", text: "a" }, { kind: "contains", text: "c" }], true],
    ["ab+c", [{ kind: "contains", text: "ab" }, { kind: "contains", text: "c" }], true],
    ["a{0,2}bc", [{ kind: "contains", text: "bc" }], true],
    ["x\\x41y", [], false],
    ["\\d+\\.pem$", [{ kind: "ends", text: ".pem" }], false],
    ["[]x|y", [], true],
    ["a|b", [], true],
    ["/tokenx+$", [{ kind: "contains", text: "/tokenx" }], false],
    ["^secret{1,3}$", [{ kind: "starts", text: "secret" }], false],
    ["\\bkey", [{ kind: "contains", text: "key" }], false],
    ["key(?=\\.)", [{ kind: "contains", text: "key" }], false],
    ["/demo/(foo(?!/nested))", [{ kind: "contains", text: "/demo/" }], false],
    ["[a$]x", [{ kind: "contains", text: "x" }], true],
  ])("%s", (source, literals, prefixClosed) => {
    expect(scanLiterals(source)).toEqual({ literals: literals as never, prefixClosed });
  });

  test("every path a default pattern matches holds its literals", () => {
    const names = [
      ".env", ".env.local", ".env.example", "key.pem", "a.key", "id_rsa", "id_ed25519", ".netrc", ".npmrc",
      "secrets", ".secrets", "x.secret", "secret.json", "app-secret.yaml", "app_secret-x.toml", "credentials",
      "credentials.json", "kubeconfig", "a.kubeconfig", "talosconfig", "a.talosconfig", "s.tfstate", "s.tfstate.backup", "v.tfvars", ".ssh",
      ".gnupg", ".aws", ".azure", ".kube", ".talos", ".config", "gcloud", ".docker", "config.json", ".terraform.d",
      "credentials.tfrc.json", ".vault-token", "sops", "age", "gh", "hosts.yml", "glab-cli", "fj", "fgj", "hub",
      "Library", "Application Support",
      "github-copilot", ".local", "share", "opencode", "auth.json", "account.json", "plain.txt",
    ];
    const paths = new Set<string>();
    for (const first of names) {
      paths.add(`/r/${first}`);
      for (const second of names) {
        paths.add(`/r/${first}/${second}`);
        for (const third of ["x", "config", "auth.json", "hosts.yml", "age"]) paths.add(`/r/${first}/${second}/${third}`);
      }
    }
    const patterns = [...rawPolicy.secretPatterns, ...rawPolicy.secretExceptions] as string[];
    let checked = 0;
    for (const source of patterns) {
      const regex = new RegExp(source);
      const { literals } = scanLiterals(source);
      for (const candidate of paths) {
        for (const spelling of [candidate, `${candidate}/`]) {
          if (!regex.test(spelling)) continue;
          checked++;
          for (const literal of literals) expect([source, spelling, literalHolds(literal, spelling)]).toEqual([source, spelling, true]);
        }
      }
    }
    expect(checked).toBeGreaterThan(1000);
  });

  test.each([
    ["/token\\141$", "/repo/tokena"],
    ["/token\\061$", "/repo/token1"],
    ["/(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\\10$", "/abcdefghijj"],
    ["/foo\\x[a]b$", "/repo/fooxab"],
    ["/foo\\x|bar$", "/repo/bar"],
    ["/foo\\u|bar$", "/repo/bar"],
    ["foo\\c|bar$", "/repo/bar"],
    ["foo\\p{a|bar$", "/repo/bar"],
    ["foo[]|bar$", "/repo/bar"],
    ["/token\\x/$", "/repo/tokenx/"],
  ])("a path %s matches holds its literals: %s", (source, sample) => {
    expect(new RegExp(source).test(sample)).toBe(true);
    const { literals, prefixClosed } = scanLiterals(source);
    for (const literal of literals) expect([literal, literalHolds(literal, sample)]).toEqual([literal, true]);
    if (prefixClosed) expect(new RegExp(source).test(`${sample}/sub`)).toBe(true);
  });
});

describe("layout", () => {
  let fixture: string;
  let home: string;
  let repo: string;
  let config: GuardConfig;
  let tamper: TamperTargets;
  const previousCache = process.env.XDG_CACHE_HOME;

  const write = (target: string, content = "x\n") => {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
  };
  const git = (...args: string[]) =>
    expect(spawnSync(config.tools.git, ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", ...args]).status).toBe(0);

  beforeAll(() => {
    fixture = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "secret-guard-bubblewrap-")));
    home = path.join(fixture, "home");
    repo = path.join(home, "repo");
    process.env.XDG_CACHE_HOME = path.join(home, ".cache");
    config = validateConfig(
      { ...rawPolicy, denyRoots: ["~/vault"], exemptRoots: ["~/repo/secrets/public"], writeProtectedRoots: [] },
      "test",
      home,
    );
    write(path.join(home, ".ssh/id_ed25519"));
    write(path.join(home, ".kube/config"));
    write(path.join(home, ".cache/pkg/.env"));
    write(path.join(home, "notes/.env"));
    write(path.join(home, "dir.pem/inner.txt"));
    write(path.join(home, "vault/journal.md"));
    write(path.join(home, ".config/opencode/opencode.json"));
    write(path.join(repo, ".gitignore"), "private-notes/\nlocal.conf\nnode_modules/\n");
    write(path.join(repo, ".env"), "harmless\n");
    write(path.join(repo, ".env.example"));
    write(path.join(repo, "Chart.yaml"), "apiVersion: v2\nname: t\nversion: 0.1.0\n");
    write(path.join(repo, "templates/secret.yaml"));
    write(path.join(repo, "src/index.ts"));
    write(path.join(repo, "secrets/token"));
    write(path.join(repo, "secrets/public/readme.md"));
    write(path.join(repo, "private-notes/a.md"));
    write(path.join(repo, "private-notes/node_modules/pkg/index.js"));
    write(path.join(repo, "private-notes/node_modules/pkg/.env"));
    write(path.join(repo, "local.conf"));
    write(path.join(repo, "node_modules/pkg/index.js"));
    write(path.join(repo, "node_modules/pkg/.env"));
    expect(spawnSync(config.tools.git, ["init", "-q", repo]).status).toBe(0);
    git("add", "-A");
    git("commit", "-q", "-m", "fixture");
    write(path.join(repo, ".env"), "MARKER\n");
    tamper = {
      literals: [path.join(home, ".config/opencode/opencode.json"), path.join(home, ".config/opencode/opencode.jsonc"),
        path.join(home, ".config/opencode"), path.join(home, ".config"), home, path.join(repo, ".opencode"), repo],
      ancestorOnly: [home, path.join(home, ".config"), repo],
      subpaths: [path.join(home, ".config/opencode/plugin")],
    };
  });

  afterAll(() => {
    if (previousCache === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = previousCache;
    fs.rmSync(fixture, { recursive: true, force: true });
  });

  function layout(options: {
    group?: string | null;
    cwd?: string;
    drives?: string[];
    scanner?: (request: ScanRequest) => ScanResult;
    tamper?: TamperTargets;
    mountinfo?: string;
    mountMax?: number;
    config?: GuardConfig;
    serviceSockets?: string[];
    temporary?: string[];
  } = {}): FileLayout {
    const group = options.group ?? null;
    const targets = options.tamper ?? tamper;
    const policy = options.config ?? config;
    const gitignore = gitignoreRules(policy.tools.git, repo, policy.artifactAllowlist, 0, policy.trackedSourceFiles);
    const plan = buildAccessPlan({ config: policy, home, group, gitignore, tamper: targets });
    return fileLayout({
      config: policy, home, cwd: options.cwd ?? repo, group, gitignore, tamper: targets, plan,
      temporary: options.temporary ?? [], drives: options.drives ?? [], mountinfo: options.mountinfo ?? "", mountMax: options.mountMax,
      scanner: options.scanner ?? referenceScan, serviceSockets: options.serviceSockets,
    });
  }
  const hiddenPaths = (found: FileLayout) => found.hidden.map((entry) => entry.path);

  test("the audit writer and plain Git hooks share a worktree's ignored state", () => {
    const checkout = path.join(home, "linked");
    git("worktree", "add", "--detach", checkout, "HEAD");
    const audit = path.join(checkout, ".agents/.audit");
    const unrelated = path.join(checkout, "other/.agents/.audit");
    // As in a real checkout, both audit trees have tracked rules beside them.
    write(path.join(checkout, ".agents/rules.md"));
    write(path.join(checkout, "other/.agents/rules.md"));
    git("-C", checkout, "add", ".agents/rules.md", "other/.agents/rules.md");
    write(path.join(checkout, ".gitignore"), ".agents/.audit/\nother/.agents/.audit/\n");
    write(path.join(audit, "report.json"));
    write(path.join(audit, ".env"));
    write(path.join(unrelated, "report.json"));
    const policy = { ...config, artifactAllowlist: [...config.artifactAllowlist, ".agents/.audit"] };
    for (const group of [null, "ssh"]) {
      const gitignore = gitignoreRules(policy.tools.git, checkout, policy.artifactAllowlist, 0);
      const plan = buildAccessPlan({ config: policy, home, group, gitignore, tamper });
      const found = fileLayout({ config: policy, home, cwd: checkout, group, gitignore, tamper, plan,
        temporary: [], drives: [], mountinfo: "", scanner: referenceScan });
      expect(hiddenPaths(found)).not.toContain(audit);
      expect(hiddenPaths(found)).toContain(unrelated);
      expect(found.masks).toContain(path.join(audit, ".env"));
      expect(found.masks).not.toContain(path.join(audit, "report.json"));
    }
  });

  test("a collapsed ignored parent restores the named audit subtree but masks its secrets", () => {
    const parent = path.join(repo, "private-notes");
    const audit = path.join(parent, ".audit");
    write(path.join(audit, "report.json"));
    write(path.join(audit, ".env"));
    write(path.join(audit, "nested-output/report"));
    const found = layout({ config: { ...config, artifactAllowlist: ["private-notes/.audit", "nested-output"] } });
    const mounts = layoutMounts(found, () => "/marker");
    expect(mounts.hidden.find((entry) => entry.path === parent)?.restore).toEqual([audit]);
    expect(found.masks).toContain(path.join(audit, ".env"));
    expect(found.masks).not.toContain(path.join(audit, "report.json"));
  });

  test("an explicit missing artifact keeps its parent writable and ignored siblings covered", () => {
    const parent = path.join(repo, "private-notes");
    const found = layout({ config: { ...config, artifactAllowlist: ["private-notes/new/output"] } });
    expect(hiddenPaths(found)).not.toContain(parent);
    expect(found.masks).toContain(path.join(parent, "a.md"));
    expect(hiddenPaths(found)).toContain(path.join(parent, "node_modules"));
  });

  test("restores only configured tracked sources under a hidden directory, read-only", () => {
    const source = path.join(repo, "lib/secrets/client.go");
    write(source);
    write(path.join(repo, "lib/secrets/local.go"));
    git("add", "lib/secrets/client.go");
    const found = layout({ config: { ...config, trackedSourceFiles: ["lib/secrets/client.go", "lib/secrets/local.go"] } });
    expect(found.hidden.find((entry) => entry.path === path.dirname(source))?.restore).toEqual([source]);
    expect(found.pins).toContainEqual({ kind: "r", path: source });
  });

  test("a read-only CLI login stays pinned and the signing group stays closed", () => {
    const login = path.join(home, ".config/gh/hosts.yml");
    write(login);
    const monitor = { binaries: [], allowPaths: [".config/gh/hosts.yml"], readOnly: true, allowEnvironment: [], allowSockets: [] };
    const found = layout({ group: "monitor", config: { ...config, relaxationGroups: { ...config.relaxationGroups, monitor } } });
    expect(found.masks).not.toContain(login);
    expect(found.pins).toContainEqual({ kind: "r", path: login });
    expect(hiddenPaths(found)).toContain(path.join(home, ".ssh"));
  });

  test("read-only login mounts hold the links and the final file in place", () => {
    const file = path.join(home, "cli/login");
    const link = path.join(home, "cli/current");
    const directory = path.join(home, "login-dir");
    write(file);
    fs.symlinkSync("login", link);
    fs.symlinkSync("cli", directory);
    const monitor = { binaries: [], allowPaths: ["login-dir/current"], readOnly: true, allowEnvironment: [], allowSockets: [] };
    const found = layout({ group: "monitor", config: { ...config, relaxationGroups: { monitor } } });
    for (const target of [file, link, directory]) expect(found.pins).toContainEqual({ kind: "r", path: target });
  });

  test("masks secret files, including a tracked one, and keeps exceptions readable", () => {
    const found = layout();
    expect(found.masks).toContain(path.join(repo, ".env"));
    expect(found.masks).toContain(path.join(home, "notes/.env"));
    expect(found.masks).toContain(path.join(repo, "node_modules/pkg/.env"));
    expect(found.masks).not.toContain(path.join(repo, ".env.example"));
    expect(found.masks).not.toContain(path.join(repo, "templates/secret.yaml"));
    expect(found.masks).not.toContain(path.join(repo, "node_modules/pkg/index.js"));
  });

  test("pins the repository root without making it read-only, even without scan hits", () => {
    const { pins } = layout({ scanner: () => ({
      files: [], directories: [], pruned: [], unreadable: [], insensitive: [], unknown: [],
    }) });
    expect(pins).toContainEqual({ kind: "n", path: repo });
  });

  test("pins each directory between a scan root and a secret", () => {
    const pins = layout().pins;
    expect(pins).toContainEqual({ kind: "n", path: path.join(repo, "node_modules/pkg") });
    expect(pins).toContainEqual({ kind: "n", path: path.join(repo, "node_modules") });
    expect(pins).toContainEqual({ kind: "n", path: path.join(home, "notes") });
    expect(pins.map((entry) => entry.path)).not.toContain(path.join(repo, "src"));
  });

  test("leaves excluded scan roots unscanned", () => {
    expect(layout().masks).not.toContain(path.join(home, ".cache/pkg/.env"));
  });

  test("hides ignored directories, restoring allowlisted descendants with their secrets masked again", () => {
    const found = layout();
    const notes = found.hidden.find((entry) => entry.path === path.join(repo, "private-notes"));
    expect(notes).toEqual({ path: path.join(repo, "private-notes"), reason: "ignored", restore: [path.join(repo, "private-notes/node_modules")] });
    expect(found.masks).toContain(path.join(repo, "private-notes/node_modules/pkg/.env"));
    expect(found.masks).toContain(path.join(repo, "local.conf"));
  });

  test("hides secret directories whole and restores an exempt root inside one", () => {
    const found = layout();
    expect(hiddenPaths(found)).toEqual(expect.arrayContaining([path.join(home, ".ssh"), path.join(home, ".kube"), path.join(repo, "secrets")]));
    expect(found.hidden.find((entry) => entry.path === path.join(repo, "secrets"))!.restore).toEqual([path.join(repo, "secrets/public")]);
    expect(found.hidden.find((entry) => entry.path === path.join(home, "vault"))!.reason).toBe("denied");
  });

  test("shows a group its own directory and nothing else", () => {
    const found = layout({ group: "kube" });
    expect(hiddenPaths(found)).not.toContain(path.join(home, ".kube"));
    expect(hiddenPaths(found)).toContain(path.join(home, ".ssh"));
  });

  test("pins protected entries and a directory whose own name matches a file pattern", () => {
    const pins = Object.fromEntries(layout().pins.map((entry) => [entry.path, entry.kind]));
    expect(pins[path.join(home, ".config/opencode/opencode.json")]).toBe("r");
    expect(pins[path.join(home, ".config/opencode")]).toBe("n");
    expect(pins[path.join(home, "dir.pem")]).toBe("n");
    expect(pins[path.join(home, ".cache/opencode-secret-guard")]).toBeUndefined();
  });

  test("puts placeholders outside the repository and watches inside it", () => {
    const found = layout();
    expect(found.placeholders).toContain(path.join(home, ".config/opencode/opencode.jsonc"));
    expect(found.placeholders).toContain(path.join(home, ".config/opencode/plugin"));
    expect(found.placeholders).toContain(path.join(home, ".npmrc"));
    expect(found.watches).toEqual([path.join(repo, ".opencode")]);
    expect(found.placeholders.some((entry) => entry.startsWith(`${repo}/`))).toBe(false);
  });

  test("puts a placeholder on a missing zsh startup file inside the repository", () => {
    const zdotdir = path.join(repo, "zdot");
    fs.mkdirSync(zdotdir);
    const previous = process.env.ZDOTDIR;
    process.env.ZDOTDIR = zdotdir;
    try {
      const startup = path.join(zdotdir, ".zshenv");
      const found = layout({ tamper: { literals: [...tamper.literals, startup], subpaths: tamper.subpaths } });
      expect(found.placeholders).toContain(startup);
      expect(found.watches).not.toContain(startup);
    } finally {
      if (previous === undefined) delete process.env.ZDOTDIR;
      else process.env.ZDOTDIR = previous;
      fs.rmSync(zdotdir, { recursive: true });
    }
  });

  test("keeps fixed credential paths in the home directory missing", () => {
    fs.mkdirSync(path.join(home, ".docker"), { recursive: true });
    try {
      const found = layout();
      expect(found.placeholders).toContain(path.join(home, ".docker/config.json"));
      expect(found.placeholders).toContain(path.join(home, ".vault-token"));
      expect(found.placeholders).not.toContain(path.join(home, "id_rsa"));
      expect(found.placeholders).toContain(path.join(home, ".aws"));
      expect(layout({ group: "aws" }).placeholders).not.toContain(path.join(home, ".aws"));
      expect(found.placeholders).not.toContain(path.join(home, "Library"));
      expect(layout({ group: "ssh" }).placeholders).not.toContain(path.join(home, "Library"));
    } finally {
      fs.rmSync(path.join(home, ".docker"), { recursive: true });
    }
  });

  test("names the fixed paths that literal secret patterns describe", () => {
    expect(literalSecretPaths(
      ["/\\.docker/config\\.json$", "/\\.(aws|azure)/", "/id_rsa$", "/\\.ssh/.*$", "\\.pem$", "/\\.config/(gh|hub)/x$"],
      "/h",
    )).toEqual(["/h/.aws", "/h/.azure", "/h/.config/gh/x", "/h/.config/hub/x", "/h/.docker/config.json"]);
  });

  test("lists parents before children", () => {
    const found = layout();
    const depths = found.pins.map((entry) => entry.path.split("/").length);
    expect(depths).toEqual([...depths].sort((left, right) => left - right));
  });

  test("keeps the directories that lead to a restored file, so it can be replaced by a rename", () => {
    write(path.join(repo, "private-notes/deep/coverage.out"));
    write(path.join(repo, "private-notes/deep/other.md"));
    write(path.join(repo, "private-notes/drafts/x.md"));
    try {
      const found = layout();
      const notes = path.join(repo, "private-notes");
      expect(hiddenPaths(found)).not.toContain(notes);
      expect(hiddenPaths(found)).not.toContain(path.join(notes, "deep"));
      expect(hiddenPaths(found)).toContain(path.join(notes, "drafts"));
      expect(found.masks).toEqual(expect.arrayContaining([path.join(notes, "a.md"), path.join(notes, "deep/other.md")]));
      expect(found.masks).not.toContain(path.join(notes, "deep/coverage.out"));
      expect(found.masks).toContain(path.join(notes, "node_modules/pkg/.env"));
      // Pinned, so that no command can rename them to a name Git does not ignore.
      expect(found.pins).toContainEqual({ kind: "n", path: notes });
      expect(found.pins).toContainEqual({ kind: "n", path: path.join(notes, "deep") });
    } finally {
      fs.rmSync(path.join(repo, "private-notes/deep"), { recursive: true });
      fs.rmSync(path.join(repo, "private-notes/drafts"), { recursive: true });
    }
  });

  test("hides an ignored directory whole when it has more entries than the budget covers one by one", () => {
    const many = path.join(repo, "private-notes/many");
    fs.mkdirSync(many, { recursive: true });
    for (let index = 0; index <= 4096; index++) fs.writeFileSync(path.join(many, `f${index}`), "");
    write(path.join(many, "coverage.out"));
    try {
      const found = layout();
      expect(found.hidden).toContainEqual({ path: many, reason: "ignored", restore: [path.join(many, "coverage.out")] });
      expect(found.masks.filter((entry) => entry.startsWith(`${many}/`))).toEqual([]);
      const policy = { ...config, artifactAllowlist: ["private-notes/many/new", "coverage.out"] };
      const creating = layout({ config: policy });
      expect(hiddenPaths(creating)).not.toContain(many);
      expect(creating.masks).toContain(path.join(many, "f4096"));
      for (let index = 4097; index <= 8192; index++) fs.writeFileSync(path.join(many, `f${index}`), "");
      const capped = layout({ config: policy });
      expect(capped.hidden).toContainEqual({ path: many, reason: "ignored", restore: [path.join(many, "coverage.out")] });
    } finally {
      fs.rmSync(many, { recursive: true });
    }
  });

  test("leaves an ignored directory that covers nothing unpinned, so it can be removed", () => {
    const reports = path.join(repo, "private-notes/reports");
    write(path.join(reports, "junit.xml"));
    write(path.join(repo, "private-notes/coverage.out"));
    try {
      const found = layout();
      expect(found.pins.map((entry) => entry.path)).not.toContain(reports);
      expect(hiddenPaths(found)).not.toContain(reports);
      expect(found.pins).toContainEqual({ kind: "n", path: path.join(repo, "private-notes") });
    } finally {
      fs.rmSync(reports, { recursive: true });
      fs.rmSync(path.join(repo, "private-notes/coverage.out"));
    }
  });

  test("refuses a layout with more mounts than fs.mount-max leaves, naming the largest directory", () => {
    const certs = path.join(repo, "certs");
    for (let index = 0; index < 30; index++) write(path.join(certs, `k${index}.pem`));
    try {
      expect(() => layout({ mountMax: 1010 })).toThrow(
        new RegExp(`needs \\d+ mounts for this command, more than the 5 .*fs.mount-max of 1010 leaves. ${certs} alone needs 30 of them. Ignore it as a whole in .gitignore`),
      );
      expect(() => layout({ mountMax: 100_000 })).not.toThrow();
    } finally {
      fs.rmSync(certs, { recursive: true });
    }
  });

  test("advises collecting files at the repository root into one ignored directory", () => {
    const files = Array.from({ length: 30 }, (_, index) => path.join(repo, `k${index}.pem`));
    for (const file of files) write(file);
    try {
      expect(() => layout({ mountMax: 1010 })).toThrow(
        new RegExp(`${repo} alone needs \\d+ of them. Move such files into one directory and ignore it as a whole in .gitignore`),
      );
    } finally {
      for (const file of files) fs.rmSync(file);
    }
  });

  test("advises only a higher fs.mount-max when the largest directory lies outside the repository", () => {
    const settings = path.join(home, "settings");
    const files = Array.from({ length: 30 }, (_, index) => path.join(settings, `f${index}`));
    for (const file of files) write(file);
    try {
      expect(() => layout({ mountMax: 1010, tamper: { ...tamper, literals: [...tamper.literals, ...files] } })).toThrow(
        new RegExp(`${settings} alone needs 30 of them. Raise fs.mount-max.$`),
      );
    } finally {
      fs.rmSync(settings, { recursive: true });
    }
  });

  describe("bind mounts within the scan roots", () => {
    // A unit test cannot mount, so each bind is a copy of its source plus a mountinfo line.
    const binds = [["persist/ssh", ".ssh"], ["dotfiles/opencode", ".config/opencode"], ["repo", "repo-view"], ["vault/sub", "vault-view"],
      ["vault/token", "token-view"]];
    let mountinfo: string;
    beforeAll(() => {
      write(path.join(home, "vault/sub/diary.md"));
      write(path.join(home, "vault/token"));
      for (const [source, target] of binds) {
        const [from, to] = fs.existsSync(path.join(home, source!)) ? [source!, target!] : [target!, source!];
        fs.cpSync(path.join(home, from), path.join(home, to), { recursive: true });
      }
      mountinfo = [
        "85 1 8:48 / / rw shared:1 - ext4 /dev/sdd rw",
        ...binds.map(([source, target], index) => `${96 + index} 85 8:48 ${home}/${source} ${home}/${target} rw shared:9 - ext4 /dev/sdd rw`),
      ].join("\n");
    });
    afterAll(() => {
      for (const entry of ["persist", "dotfiles", "repo-view", "vault-view", "vault/sub", "vault/token", "token-view"]) {
        fs.rmSync(path.join(home, entry), { recursive: true });
      }
    });

    test("apply every decision at both ends, so neither end is hidden whole", () => {
      const found = layout({ mountinfo });
      expect(found.hidden).toContainEqual(expect.objectContaining({ path: path.join(home, "persist/ssh"), reason: "secret" }));
      expect(found.hidden).toContainEqual(expect.objectContaining({ path: path.join(home, ".ssh"), reason: "secret" }));
      expect(found.pins).toContainEqual({ kind: "r", path: path.join(home, "dotfiles/opencode/opencode.json") });
      expect(found.masks).toEqual(expect.arrayContaining([path.join(repo, ".env"), path.join(home, "repo-view/.env")]));
      expect(found.hidden.map((entry) => entry.reason)).not.toContain("alias");
    });

    test("hide the other end of a bind whose source a hidden directory holds", () => {
      const found = layout({ mountinfo });
      expect(found.hidden).toContainEqual(expect.objectContaining({ path: path.join(home, "vault-view"), reason: "denied" }));
    });

    test("mask the other end of a file bind whose source a hidden directory holds", () => {
      const found = layout({ mountinfo });
      expect(found.masks).toContain(path.join(home, "token-view"));
      expect(hiddenPaths(found)).not.toContain(path.join(home, "token-view"));
    });

    test("follow a chain of four bind mounts and refuse a fifth", () => {
      const chain = path.join(home, "chain");
      const copies = ["a/x/y/z/.env", "b/x/y/z/.env", "c/x/y/z/.env", "d/x/y/z/.env", "e/x/y/z/.env", "f/.env"];
      for (const entry of copies) write(path.join(chain, entry));
      const line = (index: number, source: string, target: string) =>
        `${200 + index} 85 8:48 ${chain}/${source} ${chain}/${target} rw shared:9 - ext4 /dev/sdd rw`;
      const links = [line(0, "a", "b"), line(1, "b/x", "c/x"), line(2, "c/x/y", "d/x/y"), line(3, "d/x/y/z", "e/x/y/z")];
      const four = [mountinfo, ...links].join("\n");
      try {
        expect(layout({ mountinfo: four }).masks).toEqual(expect.arrayContaining(copies.slice(0, 5).map((entry) => path.join(chain, entry))));
        expect(() => layout({ mountinfo: [four, line(4, "e/x/y/z", "f")].join("\n") }))
          .toThrow(/through a chain of more than 4 bind mounts.*Remove a bind mount from the chain/);
      } finally {
        fs.rmSync(chain, { recursive: true });
      }
    });

    test("restore an entry only where every path that shows it may be read", () => {
      const found = layout({ mountinfo });
      // ~/repo/secrets/public is exempt; the same directory at ~/repo-view is not.
      expect(found.hidden.find((entry) => entry.path === path.join(repo, "secrets"))?.restore).toEqual([]);
      expect(found.hidden.find((entry) => entry.path === path.join(home, "repo-view/secrets"))?.restore).toEqual([]);
    });

    test("allow a working directory at either end", () => {
      expect(() => layout({ mountinfo, cwd: path.join(home, "repo-view") })).not.toThrow();
    });

    test("watch a missing protected path that the repository shows through another path", () => {
      const literal = path.join(home, "repo-view/.opencode");
      const found = layout({ mountinfo, tamper: { ...tamper, literals: [...tamper.literals, literal] } });
      expect(found.watches).toContain(literal);
      expect(found.placeholders).not.toContain(literal);
    });
  });

  test("keeps the guard's cache visible inside a hidden directory", () => {
    // The resolver creates the cache before it computes the layout.
    fs.mkdirSync(path.join(home, ".cache/opencode-secret-guard"), { recursive: true });
    const denied = validateConfig({ ...rawPolicy, denyRoots: ["~/.cache"], writeProtectedRoots: [] }, "test", home);
    const gitignore = gitignoreRules(denied.tools.git, repo, denied.artifactAllowlist, 0);
    const plan = buildAccessPlan({ config: denied, home, group: null, gitignore, tamper });
    const found = fileLayout({
      config: denied, home, cwd: repo, group: null, gitignore, tamper, plan, temporary: [], drives: [], mountinfo: "",
      scanner: referenceScan,
    });
    const cache = path.join(home, ".cache/opencode-secret-guard");
    expect(found.hidden.find((entry) => entry.path === path.join(home, ".cache"))?.restore).toContain(cache);
    expect(found.pins).toContainEqual({ kind: "r", path: cache });
  });

  test("refuses a layout whose entry has gone since it was found", () => {
    const gone = path.join(fixture, "gone.txt");
    expect(() => layoutMounts({ masks: [gone], hidden: [], identities: new Map() }, () => "/marker"))
      .toThrow(/changed while the command was prepared; retry/);
  });

  test("refuses a working directory the layout hides", () => {
    expect(() => layout({ cwd: path.join(repo, "private-notes") })).toThrow(/working directory .* lies in/);
  });

  test("refuses a checkout on a file system of unknown lookup semantics, and hides one elsewhere", () => {
    const unknown = (target: string) => (request: ScanRequest) => ({ ...referenceScan(request), unknown: [{ path: target, magic: "1021997" }] });
    expect(() => layout({ scanner: unknown(repo) })).toThrow(/unknown lookup semantics.*files-only/);
    const elsewhere = path.join(home, "mnt");
    expect(layout({ scanner: unknown(elsewhere) }).hidden).toContainEqual({ path: elsewhere, reason: "lookup", restore: [] });
  });

  test("hides a Windows drive whole, restoring an exempt root on it", () => {
    const drive = path.join(home, "winc");
    write(path.join(drive, "Users/me/.ssh/id_rsa"));
    write(path.join(repo, "secrets/public/readme.md"));
    const found = layout({ drives: [drive, path.join(repo, "secrets")] });
    expect(found.hidden).toContainEqual({ path: drive, reason: "windows", restore: [] });
    expect(found.masks.some((entry) => entry.startsWith(`${drive}/`))).toBe(false);
    expect(found.hidden.find((entry) => entry.path === path.join(repo, "secrets"))!.restore)
      .toEqual([path.join(repo, "secrets/public")]);
    expect(() => layout({ drives: [drive], cwd: drive })).toThrow(/Windows drive/);
  });

  test("hides an exempt root on a Windows drive when its file system cannot be checked", () => {
    const drive = path.join(home, "winc");
    const memory = path.join(drive, "vault/memory");
    write(path.join(memory, "note.md"));
    write(path.join(memory, ".env"));
    const exempt = validateConfig({ ...rawPolicy, exemptRoots: [memory] }, "test", home);
    const unknown = (request: ScanRequest) => ({
      ...referenceScan(request),
      unknown: request.roots.includes(memory) ? [{ path: memory, magic: "1021997" }] : [],
    });
    const insensitive = (request: ScanRequest) => ({
      ...referenceScan(request),
      insensitive: request.roots.includes(memory) ? [memory] : [],
    });
    try {
      for (const scanner of [unknown, insensitive]) {
        const found = layout({ drives: [drive], config: exempt, scanner });
        expect(found.hidden).toContainEqual({ path: drive, reason: "windows", restore: [memory] });
        expect(found.hidden).toContainEqual({ path: memory, reason: "lookup", restore: [] });
        expect([...found.masks, ...found.pins.map((pin) => pin.path)].filter((target) => target.startsWith(memory))).toEqual([]);
        expect(() => layout({ drives: [drive], config: exempt, scanner, cwd: memory })).toThrow(/semantics|regardless of case/);
      }
      expect(() => layout({ drives: [drive], config: exempt, scanner: unknown, temporary: [memory] }))
        .toThrow(/unknown lookup semantics/);
    } finally {
      fs.rmSync(drive, { recursive: true });
    }
  });

  test("finds Windows drives in a mountinfo table", () => {
    const mountinfo = [
      "85 1 8:48 / / rw,relatime shared:1 - ext4 /dev/sdd rw",
      "82 85 0:36 / /usr/lib/wsl/drivers ro,nosuid shared:28 - 9p drivers ro,aname=drivers;fmask=222",
      "134 85 0:69 / /mnt/c rw,noatime shared:32 - 9p C:\\134 rw,aname=drvfs;path=C:\\;uid=1000",
      "135 134 0:70 / /mnt/c/nested rw shared:33 - 9p D:\\134 rw,aname=drvfs;path=D:\\",
      "136 85 0:71 / /mnt/my\\040drive rw shared:34 - virtiofs E:\\134 rw",
      "137 85 0:72 / /srv/share rw shared:35 - 9p share rw,trans=virtio",
    ].join("\n");
    expect(windowsDrives(mountinfo)).toEqual(["/mnt/c", "/mnt/my drive"]);
  });

  test("scans a directory the prefilter pruned although no pattern matches it", () => {
    const requests: ScanRequest[] = [];
    const scanner = (request: ScanRequest) => {
      requests.push(request);
      const result = referenceScan(request);
      if (requests.length === 1) result.pruned.push(path.join(home, "notes"));
      return result;
    };
    const found = layout({ scanner });
    expect(requests[1]!.roots).toEqual([path.join(home, "notes")]);
    expect(hiddenPaths(found)).not.toContain(path.join(home, "notes"));
    expect(found.masks).toContain(path.join(home, "notes/.env"));
  });

  test.skipIf(!fs.existsSync(LAUNCHER))("the launcher's scan finds what the reference finds", () => {
    const request: ScanRequest = {
      roots: [home],
      excluded: [path.join(home, ".cache")],
      patterns: config.secretPatterns,
      pruning: config.secretPatterns.filter((pattern) => scanLiterals(pattern).prefixClosed),
    };
    const native = scan(request);
    const reference = referenceScan(request);
    expect(new Set(native.pruned)).toEqual(new Set(reference.pruned));
    expect(native.files).toEqual(expect.arrayContaining(reference.files));
    expect(native.directories).toEqual(expect.arrayContaining(reference.directories));
  });

  test("orders the mounts parents first, with each hidden directory's restores after it", () => {
    const found = layout();
    const file = writeSpecification(
      { mode: "shell", placeholders: [], watches: [], pins: [], empty: "/empty", ...layoutMounts(found, (reason) => `/marker-${reason}`), arguments: [] },
      path.join(fixture, "order"),
    );
    const records = fs.readFileSync(file, "utf8").split("\0");
    const notes = path.join(repo, "private-notes");
    const at = (suffix: string) => records.findIndex((record) => /^[hM]/.test(record) && record.endsWith(` ${suffix}`));
    const hidden = at(notes);
    expect(records[hidden]).toMatch(/^h\d+ \d+ /);
    expect(records.slice(hidden + 1, hidden + 3)).toEqual(["k/marker-ignored", `b${path.join(notes, "node_modules")}`]);
    expect(at(path.join(notes, "node_modules/pkg/.env"))).toBeGreaterThan(hidden);
    const identity = fs.statSync(path.join(repo, ".env"), { bigint: true });
    expect(records).toContain(`M${identity.dev} ${identity.ino} ${path.join(repo, ".env")}`);
  });

  test("hides host services and restores only a group's own sockets", () => {
    const runtime = path.join(fixture, "run-user");
    const agent = path.join(runtime, "agent.sock");
    write(agent);
    const outside = path.join(fixture, "bus");
    write(outside);
    const args = serviceArguments({
      services: { directories: [runtime], files: [agent, outside] },
      sockets: [agent],
      hidden: [],
      empty: "/empty",
      marker: (reason) => `/marker-${reason}`,
    });
    expect(args).toEqual([
      "--perms", "0700", "--tmpfs", runtime, "--ro-bind", "/marker-socket", path.join(runtime, HIDDEN_MARKER),
      "--bind", agent, agent,
      "--ro-bind", "/empty", outside,
      "--remount-ro", runtime,
    ]);
  });

  test("leaves out a service the layout hides already", () => {
    const agent = path.join(home, ".ssh/agent.sock");
    const args = serviceArguments({
      services: { directories: [], files: [agent] },
      sockets: [],
      hidden: [{ path: path.join(home, ".ssh"), reason: "secret", restore: [] }],
      empty: "/empty",
      marker: (reason) => `/marker-${reason}`,
    });
    expect(args).toEqual([]);
  });

  test("skips a dangling service symlink, which no mount can cover", () => {
    const stale = path.join(fixture, "stale-agent");
    fs.symlinkSync(path.join(fixture, "absent.sock"), stale);
    expect(hiddenServices({ SSH_AUTH_SOCK: stale }, 4242).files).not.toContain(stale);
  });

  test("hides the sockets of terminal multiplexers", () => {
    const tmux = path.join(fixture, "tmux-4242");
    const custom = path.join(fixture, "custom-tmux");
    const screen = path.join(fixture, "screens");
    const dotScreen = path.join(home, ".screen");
    for (const directory of [tmux, screen, dotScreen]) fs.mkdirSync(directory);
    write(custom);
    try {
      const found = hiddenServices(
        { TMUX_TMPDIR: fixture, TMUX: `${custom},1234,0`, SCREENDIR: screen, HOME: home, USER: "someone" },
        4242,
      );
      expect(found.directories).toEqual(expect.arrayContaining([tmux, screen, dotScreen]));
      expect(found.files).toContain(custom);
    } finally {
      for (const entry of [tmux, custom, screen, dotScreen]) fs.rmSync(entry, { recursive: true });
    }
  });

  test("expands allowSockets against the command's environment", () => {
    const socket = path.join(fixture, "ssh-agent");
    write(socket);
    write(path.join(home, ".gnupg-sock"));
    const stale = path.join(fixture, "stale-ssh-agent");
    fs.symlinkSync(path.join(fixture, "gone.sock"), stale);
    expect(allowedSockets(["$SSH_AUTH_SOCK", "$UNSET_VARIABLE/x", "~/.gnupg-sock", "/missing", "$STALE"], { SSH_AUTH_SOCK: socket, STALE: stale }, home))
      .toEqual([socket, path.join(home, ".gnupg-sock")]);
    expect(allowedSockets(["$TMUX"], { TMUX: `${socket},1234,0` }, home)).toEqual([socket]);
  });

  test("names the first missing component", () => {
    expect(firstMissing(path.join(home, "missing/deeper/file"))).toBe(path.join(home, "missing"));
    expect(firstMissing(path.join(home, "notes/.env/below"))).toBeNull();
    expect(firstMissing(path.join(home, "notes"))).toBeNull();
    const placeholder = path.join(home, "placeholder");
    fs.symlinkSync(PLACEHOLDER_TARGET, placeholder);
    expect(firstMissing(path.join(placeholder, "below"))).toBe(placeholder);
    fs.unlinkSync(placeholder);
  });

  test("writes a private specification the launcher can parse", () => {
    const directory = path.join(fixture, "spec");
    const stale = path.join(directory, "launch-1-old.spec");
    write(stale);
    fs.utimesSync(stale, new Date(0), new Date(0));
    const file = writeSpecification(
      {
        mode: "shell",
        placeholders: ["/p/q"],
        watches: ["/w"],
        pins: [{ kind: "r", path: "/r" }, { kind: "n", path: "/p/q/s" }],
        empty: "/e",
        masks: [{ path: "/p/m", identity: "1 2" }],
        hidden: [{ path: "/h", identity: "3 4", marker: "/k", restore: ["/h/b"] }],
        arguments: ["--bind", "/", "/"],
      },
      directory,
    );
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    expect(fs.existsSync(stale)).toBe(false);
    expect(fs.readFileSync(file, "utf8").split("\0")).toEqual([
      "secret-guard-spec 2", "mshell", `L${directory}/placeholders.lock`, `G${directory}/placeholders`, "E/e",
      "h3 4 /h", "k/k", "b/h/b", "r/r", "w/w", "M1 2 /p/m", "l/p/q", "n/p/q/s", "a--bind", "a/", "a/", "",
    ]);
  });

  test("keeps each approved entry the strict policy protects in place during deletion", () => {
    const root = path.join(fixture, "scratch");
    write(path.join(root, "job/.env"));
    write(path.join(root, "job/out.txt"));
    fs.symlinkSync("absent", path.join(root, "job/id_rsa"));
    write(path.join(root, "job/keys/.env/output"));
    const entries = ["job", "job/.env", "job/id_rsa", "job/keys", "job/keys/.env", "job/keys/.env/output", "job/out.txt"]
      .map((entry) => path.join(root, entry));
    const specification = deletionSpecification({
      config, home, gitignore: { repoRoot: null, subpaths: [], literals: [], directories: [], helmSecretTemplates: [] },
      tamper, entries, root,
    });
    expect(specification.mode).toBe("delete");
    expect(specification.masks.map((entry) => entry.path)).toEqual([path.join(root, "job/.env")]);
    // The .env directory stays, but the ordinary file inside it can go.
    expect(specification.pins).toEqual([
      { kind: "r", path: path.join(root, "job/id_rsa") },
      { kind: "n", path: path.join(root, "job/keys/.env") },
    ]);
    expect(specification.arguments.filter((value) => value.startsWith(root))).toEqual([root, root, root]);
  });

  test("finds second mounts of protected trees and of the mounts beneath them", () => {
    const mountinfo = [
      "85 1 8:48 / / rw,relatime shared:1 - ext4 /dev/sdd rw",
      "87 86 8:48 / /mnt/wslg/distro ro,relatime shared:2 - ext4 /dev/sdd rw",
      "88 85 8:48 /nix/store /nix/store ro,relatime shared:3 - ext4 /dev/sdd rw",
      "90 85 0:83 / /run/user/1000 rw shared:4 - tmpfs tmpfs rw",
      "91 86 0:83 / /mnt/wslg/run/user/1000 rw shared:4 - tmpfs tmpfs rw",
      "92 85 8:48 /home/me/project /srv/project rw shared:5 - ext4 /dev/sdd rw",
      "93 85 8:48 /data /home/me/data rw shared:6 - ext4 /dev/sdd rw",
      "94 85 0:90 /persist/ssh /home/me/.ssh rw shared:7 - tmpfs none rw",
      "95 85 0:90 / /mnt rw shared:8 - tmpfs none rw",
      "96 85 8:48 /home/me/.config/opencode /home/me/config-view rw shared:9 - ext4 /dev/sdd rw",
    ].join("\n");
    expect(aliasMounts(["/home/me", "/tmp", "/run/user/1000"], mountinfo)).toEqual([
      { alias: "/data", usual: "/home/me/data" },
      { alias: "/home/me/.config/opencode", usual: "/home/me/config-view" },
      { alias: "/home/me/config-view", usual: "/home/me/.config/opencode" },
      { alias: "/mnt/persist/ssh", usual: "/home/me/.ssh" },
      { alias: "/mnt/wslg/distro/data", usual: "/home/me/data" },
      { alias: "/mnt/wslg/distro/home/me", usual: "/home/me" },
      { alias: "/mnt/wslg/distro/home/me/.config/opencode", usual: "/home/me/config-view" },
      { alias: "/mnt/wslg/distro/tmp", usual: "/tmp" },
      { alias: "/mnt/wslg/run/user/1000", usual: "/run/user/1000" },
      { alias: "/srv/project", usual: "/home/me/project" },
    ]);
  });

  test("protects a second mount of a protected tree or a service socket outside the scan roots", () => {
    const tools = path.join(fixture, "opt/tools");
    const source = path.join(fixture, "srv/tools");
    const socket = path.join(fixture, "run/docker.sock");
    const view = path.join(fixture, "alt-run/docker.sock");
    for (const file of [path.join(tools, "git"), path.join(source, "git"), socket, view]) write(file);
    const mountinfo = [
      "85 1 8:48 / / rw shared:1 - ext4 /dev/sdd rw",
      `97 85 8:48 ${source} ${tools} rw shared:2 - ext4 /dev/sdd rw`,
      `98 85 8:48 ${path.dirname(socket)} ${path.dirname(view)} rw shared:3 - ext4 /dev/sdd rw`,
    ].join("\n");
    try {
      const found = layout({
        mountinfo, serviceSockets: [socket], tamper: { literals: tamper.literals, subpaths: [...tamper.subpaths, tools] },
      });
      expect(found.pins).toContainEqual({ kind: "r", path: source });
      expect(found.masks).toContain(view);
    } finally {
      for (const entry of ["opt", "srv", "run", "alt-run"]) fs.rmSync(path.join(fixture, entry), { recursive: true });
    }
  });

  test("refuses a working directory reached through a second mount of a protected tree, naming the usual path", () => {
    const alias = path.join(fixture, "alias");
    const cwd = path.join(alias, home, "work");
    fs.mkdirSync(cwd, { recursive: true });
    const mountinfo = [
      "85 1 8:48 / / rw shared:1 - ext4 /dev/sdd rw",
      `87 86 8:48 / ${alias} ro shared:2 - ext4 /dev/sdd rw`,
    ].join("\n");
    const gitignore = { repoRoot: null, subpaths: [], literals: [], directories: [], helmSecretTemplates: [] };
    const plan = buildAccessPlan({ config, home, group: null, gitignore, tamper });
    try {
      expect(() => fileLayout({
        config, home, cwd, group: null, gitignore, tamper, plan, temporary: [], drives: [], mountinfo, scanner: referenceScan,
      })).toThrow(new RegExp(`lies in .*, a second mount of a tree the Linux sandbox protects\\. Run the command from ${home}/work\\.`));
    } finally {
      fs.rmSync(alias, { recursive: true });
    }
  });

  test("refuses a working directory inside a secret directory under home, outside a repository", () => {
    const gitignore = { repoRoot: null, subpaths: [], literals: [], directories: [], helmSecretTemplates: [] };
    const plan = buildAccessPlan({ config, home, group: null, gitignore, tamper });
    expect(() => fileLayout({
      config, home, cwd: path.join(home, ".ssh"), group: null, gitignore, tamper, plan, temporary: [], drives: [],
      mountinfo: "", scanner: referenceScan,
    })).toThrow(/working directory .* lies in .*\.ssh/);
  });

  test("pins a Git-ignored symlink instead of covering it", () => {
    fs.symlinkSync("absent-target", path.join(repo, "local.conf.link"));
    write(path.join(repo, ".gitignore"), "private-notes/\nlocal.conf\nnode_modules/\nlocal.conf.link\n");
    try {
      const found = layout();
      expect(found.masks).not.toContain(path.join(repo, "local.conf.link"));
      expect(found.pins).toContainEqual({ kind: "r", path: path.join(repo, "local.conf.link") });
    } finally {
      fs.unlinkSync(path.join(repo, "local.conf.link"));
      write(path.join(repo, ".gitignore"), "private-notes/\nlocal.conf\nnode_modules/\n");
    }
  });

  test("restores a secret exception inside a hidden secret directory", () => {
    write(path.join(home, ".ssh/project/.env.example"));
    try {
      const ssh = layout().hidden.find((entry) => entry.path === path.join(home, ".ssh"))!;
      expect(ssh.restore).toContain(path.join(home, ".ssh/project/.env.example"));
    } finally {
      fs.rmSync(path.join(home, ".ssh/project"), { recursive: true });
    }
  });

  test("keeps a secret directory hidden when an exception allows only some entries in it", () => {
    const excepted = validateConfig(
      { ...rawPolicy, denyRoots: ["~/vault"], exemptRoots: [], writeProtectedRoots: [],
        secretExceptions: [...rawPolicy.secretExceptions, "/secrets/[^/]+$"] },
      "test",
      home,
    );
    write(path.join(repo, "secrets/nested/token"));
    try {
      const secrets = layout({ config: excepted }).hidden.find((entry) => entry.path === path.join(repo, "secrets"));
      expect(secrets?.restore).toContain(path.join(repo, "secrets/token"));
      expect(secrets?.restore).not.toContain(path.join(repo, "secrets/nested"));
      expect(secrets?.restore).not.toContain(path.join(repo, "secrets/nested/token"));
    } finally {
      fs.rmSync(path.join(repo, "secrets/nested"), { recursive: true });
    }
  });

  test("refuses when a directory the user owns hides a protected path", () => {
    if (process.getuid?.() === 0) return;
    const directory = path.join(home, ".config/opencode");
    fs.chmodSync(directory, 0o644);
    try {
      expect(() => layout()).toThrow(`because ${directory} is not searchable`);
    } finally {
      fs.chmodSync(directory, 0o755);
    }
  });

  test("prunes no directory for a pattern without literals", () => {
    const requests: ScanRequest[] = [];
    config.secretPatterns.push("/secret_a/|/secret_b/");
    try {
      layout({ scanner: (request) => (requests.push(request), referenceScan(request)) });
    } finally {
      config.secretPatterns.pop();
    }
    expect(requests[0]!.pruning).not.toContain("/secret_a/|/secret_b/");
  });

  test("treats another launcher's placeholder as missing", () => {
    const target = path.join(home, ".config/opencode/opencode.jsonc");
    fs.symlinkSync(PLACEHOLDER_TARGET, target);
    try {
      const found = layout();
      expect(found.placeholders).toContain(target);
      expect(found.pins.map((entry) => entry.path)).not.toContain(target);
    } finally {
      fs.unlinkSync(target);
    }
  });

  test("treats another launcher's placeholder at a denyRoots entry as missing", () => {
    const vault = path.join(home, "vault");
    fs.renameSync(vault, `${vault}.aside`);
    fs.symlinkSync(PLACEHOLDER_TARGET, vault);
    try {
      const found = layout();
      expect(found.placeholders).toContain(vault);
      expect(found.pins.map((entry) => entry.path)).not.toContain(vault);
      expect(found.masks).not.toContain(vault);
    } finally {
      fs.unlinkSync(vault);
      fs.renameSync(`${vault}.aside`, vault);
    }
  });

  test("keeps an entry restored inside a hidden directory read-only when the rules protect it", () => {
    const secrets = path.join(repo, "secrets");
    const found = layout({ tamper: { ...tamper, subpaths: [...tamper.subpaths, secrets] } });
    expect(found.hidden.find((entry) => entry.path === secrets)?.restore).toContain(path.join(secrets, "public"));
    expect(found.pins).toContainEqual({ kind: "r", path: path.join(secrets, "public") });
    expect(layout().pins.map((entry) => entry.path)).not.toContain(path.join(secrets, "public"));
  });

  test("leaves the guard's cache directory out of the scan", () => {
    const requests: ScanRequest[] = [];
    layout({ scanner: (request) => (requests.push(request), referenceScan(request)) });
    expect(requests[0]!.excluded).toContain(path.join(home, ".cache/opencode-secret-guard"));
  });
});
