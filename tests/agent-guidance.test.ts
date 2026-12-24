import { describe, expect, test } from "bun:test";
import * as os from "node:os";
import * as path from "node:path";
import { buildAgentGuidance } from "../src/agent-guidance.ts";
import { loadConfig } from "../src/policy.ts";
import type { GuardConfig } from "../src/policy.ts";
import { setupV2 } from "../src/v2.ts";
import { fakeBackend, host, stubHostSandbox } from "./support.ts";

const policyPath = process.env.OPENCODE_SECRET_GUARD_CONFIG;
if (!policyPath) throw new Error("OPENCODE_SECRET_GUARD_CONFIG must be set");
const baseConfig: GuardConfig = loadConfig(policyPath);
const sandbox = stubHostSandbox();

describe("buildAgentGuidance", () => {
  test("files-only emits file-tool and policy guidance without sandbox or cleanup rules", () => {
    const text = buildAgentGuidance({
      config: { ...baseConfig, mode: "files-only", cleanupRoot: null },
      backend: null,
      cleanupRegistered: false,
    });

    expect(text).toContain("# Secret Guard");
    expect(text).toContain("`files-only` mode");
    expect(text).toContain("shell commands are NOT sandboxed");
    expect(text).toContain("secret-guard policy-edit");
    expect(text).toContain("gh auth token");
    expect(text).not.toContain("sandbox profile");
    expect(text).not.toContain("setuid");
    expect(text).not.toContain("bubblewrap");
    expect(text).not.toContain("cleanup_temp");
  });

  test("sandbox-exec includes setuid note, shell groups, tamper rules, and excludes bubblewrap", () => {
    const text = buildAgentGuidance({
      config: { ...baseConfig, mode: "shell+files", cleanupRoot: null },
      backend: { name: "sandbox-exec", blocksSetuid: true },
      cleanupRegistered: false,
    });

    expect(text).toContain("Shell commands run under a sandbox profile");
    expect(text).toContain("setuid binary");
    expect(text).toContain("pgrep -fl");
    expect(text).toContain("Signed Git commits");
    expect(text).toContain("secret-guard policy-edit");
    expect(text).not.toContain("cleanup_temp");
    expect(text).not.toContain("bubblewrap");
  });

  test("includes cleanup_temp guidance only when cleanupRoot is configured and registered", () => {
    const root = "/tmp/opencode-scratch";
    const enabled = buildAgentGuidance({
      config: { ...baseConfig, mode: "shell+files", cleanupRoot: root },
      backend: { name: "sandbox-exec", blocksSetuid: true },
      cleanupRegistered: true,
    });
    const unregistered = buildAgentGuidance({
      config: { ...baseConfig, mode: "shell+files", cleanupRoot: root },
      backend: { name: "sandbox-exec", blocksSetuid: true },
      cleanupRegistered: false,
    });

    expect(enabled).toContain("cleanup_temp");
    expect(enabled).toContain("tools.cleanup_temp");
    expect(enabled).toContain("agent or subagent");
    expect(enabled).toContain("instead of shell `rm` or `rm -rf`");
    expect(enabled).toContain(root);
    expect(unregistered).not.toContain("cleanup_temp");
  });

  test("bubblewrap omits macOS setuid note and adapts to WSL drives and socket groups", () => {
    const native = buildAgentGuidance({
      config: {
        ...baseConfig,
        mode: "shell+files",
        cleanupRoot: null,
        relaxationGroups: {
          vcs: baseConfig.relaxationGroups.vcs!,
          // Empty allowSockets must not claim socket access for docker.
          docker: { binaries: ["docker"], allowPaths: [], allowEnvironment: [], allowSockets: [] },
        },
      },
      backend: { name: "bubblewrap", blocksSetuid: false },
      cleanupRegistered: false,
      wslDrives: [],
    });

    expect(native).toContain("## Linux bubblewrap sandbox");
    expect(native).toContain(".secret-guard-hidden");
    expect(native).toContain("half a second of setup");
    expect(native).not.toContain("pgrep -fl");
    expect(native).not.toContain("Windows drives");
    expect(native).not.toContain("`rex`");
    expect(native).not.toContain("`docker`");

    const wslWithSockets = buildAgentGuidance({
      config: {
        ...baseConfig,
        mode: "shell+files",
        cleanupRoot: null,
        relaxationGroups: {
          ...baseConfig.relaxationGroups,
          terminal: { binaries: ["rex"], allowPaths: [], allowEnvironment: [], allowSockets: ["$XDG_RUNTIME_DIR/rex"] },
          oci: { binaries: ["docker"], allowPaths: [], allowEnvironment: [], allowSockets: ["/var/run/docker.sock"] },
        },
      },
      backend: { name: "bubblewrap", blocksSetuid: false },
      cleanupRegistered: false,
      wslDrives: ["/mnt/c", "/mnt/d"],
    });

    expect(wslWithSockets).toContain("The Windows drives (`/mnt/c`, `/mnt/d`) are hidden");
    expect(wslWithSockets).toContain("`rex` and `docker` commands reach their sockets");
    expect(wslWithSockets).toContain("acquiring server startup lock");
    expect(wslWithSockets).toContain("permission denied while trying to connect to the docker API");
  });
});

describe("setupV2 session context hook", () => {
  test("pushes runtime-aware guidance into event.system", async () => {
    const hooks: Array<(event: { system: Array<{ type: string; text?: string }> }) => void> = [];
    const root = os.tmpdir();
    const fake = host(root, undefined, {
      session: {
        get: async () => ({}),
        context: async () => [],
        hook: async (name: string, callback: (event: { system: Array<{ type: string; text?: string }> }) => void) => {
          expect(name).toBe("context");
          hooks.push(callback);
        },
      },
    });
    const ctx = fake.ctx as any;
    ctx.tool.transform = async (callback: (editor: { add(tool: unknown): void }) => void) => {
      callback({ add() {} });
    };
    ctx.permission.assert = async () => {};

    await sandbox.during({ backend: { ...fakeBackend(), name: "sandbox-exec", blocksSetuid: true } }, () =>
      setupV2(fake.ctx, { ...baseConfig, mode: "shell+files", cleanupRoot: root }, path.join(root, "pkg", "lib")),
    );

    expect(hooks).toHaveLength(1);
    const event = { system: [{ type: "text", text: "existing" }] };
    hooks[0]!(event);
    expect(event.system).toHaveLength(2);
    expect(event.system[1]!.type).toBe("text");
    expect(event.system[1]!.text).toContain("# Secret Guard");
    expect(event.system[1]!.text).toContain("cleanup_temp");
    expect(event.system[1]!.text).toContain(root);
  });

  test("omits cleanup_temp guidance when cleanup_temp registration is unavailable", async () => {
    const hooks: Array<(event: { system: Array<{ type: string; text?: string }> }) => void> = [];
    const root = os.tmpdir();
    const fake = host(root, undefined, {
      session: {
        get: async () => ({}),
        context: async () => [],
        hook: async (_name: string, callback: (event: { system: Array<{ type: string; text?: string }> }) => void) => {
          hooks.push(callback);
        },
      },
    });

    await setupV2(fake.ctx, { ...baseConfig, mode: "shell+files", cleanupRoot: root }, path.join(root, "pkg", "lib"));

    expect(hooks).toHaveLength(1);
    const event = { system: [] as Array<{ type: string; text?: string }> };
    hooks[0]!(event);
    expect(event.system[0]!.text).not.toContain("cleanup_temp");
  });

  test("keeps the guard running when session.hook rejects", async () => {
    const root = os.tmpdir();
    const fake = host(root, undefined, {
      session: {
        get: async () => ({}),
        context: async () => [],
        hook: async () => {
          throw new Error("context hook unavailable");
        },
      },
    });

    await expect(
      setupV2(fake.ctx, { ...baseConfig, mode: "files-only", cleanupRoot: null }, path.join(root, "pkg", "lib")),
    ).resolves.toBeUndefined();
    await expect(fake.call({ tool: "read", input: { path: path.join(root, ".env") } })).rejects.toThrow("blocked");
  });
});
