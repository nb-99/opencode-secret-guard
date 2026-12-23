/**
 * The host's own cell of the mode matrix: what each mode does with the sandbox
 * this host really has. Every other unit test stands a fake backend in for it.
 * A host without a backend must refuse "shell+files" by name; a host with one
 * must start it. Whether the backend confines anything is sandbox.test.sh's
 * question.
 */
import { describe, expect, test } from "bun:test";
import * as os from "node:os";
import * as path from "node:path";
import { loadConfig } from "../src/policy.ts";
import { hostSandbox } from "../src/sandbox.ts";
import { setupV2 } from "../src/v2.ts";
import { host as fakeHost } from "./support.ts";

const policyPath = process.env.OPENCODE_SECRET_GUARD_CONFIG;
if (!policyPath) throw new Error("OPENCODE_SECRET_GUARD_CONFIG must be set");
const config = loadConfig(policyPath);
const host = hostSandbox();
const start = (mode: "files-only" | "shell+files") =>
  setupV2(fakeHost(os.tmpdir()).ctx, { ...config, mode }, path.join(os.tmpdir(), "package", "lib"));

describe(`this host's sandbox (${host.backend?.name ?? "none"})`, () => {
  test("files-only starts", async () => {
    await expect(start("files-only")).resolves.toBeUndefined();
  });

  test.if(host.backend === null)("shell+files refuses to start, naming why", async () => {
    const reason = host.backend === null ? host.reason : "";
    await expect(start("shell+files")).rejects.toThrow(
      `needs a shell sandbox, but this ${process.platform} host has none: ${reason}`,
    );
  });

  test.if(host.backend !== null)("shell+files starts", async () => {
    await expect(start("shell+files")).resolves.toBeUndefined();
  });
});
