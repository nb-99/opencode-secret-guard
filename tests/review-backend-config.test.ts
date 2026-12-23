import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import { validateConfig } from "../src/policy.ts";
import { withoutVersion9Keys } from "./support.ts";

const policyPath = process.env.OPENCODE_SECRET_GUARD_CONFIG;
if (!policyPath) throw new Error("OPENCODE_SECRET_GUARD_CONFIG must be set");
const raw = JSON.parse(fs.readFileSync(policyPath, "utf8"));
const HOME = "/Users/reviewer";

const withReview = (permissionReview: unknown) =>
  validateConfig({ ...raw, permissionReview }, "test-policy", HOME, "/tmp");
const withVersion = (configVersion: number, permissionReview: unknown) =>
  validateConfig({ ...withoutVersion9Keys(raw), configVersion, permissionReview }, "test-policy", HOME, "/tmp").permissionReview;

const OPENCODE = { model: "github-copilot/gpt-6-luna#low" };
const ENDPOINT = { baseURL: "https://judge.example.com/v1", model: "judge" };

describe("permission review backend selection", () => {
  test("defaults to off with no backend when omitted or explicitly off", () => {
    expect(withReview(undefined).permissionReview).toEqual({ mode: "off" });
    expect(withReview({}).permissionReview).toEqual({ mode: "off" });
    expect(withReview({ mode: "off" }).permissionReview).toEqual({ mode: "off" });
    expect(withReview({ mode: "off", backend: null }).permissionReview).toEqual({ mode: "off" });
  });

  test("allows a configured backend while mode is off", () => {
    expect(withReview({ mode: "off", backend: "opencode", opencode: OPENCODE }).permissionReview).toEqual({
      mode: "off",
      backend: "opencode",
      opencode: { ...OPENCODE, deadlineMs: 10_000, maxRequestBytes: null },
    });
    expect(withReview({ mode: "off", backend: "endpoint", endpoint: ENDPOINT }).permissionReview).toEqual({
      mode: "off",
      backend: "endpoint",
      endpoint: { ...ENDPOINT, apiKeyFile: null, deadlineMs: 20_000, maxRequestBytes: null },
    });
  });

  test("keeps the opencode model reference, optional variant, deadline, and request limit", () => {
    expect(withReview({ mode: "auto", backend: "opencode", opencode: OPENCODE }).permissionReview).toEqual({
      mode: "auto",
      backend: "opencode",
      opencode: { model: "github-copilot/gpt-6-luna#low", deadlineMs: 10_000, maxRequestBytes: null },
    });
    expect(
      withReview({
        mode: "observe",
        backend: "opencode",
        opencode: { model: "github-copilot/gpt-6-luna", deadlineMs: 25_000, maxRequestBytes: 64_000 },
      }).permissionReview,
    ).toEqual({
      mode: "observe",
      backend: "opencode",
      opencode: { model: "github-copilot/gpt-6-luna", deadlineMs: 25_000, maxRequestBytes: 64_000 },
    });
  });

  test("applies endpoint defaults, expands the key file path, and keeps explicit values", () => {
    expect(
      withReview({ mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, apiKeyFile: "~/.config/secrets/judge" } }).permissionReview,
    ).toEqual({
      mode: "auto",
      backend: "endpoint",
      endpoint: { ...ENDPOINT, apiKeyFile: `${HOME}/.config/secrets/judge`, deadlineMs: 20_000, maxRequestBytes: null },
    });
    expect(
      withReview({
        mode: "observe",
        backend: "endpoint",
        endpoint: { ...ENDPOINT, deadlineMs: 15_000, maxRequestBytes: 360_000 },
      }).permissionReview,
    ).toEqual({
      mode: "observe",
      backend: "endpoint",
      endpoint: { ...ENDPOINT, apiKeyFile: null, deadlineMs: 15_000, maxRequestBytes: 360_000 },
    });
    expect(
      withReview({ mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, maxRequestBytes: null } }).permissionReview.endpoint,
    ).toMatchObject({ maxRequestBytes: null });
  });

  test("accepts a loopback endpoint over HTTP", () => {
    for (const baseURL of ["http://localhost:11434/v1", "http://127.0.0.1:8080/v1", "http://[::1]:8080/v1"]) {
      expect(() => withReview({ mode: "observe", backend: "endpoint", endpoint: { ...ENDPOINT, baseURL } })).not.toThrow();
    }
  });

  test.each([
    ["observe mode without a backend", { mode: "observe" }, /"permissionReview.backend" is required when mode is not "off"/],
    ["auto mode without a backend", { mode: "auto" }, /"permissionReview.backend" is required when mode is not "off"/],
    ["auto mode with a null backend", { mode: "auto", backend: null }, /"permissionReview.backend" is required when mode is not "off"/],
    ["the removed jev backend", { mode: "auto", backend: "jev" }, /"permissionReview.backend" must be one of opencode, endpoint/],
    ["an unknown backend", { mode: "auto", backend: "anthropic" }, /"permissionReview.backend" must be one of opencode, endpoint/],
    ["an opencode backend without its block", { mode: "auto", backend: "opencode" }, /"permissionReview.opencode" must be an object/],
    ["an endpoint backend without its block", { mode: "auto", backend: "endpoint" }, /"permissionReview.endpoint" must be an object/],
    ["an opencode block without backend", { mode: "off", opencode: OPENCODE }, /"permissionReview.opencode" requires backend "opencode"/],
    ["an endpoint block without backend", { mode: "off", endpoint: ENDPOINT }, /"permissionReview.endpoint" requires backend "endpoint"/],
    [
      "an endpoint block when backend is opencode",
      { mode: "auto", backend: "opencode", opencode: OPENCODE, endpoint: ENDPOINT },
      /"permissionReview.endpoint" requires backend "endpoint"/,
    ],
    [
      "an opencode block when backend is endpoint",
      { mode: "auto", backend: "endpoint", opencode: OPENCODE, endpoint: ENDPOINT },
      /"permissionReview.opencode" requires backend "opencode"/,
    ],
    ["an opencode model without a provider", { mode: "auto", backend: "opencode", opencode: { model: "gpt-6-luna" } }, /"permissionReview.opencode.model" must be/],
    ["an opencode model with a space", { mode: "auto", backend: "opencode", opencode: { model: "a/b c" } }, /"permissionReview.opencode.model" must be/],
    ["an opencode block with an unknown key", { mode: "auto", backend: "opencode", opencode: { model: "a/b", url: "x" } }, /unknown keys: url/],
    ["a remote HTTP endpoint", { mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, baseURL: "http://judge.example.com/v1" } }, /"permissionReview.endpoint.baseURL" must be an HTTPS URL/],
    ["an endpoint with credentials in the URL", { mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, baseURL: "https://user:secret@judge.example.com/v1" } }, /baseURL/],
    ["a relative key file", { mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, apiKeyFile: "keys/judge" } }, /apiKeyFile" must be an absolute path/],
    ["an endpoint deadline above 30 seconds", { mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, deadlineMs: 30_001 } }, /deadlineMs" must be a whole number from 1 to 30000/],
    ["a zero endpoint deadline", { mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, deadlineMs: 0 } }, /deadlineMs/],
    ["an opencode deadline above 30 seconds", { mode: "auto", backend: "opencode", opencode: { ...OPENCODE, deadlineMs: 30_001 } }, /"permissionReview.opencode.deadlineMs" must be a whole number from 1 to 30000/],
    ["a fractional opencode deadline", { mode: "auto", backend: "opencode", opencode: { ...OPENCODE, deadlineMs: 1.5 } }, /"permissionReview.opencode.deadlineMs"/],
    ["a zero opencode deadline", { mode: "auto", backend: "opencode", opencode: { ...OPENCODE, deadlineMs: 0 } }, /"permissionReview.opencode.deadlineMs"/],
    ["an endpoint with an unknown key", { mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, temperature: 1 } }, /unknown keys: temperature/],
  ])("rejects %s", (_, review, message) => {
    expect(() => withReview(review)).toThrow(message);
  });

  test.each([
    ["logPayloads", { mode: "off", logPayloads: false }, /"permissionReview" has keys removed in configVersion 12: logPayloads/],
    ["confidenceThreshold", { mode: "off", confidenceThreshold: 0.9 }, /"permissionReview" has keys removed in configVersion 12: confidenceThreshold/],
    ["toasts", { mode: "off", toasts: "attention" }, /"permissionReview" has keys removed in configVersion 12: toasts/],
    ["restrictionScreen", { mode: "off", restrictionScreen: true }, /"permissionReview" has keys removed in configVersion 12: restrictionScreen/],
    ["opencode.api", { mode: "auto", backend: "opencode", opencode: { ...OPENCODE, api: "text" } }, /"permissionReview.opencode" has keys removed in configVersion 12: api/],
    ["opencode.complexModel", { mode: "auto", backend: "opencode", opencode: { ...OPENCODE, complexModel: "a/b" } }, /"permissionReview.opencode" has keys removed in configVersion 12: complexModel/],
    ["endpoint.api", { mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, api: "text" } }, /"permissionReview.endpoint" has keys removed in configVersion 12: api/],
  ])("rejects removed legacy key %s", (_, review, message) => {
    expect(() => withReview(review)).toThrow(message);
  });

  test.each([31_999, 360_001, 40_000.5, "64000", true])("rejects a request limit of %p", (maxRequestBytes) => {
    expect(() => withReview({ mode: "auto", backend: "endpoint", endpoint: { ...ENDPOINT, maxRequestBytes } }))
      .toThrow(/"permissionReview.endpoint.maxRequestBytes" must be null or a whole number from 32000 to 360000/);
    expect(() => withReview({ mode: "auto", backend: "opencode", opencode: { ...OPENCODE, maxRequestBytes } }))
      .toThrow(/"permissionReview.opencode.maxRequestBytes" must be null or a whole number from 32000 to 360000/);
  });
});

describe("permission review version gates", () => {
  test("rejects permissionReview before configVersion 5", () => {
    expect(() => withVersion(4, { mode: "off" })).toThrow('"permissionReview" requires configVersion 5 or later');
  });

  test("rejects active permissionReview mode before configVersion 12", () => {
    expect(() => withVersion(8, { mode: "auto", backend: "opencode", opencode: OPENCODE }))
      .toThrow('"permissionReview.mode" other than "off" requires configVersion 12 or later');
    expect(() => withVersion(11, { mode: "observe", backend: "endpoint", endpoint: ENDPOINT }))
      .toThrow('"permissionReview.mode" other than "off" requires configVersion 12 or later');
    expect(withVersion(12, { mode: "auto", backend: "opencode", opencode: OPENCODE }).mode).toBe("auto");
  });

  test("loads an inactive version 5 policy without newer keys, using defaults", () => {
    expect(withVersion(5, { mode: "off", backend: "opencode", opencode: OPENCODE }).opencode).toEqual({
      ...OPENCODE,
      deadlineMs: 10_000,
      maxRequestBytes: null,
    });
    expect(withVersion(5, { mode: "off", backend: "endpoint", endpoint: ENDPOINT }).endpoint).toEqual({
      ...ENDPOINT,
      apiKeyFile: null,
      deadlineMs: 20_000,
      maxRequestBytes: null,
    });
  });

  test("rejects opencode.deadlineMs in version 5 and accepts it in version 6", () => {
    expect(() => withVersion(5, { mode: "off", backend: "opencode", opencode: { ...OPENCODE, deadlineMs: 5_000 } }))
      .toThrow('"permissionReview.opencode.deadlineMs" requires configVersion 6 or later');
    expect(withVersion(6, { mode: "off", backend: "opencode", opencode: { ...OPENCODE, deadlineMs: 5_000 } }).opencode)
      .toMatchObject({ deadlineMs: 5_000 });
  });

  test("rejects maxRequestBytes in version 7 and accepts it in version 8", () => {
    expect(() => withVersion(7, { mode: "off", backend: "opencode", opencode: { ...OPENCODE, maxRequestBytes: 64_000 } }))
      .toThrow('"permissionReview.opencode.maxRequestBytes" requires configVersion 8 or later');
    expect(() => withVersion(7, { mode: "off", backend: "endpoint", endpoint: { ...ENDPOINT, maxRequestBytes: 64_000 } }))
      .toThrow('"permissionReview.endpoint.maxRequestBytes" requires configVersion 8 or later');
    expect(withVersion(8, { mode: "off", backend: "opencode", opencode: { ...OPENCODE, maxRequestBytes: 64_000 } }).opencode)
      .toMatchObject({ maxRequestBytes: 64_000 });
    expect(withVersion(8, { mode: "off", backend: "endpoint", endpoint: { ...ENDPOINT, maxRequestBytes: 64_000 } }).endpoint)
      .toMatchObject({ maxRequestBytes: 64_000 });
  });
});
