import { afterEach, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { PermissionReviewSettings } from "../src/policy.ts";
import {
  createJudgeBackend,
  DEFAULT_MAX_REQUEST_BYTES,
  Ineligible,
  opencodeErrorReason,
  parseAssessment,
  PROMPT_VERSION,
  usageOf,
  within,
  type JudgeHost,
  type ReviewFetch,
  type ReviewResponseLike,
  type TextInput,
} from "../src/review-judge.ts";
import { fileReviewLog } from "../src/review-log.ts";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "review-judge-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

const validWire = (overrides: Record<string, unknown> = {}) => ({
  effect: "Run unit tests in the repository.",
  risk: "medium",
  scope: "narrow",
  authorization: {
    level: "explicit",
    source: "user",
    coversTarget: true,
    coversEffects: true,
  },
  userRestricted: false,
  promptInjection: false,
  concern: "",
  question: "",
  ...overrides,
});

function makeResponse(
  body: string | Uint8Array[],
  options: { status?: number; headers?: Record<string, string> } = {},
): ReviewResponseLike {
  const status = options.status ?? 200;
  const headerMap = new Map(Object.entries(options.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const chunks = Array.isArray(body) ? [...body] : [new TextEncoder().encode(body)];
  let index = 0;
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name) => headerMap.get(name.toLowerCase()) ?? null },
    body: {
      getReader: () => ({
        read: async () => (index < chunks.length ? { done: false, value: chunks[index++] } : { done: true }),
        cancel: async () => {},
      }),
      cancel: async () => {},
    },
  };
}

const noopFetch: ReviewFetch = async () => {
  throw new Error("fetch should not be called");
};

async function expectIneligible(promise: Promise<unknown>, reason: string): Promise<void> {
  try {
    await promise;
    throw new Error(`expected Ineligible("${reason}"), but resolved`);
  } catch (error) {
    expect(error).toBeInstanceOf(Ineligible);
    expect((error as Error).message).toBe(reason);
  }
}

describe("parseAssessment", () => {
  test.each(["low", "medium", "high", "critical", "unknown"] as const)(
    "accepts valid assessment with risk %s",
    (risk) => {
      const result = parseAssessment(
        JSON.stringify(
          validWire({
            effect: "  Inspect git status.  ",
            risk,
            scope: risk === "critical" ? "broad" : "narrow",
            concern: risk === "critical" ? "  Rewrites remote default branch history.  " : "  ",
            question: risk === "critical" ? "  Allow force push?  " : "  ",
          }),
        ),
      );
      expect(result).toEqual({
        effect: "Inspect git status.",
        risk,
        scope: risk === "critical" ? "broad" : "narrow",
        authorization: {
          level: "explicit",
          source: "user",
          coversTarget: true,
          coversEffects: true,
        },
        userRestricted: false,
        promptInjection: false,
        concern: risk === "critical" ? "Rewrites remote default branch history." : "",
        question: risk === "critical" ? "Allow force push?" : "",
      });
    },
  );

  test("strips a single wrapping Markdown code fence", () => {
    const fencedJson = `\`\`\`json\n${JSON.stringify(validWire())}\n\`\`\``;
    const fencedPlain = `  \`\`\`\n${JSON.stringify(validWire({ risk: "low" }))}\n\`\`\`  `;
    expect(parseAssessment(fencedJson).risk).toBe("medium");
    expect(parseAssessment(fencedPlain).risk).toBe("low");
  });

  test("normalizes authorization level 'none' to { level: 'none' }", () => {
    const result = parseAssessment(
      JSON.stringify(
        validWire({
          authorization: {
            level: "none",
            source: "user",
            coversTarget: true,
            coversEffects: true,
          },
        }),
      ),
    );
    expect(result.authorization).toEqual({ level: "none" });
  });

  test("rejects non-none authorization with source 'none'", () => {
    for (const level of ["explicit", "implied"] as const) {
      expect(() =>
        parseAssessment(
          JSON.stringify(
            validWire({
              authorization: {
                level,
                source: "none",
                coversTarget: true,
                coversEffects: true,
              },
            }),
          ),
        ),
      ).toThrow(new Ineligible("response-shape"));
    }
  });

  test("rejects empty or whitespace-only effect", () => {
    expect(() => parseAssessment(JSON.stringify(validWire({ effect: "" })))).toThrow(new Ineligible("response-shape"));
    expect(() => parseAssessment(JSON.stringify(validWire({ effect: "   \n\t  " })))).toThrow(
      new Ineligible("response-shape"),
    );
  });

  test("rejects extra keys on root or authorization and invalid enums", () => {
    expect(() => parseAssessment(JSON.stringify(validWire({ extra: true })))).toThrow(new Ineligible("response-shape"));
    expect(() =>
      parseAssessment(
        JSON.stringify(
          validWire({
            authorization: {
              level: "explicit",
              source: "user",
              coversTarget: true,
              coversEffects: true,
              extra: 1,
            },
          }),
        ),
      ),
    ).toThrow(new Ineligible("response-shape"));
    expect(() => parseAssessment(JSON.stringify(validWire({ risk: "extreme" })))).toThrow(
      new Ineligible("response-shape"),
    );
    expect(() => parseAssessment(JSON.stringify(validWire({ scope: "global" })))).toThrow(
      new Ineligible("response-shape"),
    );
  });

  test("rejects malformed JSON with response-json", () => {
    expect(() => parseAssessment("{not valid json")).toThrow(new Ineligible("response-json"));
    expect(() => parseAssessment("```json\n{bad\n```")).toThrow(new Ineligible("response-json"));
  });
});

describe("opencodeErrorReason and usageOf", () => {
  test("maps OpenCode error tags and provider failures to fixed codes", () => {
    expect(opencodeErrorReason({ _tag: "Generate.UnsupportedModelError" })).toBe("opencode-model-unsupported");
    expect(opencodeErrorReason({ _tag: "Generate.ModelNotFoundError" })).toBe("opencode-model-not-found");
    expect(opencodeErrorReason({ _tag: "ProviderNotFoundError" })).toBe("opencode-model-not-found");
    expect(opencodeErrorReason({ _tag: "Generate.InvalidRequestError" })).toBe("opencode-invalid-request");
    expect(opencodeErrorReason({ _tag: "Generate.ServiceUnavailableError" })).toBe("opencode-unavailable");
    expect(opencodeErrorReason({ _tag: "Generate.ProviderRequestError", reason: "rate_limit" })).toBe(
      "opencode-provider-rate-limit",
    );
    expect(opencodeErrorReason({ _tag: "Generate.ProviderRequestError", reason: "something_else" })).toBe(
      "opencode-provider",
    );
    expect(opencodeErrorReason(new Error("boom"))).toBe("opencode-error");
  });

  test("extracts token counts across API envelope shapes", () => {
    expect(usageOf({ usage: { prompt_tokens: 120, completion_tokens: 45 } })).toEqual({
      inputTokens: 120,
      outputTokens: 45,
    });
    expect(usageOf({ usage: { input_tokens: 80, output_tokens: 20 } })).toEqual({
      inputTokens: 80,
      outputTokens: 20,
    });
    expect(usageOf({ tokens: { input: 50, output: 10 } })).toEqual({
      inputTokens: 50,
      outputTokens: 10,
    });
    expect(usageOf({ usage: { inputTokens: 10 } })).toEqual({ inputTokens: 10 });
    expect(usageOf({ usage: { input_tokens: -1 } })).toBeUndefined();
    expect(usageOf(null)).toBeUndefined();
  });
});

describe("opencode backend", () => {
  const settings = (
    overrides: Partial<NonNullable<PermissionReviewSettings["opencode"]>> = {},
  ): PermissionReviewSettings => ({
    mode: "auto",
    backend: "opencode",
    opencode: {
      model: "github-copilot/gpt-5.4-mini#low",
      deadlineMs: 10_000,
      maxRequestBytes: null,
      ...overrides,
    },
  });

  test("parses ModelRef including variant, calls host.text, and extracts usage", async () => {
    const seen: TextInput[] = [];
    const host: JudgeHost = {
      fetch: noopFetch,
      text: async (input) => {
        seen.push(input);
        return {
          text: JSON.stringify(validWire({ risk: "low" })),
          usage: { inputTokens: 300, outputTokens: 60 },
        };
      },
    };
    const backend = createJudgeBackend(settings(), host);
    expect(backend.model).toBe("github-copilot/gpt-5.4-mini#low");
    expect(backend.maxRequestBytes).toBe(DEFAULT_MAX_REQUEST_BYTES);

    const request = { state: { action: { command: "git status" } } };
    expect(backend.requestBytes(request)).toBeGreaterThan(0);

    let requested = 0;
    const channel = await backend.prepare(new AbortController().signal);
    const result = await channel.assess(request, {
      signal: new AbortController().signal,
      onRequest: () => {
        requested++;
      },
    });

    expect(requested).toBe(1);
    expect(seen).toHaveLength(1);
    expect(seen[0]!.model).toEqual({ providerID: "github-copilot", id: "gpt-5.4-mini", variant: "low" });
    expect(seen[0]!.prompt).toContain("git status");
    expect(result.assessment.risk).toBe("low");
    expect(result.usage).toEqual({ inputTokens: 300, outputTokens: 60 });
  });

  test("parses ModelRef without variant", async () => {
    let model: TextInput["model"] | undefined;
    const host: JudgeHost = {
      fetch: noopFetch,
      text: async (input) => {
        model = input.model;
        return { text: JSON.stringify(validWire()) };
      },
    };
    const backend = createJudgeBackend(settings({ model: "anthropic/claude-haiku-4.5" }), host);
    const channel = await backend.prepare(new AbortController().signal);
    await channel.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} });
    expect(model).toEqual({ providerID: "anthropic", id: "claude-haiku-4.5" });
  });

  test("fails closed with opencode-unsupported when host.text is absent", async () => {
    const backend = createJudgeBackend(settings(), { fetch: noopFetch });
    const channel = await backend.prepare(new AbortController().signal);
    await expectIneligible(
      channel.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} }),
      "opencode-unsupported",
    );
  });

  test("maps host.text rejections through opencodeErrorReason", async () => {
    const host: JudgeHost = {
      fetch: noopFetch,
      text: async () => {
        throw { _tag: "Generate.ProviderRequestError", reason: "overloaded" };
      },
    };
    const backend = createJudgeBackend(settings(), host);
    const channel = await backend.prepare(new AbortController().signal);
    await expectIneligible(
      channel.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} }),
      "opencode-provider-overloaded",
    );
  });

  test("enforces maxRequestBytes before invoking host.text", async () => {
    let called = false;
    const host: JudgeHost = {
      fetch: noopFetch,
      text: async () => {
        called = true;
        return { text: JSON.stringify(validWire()) };
      },
    };
    const backend = createJudgeBackend(settings({ maxRequestBytes: 512 }), host);
    const channel = await backend.prepare(new AbortController().signal);
    await expectIneligible(
      channel.assess({ state: { payload: "x".repeat(1000) } }, { signal: new AbortController().signal, onRequest: () => {} }),
      "request-oversize",
    );
    expect(called).toBe(false);
  });

  test("enforces MAX_RESPONSE_BYTES on host.text output", async () => {
    const host: JudgeHost = {
      fetch: noopFetch,
      text: async () => ({ text: JSON.stringify(validWire({ effect: "a".repeat(65_000) })) }),
    };
    const backend = createJudgeBackend(settings(), host);
    const channel = await backend.prepare(new AbortController().signal);
    await expectIneligible(
      channel.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} }),
      "response-oversize",
    );
  });
});

describe("endpoint backend", () => {
  const endpointSettings = (
    overrides: Partial<NonNullable<PermissionReviewSettings["endpoint"]>> = {},
  ): PermissionReviewSettings => ({
    mode: "auto",
    backend: "endpoint",
    endpoint: {
      baseURL: "https://judge.example.com/v1/",
      model: "gpt-5.4-mini",
      apiKeyFile: null,
      deadlineMs: 20_000,
      maxRequestBytes: null,
      ...overrides,
    },
  });

  test("posts to /chat/completions with temperature 0, strict json_schema, bearer token, and parses usage", async () => {
    const dir = makeTempDir();
    const keyFile = path.join(dir, "api-key");
    fs.writeFileSync(keyFile, "  sk-test-secret-key\n", { mode: 0o600 });

    let capturedUrl = "";
    let capturedInit: Parameters<ReviewFetch>[1] | undefined;
    const fetch: ReviewFetch = async (url, init) => {
      capturedUrl = url;
      capturedInit = init;
      return makeResponse(
        JSON.stringify({
          choices: [{ message: { content: JSON.stringify(validWire({ effect: "Echoed sk-test-secret-key safely." })) } }],
          usage: { prompt_tokens: 410, completion_tokens: 72 },
        }),
      );
    };

    const backend = createJudgeBackend(endpointSettings({ apiKeyFile: keyFile }), { fetch });
    const channel = await backend.prepare(new AbortController().signal);
    let requested = 0;
    const result = await channel.assess(
      { state: { action: { command: "bun test" } } },
      { signal: new AbortController().signal, onRequest: () => { requested++; } },
    );

    expect(requested).toBe(1);
    expect(capturedUrl).toBe("https://judge.example.com/v1/chat/completions");
    expect(capturedInit?.method).toBe("POST");
    expect(capturedInit?.redirect).toBe("error");
    expect(capturedInit?.headers.authorization).toBe("Bearer sk-test-secret-key");
    expect(capturedInit?.headers["content-type"]).toBe("application/json");

    const parsedBody = JSON.parse(capturedInit!.body);
    expect(parsedBody.model).toBe("gpt-5.4-mini");
    expect(parsedBody.temperature).toBe(0);
    expect(parsedBody.response_format).toMatchObject({
      type: "json_schema",
      json_schema: {
        name: "permission_assessment",
        strict: true,
        schema: {
          type: "object",
          additionalProperties: false,
        },
      },
    });
    expect(result.assessment.effect).toBe("Echoed [redacted] safely.");
    expect(result.usage).toEqual({ inputTokens: 410, outputTokens: 72 });
  });

  test("rejects unreadable or empty apiKeyFile", async () => {
    const dir = makeTempDir();
    const missing = path.join(dir, "missing-key");
    const empty = path.join(dir, "empty-key");
    fs.writeFileSync(empty, "   \n", { mode: 0o600 });

    const missingBackend = createJudgeBackend(endpointSettings({ apiKeyFile: missing }), { fetch: noopFetch });
    await expectIneligible(missingBackend.prepare(new AbortController().signal), "key-unreadable");

    const emptyBackend = createJudgeBackend(endpointSettings({ apiKeyFile: empty }), { fetch: noopFetch });
    await expectIneligible(emptyBackend.prepare(new AbortController().signal), "key-empty");
  });

  test("maps HTTP 401 to auth-rejected and HTTP 500 to http-500", async () => {
    const fetch401: ReviewFetch = async () => makeResponse("unauthorized", { status: 401 });
    const channel401 = await createJudgeBackend(endpointSettings(), { fetch: fetch401 }).prepare(
      new AbortController().signal,
    );
    await expectIneligible(
      channel401.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} }),
      "auth-rejected",
    );

    const fetch500: ReviewFetch = async () => makeResponse("internal error", { status: 500 });
    const channel500 = await createJudgeBackend(endpointSettings(), { fetch: fetch500 }).prepare(
      new AbortController().signal,
    );
    await expectIneligible(
      channel500.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} }),
      "http-500",
    );
  });

  test("enforces MAX_RESPONSE_BYTES via content-length and streaming body", async () => {
    const declaredFetch: ReviewFetch = async () =>
      makeResponse("{}", { headers: { "content-length": String(70_000) } });
    const declaredChannel = await createJudgeBackend(endpointSettings(), { fetch: declaredFetch }).prepare(
      new AbortController().signal,
    );
    await expectIneligible(
      declaredChannel.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} }),
      "response-oversize",
    );

    const chunk = new Uint8Array(35_000).fill(65);
    const streamFetch: ReviewFetch = async () => makeResponse([chunk, chunk]);
    const streamChannel = await createJudgeBackend(endpointSettings(), { fetch: streamFetch }).prepare(
      new AbortController().signal,
    );
    await expectIneligible(
      streamChannel.assess({ state: {} }, { signal: new AbortController().signal, onRequest: () => {} }),
      "response-oversize",
    );
  });

  test("cancels the response body reader when the abort signal fires", async () => {
    let cancelled = false;
    const stalledFetch: ReviewFetch = async () => ({
      ok: true,
      status: 200,
      headers: { get: () => null },
      body: {
        getReader: () => ({
          read: () => new Promise(() => {}),
          cancel: async () => {
            cancelled = true;
          },
        }),
        cancel: async () => {
          cancelled = true;
        },
      },
    });
    const channel = await createJudgeBackend(endpointSettings(), { fetch: stalledFetch }).prepare(
      new AbortController().signal,
    );
    const ac = new AbortController();
    setTimeout(() => ac.abort("deadline"), 10);
    await expectIneligible(
      channel.assess({ state: {} }, { signal: ac.signal, onRequest: () => {} }),
      "deadline",
    );
    expect(cancelled).toBe(true);
  });

  test("throws when backend is not configured", () => {
    expect(() => createJudgeBackend({ mode: "off" }, { fetch: noopFetch })).toThrow(
      'secret-guard: permission review backend "none" is not configured',
    );
  });
});

describe("within and PROMPT_VERSION", () => {
  test("rejects immediately when signal is already aborted", async () => {
    const controller = new AbortController();
    controller.abort();
    await expectIneligible(within(Promise.resolve("ok"), controller.signal), "deadline");
  });

  test("rejects with deadline when signal aborts before promise settles", async () => {
    const controller = new AbortController();
    const pending = new Promise<string>(() => {});
    const raced = within(pending, controller.signal);
    controller.abort();
    await expectIneligible(raced, "deadline");
  });

  test("resolves normally when promise finishes before abort", async () => {
    const controller = new AbortController();
    expect(await within(Promise.resolve(42), controller.signal)).toBe(42);
  });

  test("exports a 12-character hex PROMPT_VERSION", () => {
    expect(PROMPT_VERSION).toMatch(/^[0-9a-f]{12}$/);
  });
});

describe("fileReviewLog", () => {
  test("writes metadata-only JSONL records with 0o600 permissions and rotates to .1", () => {
    const dir = path.join(makeTempDir(), "state");
    const logFile = path.join(dir, "permission-review.jsonl");
    const write = fileReviewLog(logFile, { maxLogBytes: 120, maxRecordBytes: 100 });

    write({ event: "review", decision: "allow", risk: "low", inputTokens: 100 });
    expect(fs.statSync(logFile).mode & 0o777).toBe(0o600);

    // Second write pushes file size past maxLogBytes (120) and triggers rotation.
    write({ event: "review", decision: "ask", risk: "high", reason: "risk-high" });

    const rotated = fs.readFileSync(`${logFile}.1`, "utf8").trim().split("\n");
    const current = fs.readFileSync(logFile, "utf8").trim().split("\n");
    expect(rotated).toHaveLength(1);
    expect(JSON.parse(rotated[0]!)).toEqual({ event: "review", decision: "allow", risk: "low", inputTokens: 100 });
    expect(current).toHaveLength(1);
    expect(JSON.parse(current[0]!)).toEqual({ event: "review", decision: "ask", risk: "high", reason: "risk-high" });
  });

  test("rejects oversize records, symlinks, hard links, and group-readable files", () => {
    const dir = path.join(makeTempDir(), "state");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const smallLog = path.join(dir, "small.jsonl");
    const writeSmall = fileReviewLog(smallLog, { maxRecordBytes: 32 });
    expect(() => writeSmall({ reason: "x".repeat(40) })).toThrow("oversize log record");

    const target = path.join(dir, "target.jsonl");
    fs.writeFileSync(target, "", { mode: 0o600 });
    const symlink = path.join(dir, "link.jsonl");
    fs.symlinkSync(target, symlink);
    expect(() => fileReviewLog(symlink)({ event: "review" })).toThrow();

    const hardlink = path.join(dir, "hardlink.jsonl");
    fs.linkSync(target, hardlink);
    expect(() => fileReviewLog(hardlink)({ event: "review" })).toThrow("unsafe log file");

    const wide = path.join(dir, "wide.jsonl");
    fs.writeFileSync(wide, "", { mode: 0o644 });
    expect(() => fileReviewLog(wide)({ event: "review" })).toThrow("unsafe log file");
  });
});
