/**
 * Cold-start latency benchmark for the shell wrapper (`bin/opencode-secret-guard`)
 * and its Bun policy resolver (`lib/cli.ts --resolve`).
 *
 * Usage:
 *   bun scripts/bench-wrapper.ts [--iterations=20] [--json]
 *
 * Set `SECRET_GUARD_WRAPPER`, `SECRET_GUARD_BUN`, and
 * `OPENCODE_SECRET_GUARD_CONFIG` to target an installed Nix package; defaults
 * fall back to this repository checkout.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

interface Stats {
  readonly name: string;
  readonly iterations: number;
  readonly minMs: number;
  readonly p50Ms: number;
  readonly meanMs: number;
  readonly p95Ms: number;
  readonly maxMs: number;
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index]!;
}

function summarize(name: string, samples: readonly number[]): Stats {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, value) => acc + value, 0);
  return {
    name,
    iterations: sorted.length,
    minMs: sorted[0] ?? 0,
    p50Ms: percentile(sorted, 50),
    meanMs: sorted.length ? sum / sorted.length : 0,
    p95Ms: percentile(sorted, 95),
    maxMs: sorted[sorted.length - 1] ?? 0,
  };
}

function measure(
  name: string,
  argv: string[],
  env: Record<string, string | undefined>,
  cacheDir: string,
  iterations: number,
): Stats | { readonly name: string; readonly skipped: string } {
  const resetCache = () => {
    fs.rmSync(cacheDir, { recursive: true, force: true });
    fs.mkdirSync(cacheDir, { recursive: true });
  };

  // Warm up OS file cache once and verify the command succeeds before timing.
  resetCache();
  const probe = Bun.spawnSync(argv, { env, stdout: "pipe", stderr: "pipe" });
  if (probe.exitCode !== 0) {
    const stderr = new TextDecoder().decode(probe.stderr).trim();
    return { name, skipped: stderr || `exit ${probe.exitCode}` };
  }

  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    // Clear cached sandbox profiles outside the timer so every sample measures cold resolution.
    resetCache();
    const start = performance.now();
    const run = Bun.spawnSync(argv, { env, stdout: "ignore", stderr: "ignore" });
    const elapsed = performance.now() - start;
    if (run.exitCode !== 0) {
      return { name, skipped: `failed on iteration ${i + 1} with exit ${run.exitCode}` };
    }
    samples.push(elapsed);
  }
  return summarize(name, samples);
}

const args = process.argv.slice(2);
const json = args.includes("--json");
const iterArg = args.find((arg) => arg.startsWith("--iterations="));
const iterations = iterArg ? Math.max(1, Number.parseInt(iterArg.slice("--iterations=".length), 10) || 20) : 20;

const repoRoot = path.resolve(import.meta.dir, "..");
const wrapper = process.env.SECRET_GUARD_WRAPPER ?? path.join(repoRoot, "bin", "opencode-secret-guard");
const resolver =
  process.env.SECRET_GUARD_RESOLVER ??
  (fs.existsSync(path.resolve(path.dirname(wrapper), "../lib/cli.ts"))
    ? path.resolve(path.dirname(wrapper), "../lib/cli.ts")
    : path.join(repoRoot, "src", "cli.ts"));
const bunBin = process.env.SECRET_GUARD_BUN ?? process.execPath;
const config = process.env.OPENCODE_SECRET_GUARD_CONFIG ?? path.join(repoRoot, "policy", "default.json");

const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "sg-bench-"));
const env: Record<string, string | undefined> = {
  ...process.env,
  XDG_CACHE_HOME: cacheDir,
  SECRET_GUARD_BUN: bunBin,
  OPENCODE_SECRET_GUARD_CONFIG: config,
};

let results: Array<Stats | { readonly name: string; readonly skipped: string }>;
try {
  results = [
    measure("resolver-strict", [bunBin, resolver, "--resolve", "true"], env, cacheDir, iterations),
    measure("resolver-git", [bunBin, resolver, "--resolve", "git --version"], env, cacheDir, iterations),
    measure("wrapper-strict", [wrapper, "-c", "true"], env, cacheDir, iterations),
    measure("wrapper-git", [wrapper, "-c", "git --version"], env, cacheDir, iterations),
  ];
} finally {
  fs.rmSync(cacheDir, { recursive: true, force: true });
}

if (json) {
  console.log(JSON.stringify({ platform: process.platform, arch: process.arch, iterations, results }, null, 2));
} else {
  console.log(`Shell wrapper cold-start benchmark (${process.platform}/${process.arch}, n=${iterations})`);
  for (const row of results) {
    if ("skipped" in row) {
      console.log(`  ${row.name.padEnd(16)} skipped (${row.skipped})`);
      continue;
    }
    console.log(
      `  ${row.name.padEnd(16)} min=${row.minMs.toFixed(1)}ms  p50=${row.p50Ms.toFixed(1)}ms  mean=${row.meanMs.toFixed(1)}ms  p95=${row.p95Ms.toFixed(1)}ms  max=${row.maxMs.toFixed(1)}ms`,
    );
  }
}
