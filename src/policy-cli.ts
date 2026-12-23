import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { shellWords } from "./command-policy.ts";
import { findRepoRoot } from "./gitignore.ts";
import { loadConfig, loadPolicyCliConfig, repositoryPolicyDirectory } from "./policy.ts";
import { policyFileStats, readRules, repositoryPolicyPath } from "./repository-policy.ts";

function main(args: string[]) {
  const [command] = args;
  if (args.length !== 1 || (command !== "policy-path" && command !== "policy-edit")) {
    throw new Error("usage: secret-guard policy-path | policy-edit");
  }
  const config = command === "policy-path" ? loadPolicyCliConfig() : loadConfig();
  if (config.mode !== "shell+files") throw new Error("repository policies require shell+files mode");
  const root = findRepoRoot(process.cwd());
  const file = root && repositoryPolicyPath(config.tools.git, root, { requireIdentity: true });
  if (!file) throw new Error("run this in a Git checkout or a registered linked worktree");
  console.log(file);
  if (command === "policy-path") return;

  const [editor, ...flags] = shellWords(process.env.VISUAL || process.env.EDITOR || "vi") ?? [];
  if (!editor) throw new Error("set VISUAL or EDITOR to a valid editor command");
  const directory = repositoryPolicyDirectory();
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  if (!fs.lstatSync(directory).isDirectory()) throw new Error(`expected a directory, not a link: ${directory}`);
  if (!policyFileStats(file)) {
    const template = { artifactAllowlist: [], trackedSourceFiles: [] };
    fs.writeFileSync(file, JSON.stringify(template, null, 2) + "\n", { flag: "wx", mode: 0o600 });
  }
  const result = spawnSync(editor, [...flags, file], { stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${editor} failed`);
  readRules(file);
}

try {
  main(process.argv.slice(2));
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`secret-guard: ${message.replace(/^secret-guard: /, "")}`);
  process.exitCode = 1;
}
