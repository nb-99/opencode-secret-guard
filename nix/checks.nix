{ pkgs, package }:

let
  packageJson = builtins.fromJSON (builtins.readFile ../package.json);
  packageLock = builtins.fromJSON (builtins.readFile ../package-lock.json);
  zod = pkgs.callPackage ./zod.nix { };
  tuiTypes = pkgs.callPackage ./tui-types.nix { };
  testPolicy = import ./test-policy.nix { inherit pkgs; };

  typesNodeVersion = packageJson.devDependencies."@types/node";
  typesNodeLock = packageLock.packages."node_modules/@types/node";
  typesNodeUrl = "https://registry.npmjs.org/@types/node/-/node-${typesNodeVersion}.tgz";

  # @opencode-ai/plugin is deliberately absent — see the comment in src/index.ts.
  typesNode =
    assert pkgs.lib.assertMsg (
      typesNodeLock.version == typesNodeVersion
    ) "@types/node versions in package.json and package-lock.json differ";
    assert pkgs.lib.assertMsg (
      typesNodeLock.resolved == typesNodeUrl
    ) "@types/node in package-lock.json does not resolve from the npm registry";
    pkgs.fetchurl {
      url = typesNodeUrl;
      hash = typesNodeLock.integrity;
    };
in
{
  # 40 KB of security-critical TypeScript, otherwise checked by nothing but the
  # tests that happen to execute a given branch.
  typecheck =
    pkgs.runCommand "secret-guard-typecheck"
      {
        nativeBuildInputs = [ pkgs.typescript ];
      }
      ''
        # nixpkgs is authoritative for the compiler; package.json names it so
        # `bun install && bun run typecheck` works outside Nix. Assert they
        # agree: unchecked, that field can claim any version — a Dependabot
        # bump to TypeScript 7 passed CI green while the build still used 5.9.
        expected="${packageJson.devDependencies.typescript}"
        actual="$(tsc --version | cut -d' ' -f2)"
        if [ "$expected" != "$actual" ]; then
          echo "package.json pins typescript $expected, but this build uses $actual." >&2
          echo "nixpkgs decides the version; set package.json to $actual." >&2
          exit 1
        fi

        cp -r ${../src} src
        cp ${../tsconfig.json} tsconfig.json
        mkdir -p node_modules/@types/node
        ln -s ${zod} node_modules/zod
        mkdir -p node_modules/@opentui
        ln -s ${tuiTypes.core} node_modules/@opentui/core
        ln -s ${tuiTypes.solid} node_modules/@opentui/solid
        ln -s ${tuiTypes.solidJs} node_modules/solid-js
        tar -xzf ${typesNode} -C node_modules/@types/node --strip-components=1
        tsc --noEmit
        touch $out
      '';

  # Pure unit tests. A fake backend stands in for the host's sandbox, so both
  # modes are tested on every system. The kernel suite cannot apply a sandbox
  # inside the Nix build sandbox; run `nix run .#integration` for it.
  unit =
    pkgs.runCommand "secret-guard-unit"
      {
        nativeBuildInputs = [
          pkgs.bash
          pkgs.bun
          pkgs.git
        ];
      }
      ''
        # One level down, as installed (<package>/lib): the package directory
        # is tamper-protected, and at the build root it would swallow the
        # fixtures the tests create under $TMPDIR.
        mkdir -p pkg
        cp -r ${../src} pkg/src
        cp -r ${../tests} pkg/tests
        cp -r ${../policy} pkg/policy
        mkdir -p pkg/bin
        ln -s ${package}/bin/path-lookup pkg/bin/path-lookup
        ln -s ${package}/bin/cleanup-worker pkg/bin/cleanup-worker
        ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
          ln -s ${package}/bin/secret-guard-launch pkg/bin/secret-guard-launch
        ''}
        cp ${../bin/opencode-secret-guard} pkg/bin/opencode-secret-guard
        mkdir -p node_modules
        ln -s ${zod} node_modules/zod
        ln -s ${tuiTypes.solidJs} node_modules/solid-js
        export HOME="$TMPDIR"
        export OPENCODE_SECRET_GUARD_CONFIG=${testPolicy}
        git config --global user.email test@example.com
        git config --global user.name test
        bun test pkg/tests/*.test.ts
        touch $out
      '';

  # The shipped default policy must satisfy the validator it is written for.
  # Without this, a typo in a pattern would only surface on a user's machine.
  policy =
    pkgs.runCommand "secret-guard-default-policy"
      {
        nativeBuildInputs = [ pkgs.bun ];
      }
      ''
        cp -r ${../src} src
        bun -e '
          const { loadConfig } = await import("./src/policy.ts");
          const config = loadConfig("${../policy/default.json}", "/home/example");
          if (config.mode !== "shell+files") throw new Error("default policy must be shell+files");
          if (config.secretPatterns.length === 0) throw new Error("default policy has no patterns");
          if (config.tools.git !== "/usr/bin/git") throw new Error("default policy must name the system git");
          for (const root of [...config.denyRoots, ...config.exemptRoots]) {
            if (!root.startsWith("/home/example")) {
              throw new Error("default policy must not name a real home: " + root);
            }
          }
        '
        touch $out
      '';

  shell = pkgs.runCommand "secret-guard-shellcheck" { nativeBuildInputs = [ pkgs.shellcheck ]; } ''
    shellcheck --severity=warning ${../bin/opencode-secret-guard} ${../tests/sandbox.test.sh}
    touch $out
  '';

  # The Home Manager module's `extra*` options are merged by nix/merge-policy.nix.
  # Evaluate a representative set of additions and run the result through the
  # validator, so a merge that produces an unloadable policy fails here rather
  # than at a user's next `home-manager switch`.
  merge =
    let
      mergePolicy = import ./merge-policy.nix { inherit (pkgs) lib; };
      merged = mergePolicy {
        defaultPolicy = builtins.fromJSON (builtins.readFile ../policy/default.json);
        mode = "shell+files";
        gitPath = "${pkgs.git}/bin/git";
        extraSecretPatterns = [ "/api-specs/private/" ];
        extraSecretExceptions = [ "/obfuscator\\.go$" ];
        extraArtifactAllowlist = [ ".zig-cache" ];
        extraSecretPrintingCommands = [
          {
            binary = "pass";
            args = [ "show" ];
          }
        ];
        removeSecretPrintingCommands = [
          {
            binary = "terraform";
            args = [
              "show"
              "-json"
            ];
          }
          { binary = "sops"; }
        ];
        extraRelaxationGroups = {
          monitor = {
            trustedExecutables = [ "${package}/bin/opencode-secret-guard" ];
            readOnly = true;
            allowPaths = [ ".config/gh/hosts.yml" ];
          };
          oci.binaries = [ "ko" ];
          vault = {
            binaries = [ "vault" ];
            allowPaths = [ ".vault-token" ];
          };
        };
        settings.denyRoots = [
          "~/.config/secrets"
          "~/vault"
        ];
        extraWriteProtectedRoots = [
          "/opt/homebrew/Cellar/opencode"
          "~/Applications/OpenCode.app"
        ];
        permissionReview = {
          confidenceThreshold = 0.95;
          # The module passes unset blocks as null; they must not reach the policy.
          opencode = null;
        };
      };
      mergedFile = pkgs.writeText "merged-policy.json" (builtins.toJSON merged);
      # A settings value for a key with its own option would disagree with that option.
      rejects =
        settings:
        !(builtins.tryEval (
          builtins.toJSON (mergePolicy {
            defaultPolicy = builtins.fromJSON (builtins.readFile ../policy/default.json);
            mode = "shell+files";
            gitPath = "/usr/bin/git";
            inherit settings;
          })
        )).success;
    in
    assert rejects { mode = "files-only"; };
    assert rejects { permissionReview.mode = "auto"; };
    pkgs.runCommand "secret-guard-merge-policy" { nativeBuildInputs = [ pkgs.bun ]; } ''
      cp -r ${../src} src
      bun -e '
        const { loadConfig } = await import("./src/policy.ts");
        const config = loadConfig("${mergedFile}", "/home/example");
        const assert = (ok, message) => { if (!ok) throw new Error(message); };
        assert(config.tools.git === "${pkgs.git}/bin/git", "gitPath not applied");
        assert(config.secretPatterns.includes("/\\.env$"), "default patterns lost");
        assert(config.secretPatterns.at(-1) === "/api-specs/private/", "extra pattern not appended");
        assert(config.secretExceptions.at(-1) === "/obfuscator\\.go$", "extra exception not appended");
        assert(config.artifactAllowlist.at(-1) === ".zig-cache", "extra artefact not appended");
        assert(config.secretPrintingCommands.at(-1).binary === "pass", "extra printing command not appended");
        const printing = (binary) => config.secretPrintingCommands.filter((rule) => rule.binary === binary);
        assert(printing("terraform").length === 1, "the named terraform rule was not the only one removed");
        assert(printing("terraform")[0].args[0] === "output", "the wrong terraform rule was removed");
        assert(printing("sops").length === 0, "an empty args list must remove every rule for the binary");
        assert(printing("gh").length === 1, "unrelated printing rules were dropped");
        assert(config.relaxationGroups.oci.binaries.includes("docker"), "default oci binaries lost");
        assert(config.relaxationGroups.oci.binaries.includes("ko"), "oci addition not merged");
        assert(config.relaxationGroups.monitor.readOnly && config.relaxationGroups.monitor.trustedExecutables[0] === "${package}/bin/opencode-secret-guard", "monitor pin lost");
        assert(config.relaxationGroups.vault.binaries[0] === "vault", "new group not created");
        assert(config.relaxationGroups.vault.allowEnvironment.length === 0, "new group missing defaults");
        assert(config.denyRoots.length === 2 && config.denyRoots[1] === "/home/example/vault", "settings override not applied");
        assert(JSON.stringify(config.writeProtectedRoots) ===
          JSON.stringify(["/opt/homebrew/Cellar/opencode", "/home/example/Applications/OpenCode.app"]),
          "extra write-protected roots not appended or not expanded");
        const review = config.permissionReview;
        assert(review.mode === "off" && review.confidenceThreshold === 0.95 && review.logPayloads === false, "permissionReview settings not decoded");
      '
      touch $out
    '';

  # Evaluates the Home Manager module itself, with stubs for the Home
  # Manager options it sets, and loads the policy it writes. The merge check
  # above cannot see option types or the module's assertions.
  module =
    let
      inherit (pkgs) lib;
      evaluate =
        guard:
        (lib.evalModules {
          modules = [
            (import ./hm-module.nix {
              packages.${pkgs.stdenv.hostPlatform.system}.opencode-secret-guard = package;
            })
            {
              options.assertions = lib.mkOption {
                type = lib.types.listOf lib.types.attrs;
                default = [ ];
              };
              options.xdg.configFile = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = { };
              };
              options.home.packages = lib.mkOption { type = lib.types.listOf lib.types.package; };
              config._module.args.pkgs = pkgs;
              # files-only, so the macOS assertion holds on every check platform.
              config.programs.opencode-secret-guard = {
                enable = true;
                mode = "files-only";
              }
              // guard;
            }
          ];
        }).config;
      failed = config: lib.any (entry: !entry.assertion) config.assertions;
      # Option type errors are thrown when the value is read, not asserted.
      rejected =
        guard:
        !(builtins.tryEval (
          builtins.deepSeq (evaluate guard).programs.opencode-secret-guard.permissionReview true
        )).success;
      policyOf = config: config.programs.opencode-secret-guard.policyFile;
      plain = evaluate { };
      guarded = evaluate { mode = "shell+files"; };
      opencodeV9 = evaluate {
        settings.configVersion = 9;
        permissionReview = {
          backend = "opencode";
          opencode.model = "opencode/jev-1.13-free";
        };
      };
      endpointReview = {
        mode = "observe";
        backend = "endpoint";
        endpoint = {
          baseURL = "http://127.0.0.1:11434/v1";
          model = "local-judge";
          apiKeyFile = "~/.config/secrets/judge";
        };
      };
      endpoint = evaluate { permissionReview = endpointReview; };
      endpointDecisions = evaluate {
        permissionReview = endpointReview // {
          endpoint = endpointReview.endpoint // {
            api = "decisions";
          };
        };
      };
      endpointSystemOne = evaluate {
        permissionReview = endpointReview // {
          endpoint = endpointReview.endpoint // {
            api = "systemone";
          };
        };
      };
      opencodeText = evaluate {
        permissionReview = {
          mode = "auto";
          backend = "opencode";
          toasts = "all";
          restrictionScreen = false;
          opencode = {
            model = "github-copilot/gpt-6-luna#low";
            complexModel = "github-copilot/claude-haiku-5.5#low";
            api = "text";
            deadlineMs = 15000;
            maxRequestBytes = 64000;
          };
        };
      };
    in
    assert !failed plain;
    assert plain.home.packages == [ ];
    assert builtins.length guarded.home.packages == 1;
    assert !failed endpoint;
    assert !failed endpointDecisions;
    assert !failed endpointSystemOne;
    assert !failed opencodeText;
    assert failed (evaluate {
      permissionReview.backend = "opencode";
    });
    assert failed (evaluate {
      permissionReview.opencode.model = "opencode/jev-1.13-free";
    });
    assert
      !rejected {
        permissionReview = {
          backend = "opencode";
          opencode = {
            model = "github-copilot/gpt-6-luna";
            api = "text";
            deadlineMs = 30000;
          };
        };
      };
    assert rejected {
      permissionReview = {
        backend = "opencode";
        opencode = {
          model = "github-copilot/gpt-6-luna";
          api = "text";
          deadlineMs = 30001;
        };
      };
    };
    assert rejected { permissionReview.toasts = "none"; };
    assert rejected {
      permissionReview = {
        backend = "endpoint";
        endpoint = endpointReview.endpoint // {
          maxRequestBytes = 1000;
        };
      };
    };
    pkgs.runCommand "secret-guard-module" { nativeBuildInputs = [ pkgs.bun ]; } ''
      test -x ${builtins.head guarded.home.packages}/bin/secret-guard
      cp -r ${../src} src
      bun -e '
        const { loadConfig } = await import("./src/policy.ts");
        const assert = (ok, message) => { if (!ok) throw new Error(message); };
        const review = (file) => JSON.stringify(loadConfig(file, "/home/example").permissionReview);
        assert(review("${policyOf plain}") ===
          JSON.stringify({ mode: "off", logPayloads: false, confidenceThreshold: 0.9, backend: "jev", toasts: "attention", restrictionScreen: true }),
          "default review settings changed");
        const endpoint = (api) => JSON.stringify({
          mode: "observe", logPayloads: false, confidenceThreshold: 0.9, backend: "endpoint", toasts: "attention", restrictionScreen: true,
          endpoint: { baseURL: "http://127.0.0.1:11434/v1", model: "local-judge",
            apiKeyFile: "/home/example/.config/secrets/judge", deadlineMs: 20000, api, maxRequestBytes: null },
        });
        assert(review("${policyOf endpoint}") === endpoint("text"), "endpoint review settings not written");
        assert(review("${policyOf endpointDecisions}") === endpoint("decisions"), "endpoint decisions API not written");
        assert(review("${policyOf endpointSystemOne}") === endpoint("systemone"), "endpoint System One API not written");
        assert(JSON.parse(review("${policyOf opencodeV9}")).opencode.model === "opencode/jev-1.13-free", "version 9 review settings changed");
        assert(review("${policyOf opencodeText}") === JSON.stringify({
          mode: "auto", logPayloads: false, confidenceThreshold: 0.9, backend: "opencode", toasts: "all", restrictionScreen: false,
          opencode: { model: "github-copilot/gpt-6-luna#low", complexModel: "github-copilot/claude-haiku-5.5#low",
            api: "text", deadlineMs: 15000, maxRequestBytes: 64000 },
        }), "opencode text API, toasts, screen or request limit not written");
      '
      touch $out
    '';

  # The kernel suite cannot run in a Nix build, so a helper it resolves through
  # REPO_ROOT can go missing and only fail on a developer's machine — which is
  # exactly what happened when the tests moved out of tests/secret-guard/.
  # shellcheck does not resolve paths, so check them here.
  paths = pkgs.runCommand "secret-guard-test-paths" { nativeBuildInputs = [ pkgs.ripgrep ]; } ''
    cp -r ${../tests} tests
    missing=0
    while read -r reference; do
      if [[ ! -e "$reference" ]]; then
        echo "sandbox.test.sh references a missing path: $reference" >&2
        missing=1
      fi
    done < <(rg -o --no-filename '\$REPO_ROOT/[A-Za-z0-9_./-]+' tests/sandbox.test.sh |
      sed "s|\$REPO_ROOT/||" | sort -u)
    [[ "$missing" -eq 0 ]]
    touch $out
  '';

  # Proves the installed layout is what the plugin's own shell check expects:
  # <package>/bin/opencode-secret-guard beside <package>/lib.
  layout = pkgs.runCommand "secret-guard-layout" { nativeBuildInputs = [ pkgs.bun ]; } ''
    test -x ${package}/bin/opencode-secret-guard
    export XDG_CONFIG_HOME="$TMPDIR/config"
    export OPENCODE_SECRET_GUARD_CONFIG=${testPolicy}
    ${pkgs.git}/bin/git init -q checkout
    echo 'preload = ["./not-a-guard-dependency.ts"]' > checkout/bunfig.toml
    echo 'VISUAL=false' > checkout/.env
    policy=$(cd checkout && ${package}/bin/secret-guard policy-path)
    test ! -e "$policy"
    (cd checkout && unset VISUAL && EDITOR=true ${package}/bin/secret-guard policy-edit)
    test -f "$policy"
    test -x ${package}/bin/path-lookup
    test -x ${package}/bin/cleanup-worker
    ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux "test -x ${package}/bin/secret-guard-launch"}
    test -f ${package}/lib/lookup.ts
    test -f ${package}/lib/index.ts
    test -f ${package}/lib/cli.ts
    test -f ${package}/lib/cleanup.ts
    test -f ${package}/lib/sandbox.ts
    test -f ${package}/lib/sandbox-exec.ts
    test -f ${package}/lib/bubblewrap.ts
    test -f ${package}/lib/access-plan.ts
    test -f ${package}/lib/tui.ts
    test -f ${package}/lib/gui.ts
    test -f ${package}/lib/gui-experimental.cjs
    test -f ${package}/lib/review-panel.ts
    test -f ${package}/lib/review-display.ts
    test -f ${package}/lib/review-rpc.ts
    test -f ${package}/lib/review-status.ts
    test -f ${package}/lib/review-summary.ts
    test -f ${package}/lib/review-questions.ts
    test -f ${package}/lib/review-evidence.ts
    test -f ${package}/lib/review-screen.ts
    test -f ${package}/lib/review-consent.ts
    test -f ${package}/lib/review-routing.ts
    test -f ${package}/lib/review-report.ts
    # The package records its source revision for the decision log.
    grep -q '^export const GUARD_REVISION: string | null = "' ${package}/lib/build-info.ts
    test -f ${package}/lib/node_modules/zod/package.json
    # The wrapper's interpreter must be a store path, not resolved via PATH.
    head -1 ${package}/bin/.opencode-secret-guard-wrapped | grep -q '^#!/nix/store/'
    bun -e '
      // Both hosts read the default export: V2 needs an id and setup, V1 server.
      const { default: plugin } = await import("${package}/lib/index.ts");
      if (typeof plugin.id !== "string" || typeof plugin.setup !== "function" || typeof plugin.server !== "function") {
        throw new Error("lib/index.ts must default-export { id, setup, server }");
      }
      // V2 TUI loads <plugin directory>/tui beside the server entry.
      const { default: tui } = await import("${package}/lib/tui.ts");
      if (tui.id !== "opencode-secret-guard.tui" || typeof tui.setup !== "function") {
        throw new Error("lib/tui.ts must default-export { id, setup }");
      }
      // OpenCode 2.5.1+ Desktop evaluates <plugin directory>/gui-experimental.cjs in both main and window processes.
      const guiCode = await Bun.file("${package}/lib/gui-experimental.cjs").text();
      const evalGui = (req) => {
        const mod = { exports: {} };
        new Function("require", "module", "exports", guiCode)(req, mod, mod.exports);
        return "default" in mod.exports ? mod.exports.default : mod.exports;
      };
      const mainGui = evalGui((name) => {
        throw new Error("gui-experimental.cjs must not require at module scope: " + name);
      });
      if (!mainGui || typeof mainGui.setup !== "function") {
        throw new Error("lib/gui-experimental.cjs must default-export { setup }");
      }
      const tokens = { ComposerPill: Symbol("ComposerPill"), Panel: Symbol("Panel"), Style: Symbol("Style") };
      const registered = [];
      const windowGui = evalGui((name) => {
        if (name === "@opencode/plugin/gui") return tokens;
        if (name === "solid-js") return { createComponent: () => null, createEffect: () => {}, createSignal: (v) => [() => v, () => v], onCleanup: () => {} };
        if (name === "solid-js/web") return { Dynamic: () => null };
        throw new Error("gui-experimental.cjs required unshared module: " + name);
      });
      const stopGui = windowGui.setup({
        id: "opencode-secret-guard",
        add: (registry) => { registered.push(registry); return () => {}; },
      });
      if (!registered.includes(tokens.ComposerPill) || !registered.includes(tokens.Panel)) {
        throw new Error("lib/gui-experimental.cjs did not register ComposerPill and Panel");
      }
      if (typeof stopGui === "function") stopGui();
      const { expectedShell } = await import("${package}/lib/shell.ts");
      const expected = expectedShell("${package}/lib");
      if (expected !== "${package}/bin/opencode-secret-guard") {
        throw new Error("layout mismatch: " + expected);
      }
      const { readDirectoryModes, readDirectoryModesBatch } = await import("${package}/lib/lookup.ts");
      const result = Bun.spawnSync(["${package}/bin/path-lookup", "/"]);
      if (result.exitCode !== 0) throw new Error("lookup helper failed");
      const native = JSON.parse(new TextDecoder().decode(result.stdout));
      if (process.platform === "darwin" && native.includes("unknown")) {
        throw new Error("Darwin root volume lookup metadata was not established");
      }
      if (JSON.stringify(readDirectoryModes("/")) !== JSON.stringify(native)) {
        throw new Error("lookup helper layout mismatch");
      }
      const paths = ["/", "/nix/store", "/nonexistent/x"];
      const batch = Bun.spawnSync(["${package}/bin/path-lookup", "--batch"], {
        stdin: new TextEncoder().encode(paths.join("\0") + "\0"),
      });
      if (batch.exitCode !== 0) throw new Error("native lookup batch failed");
      const rows = JSON.parse(new TextDecoder().decode(batch.stdout));
      const singles = paths.map(readDirectoryModes);
      if (JSON.stringify(rows) !== JSON.stringify(singles) ||
          JSON.stringify(readDirectoryModesBatch(paths)) !== JSON.stringify(rows)) {
        throw new Error("lookup batch and single-path results differ");
      }
      for (const input of ["/unterminated", "relative\0", Array(257).fill("/\0").join("")]) {
        const invalid = Bun.spawnSync(["${package}/bin/path-lookup", "--batch"], {
          stdin: new TextEncoder().encode(input),
        });
        if (invalid.exitCode === 0 || invalid.stdout.length !== 0) {
          throw new Error("lookup batch accepted malformed or oversized input");
        }
      }
      for (const paths of [Array(256).fill("/"), Array(16).fill("/" + "é".repeat(2047))]) {
        const result = Bun.spawnSync(["${package}/bin/path-lookup", "--batch"], {
          stdin: new TextEncoder().encode(paths.join("\0") + "\0"),
        });
        if (result.exitCode !== 0) throw new Error("lookup rejected a full valid chunk");
        const single = readDirectoryModes(paths[0]);
        const expected = paths.map(() => single);
        if (JSON.stringify(JSON.parse(new TextDecoder().decode(result.stdout))) !== JSON.stringify(expected)) {
          throw new Error("lookup full chunk results differ from single-path metadata");
        }
      }
    '
    touch $out
  '';
}
