{
  description = "secret-guard — keeps secrets out of an OpenCode agent's context";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      # The file-tool layer is portable. "shell+files" mode needs a shell sandbox
      # backend: sandbox-exec on macOS, bubblewrap on Linux.
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      inherit (nixpkgs) lib;
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        opencode-secret-guard = pkgs.callPackage ./nix/package.nix {
          revision = self.shortRev or self.dirtyShortRev or null;
        };
        default = opencode-secret-guard;
      });

      checks = forAllSystems (
        pkgs:
        import ./nix/checks.nix {
          inherit pkgs;
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.opencode-secret-guard;
        }
      );

      # The kernel suite cannot apply a sandbox inside the Nix build sandbox, so
      # it is an app rather than a check.
      apps = lib.genAttrs systems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          package = self.packages.${system}.opencode-secret-guard;
        in
        {
          integration = {
            type = "app";
            meta.description = "Kernel-level sandbox tests; must run outside a sandbox";
            program = "${
              import ./nix/integration.nix {
                inherit pkgs package;
              }
            }/bin/test-secret-guard";
          };
          bench-wrapper = {
            type = "app";
            meta.description = "Benchmark cold-start latency of the shell wrapper and policy resolver";
            program = toString (
              pkgs.writeShellScript "secret-guard-bench-wrapper" ''
                set -euo pipefail
                export SECRET_GUARD_WRAPPER="${package}/bin/opencode-secret-guard"
                export SECRET_GUARD_RESOLVER="${package}/lib/cli.ts"
                export SECRET_GUARD_BUN="${package}/lib/guard-bun"
                export OPENCODE_SECRET_GUARD_CONFIG="''${OPENCODE_SECRET_GUARD_CONFIG:-${package}/share/opencode-secret-guard/default-policy.json}"
                exec ${pkgs.bun}/bin/bun ${./scripts/bench-wrapper.ts} "$@"
              ''
            );
          };
          scan = {
            type = "app";
            meta.description = "Scan the repository history and working tree for secrets with Betterleaks";
            program = toString (
              pkgs.writeShellScript "secret-guard-scan" ''
                set -euo pipefail
                config="''${1:-.betterleaks.toml}"
                exec ${pkgs.betterleaks}/bin/betterleaks git --no-banner --redact --exit-code=1 -c "$config" .
              ''
            );
          };
          scan-staged = {
            type = "app";
            meta.description = "Scan staged git changes for secrets with Betterleaks";
            program = toString (
              pkgs.writeShellScript "secret-guard-scan-staged" ''
                set -euo pipefail
                config="''${1:-.betterleaks.toml}"
                exec ${pkgs.betterleaks}/bin/betterleaks git --staged --no-banner --redact --exit-code=1 -c "$config" .
              ''
            );
          };
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.actionlint
            pkgs.betterleaks
            pkgs.bun
            pkgs.lefthook
            pkgs.nixfmt
            pkgs.shellcheck
            pkgs.typescript
          ];
        };
      });

      homeManagerModules = rec {
        opencode-secret-guard = import ./nix/hm-module.nix self;
        default = opencode-secret-guard;
      };

      # Home Manager renamed the attribute; both names refer to one module.
      homeModules = self.homeManagerModules;

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
