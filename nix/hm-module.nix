self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.opencode-secret-guard;
  inherit (lib)
    literalExpression
    mkEnableOption
    mkIf
    mkOption
    types
    ;

  package = self.packages.${pkgs.stdenv.hostPlatform.system}.opencode-secret-guard;

  defaultPolicy = builtins.fromJSON (builtins.readFile ../policy/default.json);

  # Additions merge into the shipped default before `settings` is applied, so a
  # consumer carries only its deltas and still receives upstream policy fixes.
  # `settings` remains a whole-key override for anything else.
  mergePolicy = import ./merge-policy.nix { inherit lib; };

  policy = pkgs.writeText "opencode-secret-guard-policy.json" (
    builtins.toJSON (mergePolicy {
      inherit defaultPolicy;
      inherit (cfg)
        mode
        extraSecretPatterns
        extraSecretExceptions
        extraArtifactAllowlist
        extraSecretPrintingCommands
        removeSecretPrintingCommands
        extraRelaxationGroups
        extraWriteProtectedRoots
        permissionReview
        settings
        ;
      # A store path, so the guard never resolves git through PATH.
      gitPath = "${cfg.gitPackage}/bin/git";
    })
  );
in
{
  options.programs.opencode-secret-guard = {
    enable = mkEnableOption "the OpenCode secret guard";

    package = mkOption {
      type = types.package;
      default = package;
      defaultText = literalExpression "inputs.opencode-secret-guard.packages.\${system}.opencode-secret-guard";
      description = "The package providing the plugin and its shell wrapper.";
    };

    gitPackage = mkOption {
      type = types.package;
      default = pkgs.git;
      defaultText = literalExpression "pkgs.git";
      description = ''
        The git the guard itself spawns to enumerate ignored files. Written to
        the policy as a store path so it is never resolved through PATH.
      '';
    };

    mode = mkOption {
      type = types.enum [
        "shell+files"
        "files-only"
      ];
      default = "shell+files";
      description = ''
        `shell+files` enforces the boundary in the kernel and requires macOS
        with `sandbox-exec`, or Linux with unprivileged user namespaces. `files-only` keeps the portable file-tool layer and
        leaves the shell tool unguarded, so it must be chosen deliberately.
      '';
    };

    settings = mkOption {
      type = types.attrsOf types.anything;
      default = { };
      example = literalExpression ''
        {
          denyRoots = [ "~/.config/secrets" ];
          exemptRoots = [ "~/notes/agent-memory" ];
          secretEnvironment = [ "CONTEXT7_API_KEY" ];
        }
      '';
      description = ''
        Policy keys that replace the shipped default wholesale, applied after
        the `extra*` additions are merged (so a key named here discards those
        additions for that key). `mode`, `tools` and `permissionReview` are
        rejected here; use their options. Roots may start with `~`, and `cleanupRoot` also with
        `$TMPDIR`; the plugin expands both at runtime. Prefer the `extra*`
        options for additions, so upstream changes to the default still apply.
      '';
    };

    extraSecretPatterns = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "/api-specs/private/" ];
      description = "Regexes appended to the default `secretPatterns`.";
    };

    extraSecretExceptions = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "/pkg/store/secrets/obfuscator\\.go$" ];
      description = "Regexes appended to the default `secretExceptions`.";
    };

    extraArtifactAllowlist = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ ".zig-cache" ];
      description = "Names or slash-separated, worktree-relative paths appended to `artifactAllowlist`.";
    };

    extraSecretPrintingCommands = mkOption {
      type = types.listOf (
        types.submodule {
          options = {
            binary = mkOption {
              type = types.str;
              description = "Program name, without a path.";
            };
            args = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "Regexes each matched in full against some word of the invocation.";
            };
          };
        }
      );
      default = [ ];
      example = literalExpression ''
        [ { binary = "pass"; args = [ "show" ]; } ]
      '';
      description = "Invocations appended to the default `secretPrintingCommands`.";
    };

    removeSecretPrintingCommands = mkOption {
      type = types.listOf (
        types.submodule {
          options = {
            binary = mkOption {
              type = types.str;
              description = "Program name of the shipped rule to drop.";
            };
            args = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = ''
                The shipped rule's `args`, matched exactly. Empty drops every
                shipped rule for the binary.
              '';
            };
          };
        }
      );
      default = [ ];
      example = literalExpression ''
        [ { binary = "terraform"; args = [ "show" "-json" ]; } ]
      '';
      description = ''
        Shipped `secretPrintingCommands` entries this host does not want,
        removed before `extraSecretPrintingCommands` is appended — so a rule can
        be replaced with a narrower one while the rest of the default list, and
        upstream additions to it, still apply. A refusal exists because the
        invocation's output is a credential; removing one is a decision to let
        that output reach the agent's context.
      '';
    };

    extraRelaxationGroups = mkOption {
      type = types.attrsOf (
        types.submodule {
          options = {
            binaries = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "Binaries added to the group.";
            };
            trustedExecutables = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "Canonical Nix store executable paths trusted only as standalone literal commands.";
            };
            readOnly = mkOption {
              type = types.bool;
              default = false;
              description = "Mount the group's allowed credential paths read-only.";
            };
            allowPaths = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "`$HOME`-relative paths the group may additionally read.";
            };
            allowEnvironment = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "Variable-name regexes the group's binaries keep despite the scrub.";
            };
            allowSockets = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = ''
                Unix sockets the Linux backend hides by default but the group's
                binaries may reach, such as `"/run/docker.sock"`.
              '';
            };
          };
        }
      );
      default = { };
      example = literalExpression ''
        {
          oci.binaries = [ "ko" ];
          vault = { binaries = [ "vault" ]; allowPaths = [ ".vault-token" ]; };
        }
      '';
      description = ''
        Per-group additions merged into the default `relaxationGroups`. A name
        that is not a default group defines a new one.
      '';
    };

    extraWriteProtectedRoots = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [
        "/opt/homebrew/Cellar/opencode"
        "/opt/homebrew/opt/opencode"
        "/opt/homebrew/bin/opencode"
        "/Applications/OpenCode.app"
      ];
      description = ''
        Absolute paths, or paths starting with `~`, appended to the default
        `writeProtectedRoots`. No command or file tool may write, delete or
        rename anything below them; reads and execution stay allowed. Name an
        OpenCode installation that is not in the read-only Nix store, so a
        command cannot change the code the next OpenCode start runs. Use the
        stable Cellar directory, not a versioned one, and protect a whole app
        bundle. Paths that do not exist yet are accepted.
      '';
    };

    # Types check structure only. The plugin validates values such as the URL
    # and the model reference at startup, and refuses to start on an error.
    permissionReview = {
      mode = mkOption {
        type = types.enum [
          "off"
          "observe"
          "auto"
        ];
        default = "off";
        description = ''
          Optional review of OpenCode V2 `ask` permission prompts by a model.
          `observe` reports a judgment and still asks you; `auto` may allow one
          request once. Review never denies. See `docs/permission-review.md`.
        '';
      };

      backend = mkOption {
        type = types.nullOr (
          types.enum [
            "opencode"
            "endpoint"
          ]
        );
        default = null;
        description = ''
          Required when `mode` is not `off`. `opencode` uses a model OpenCode
          can reach and needs the `opencode` block. `endpoint` uses an
          OpenAI-compatible `/chat/completions` server and needs the `endpoint`
          block.
        '';
      };

      opencode = mkOption {
        type = types.nullOr (
          types.submodule {
            options = {
              model = mkOption {
                type = types.str;
                example = "github-copilot/gpt-6-luna#low";
                description = ''
                  A model OpenCode can reach, as `provider/model`, with an
                  optional `#variant`.
                '';
              };
              deadlineMs = mkOption {
                type = types.ints.between 1 30000;
                default = 10000;
                description = "Review deadline in milliseconds.";
              };
              maxRequestBytes = mkOption {
                type = types.nullOr (types.ints.between 32000 360000);
                default = null;
                description = "The largest review request in bytes; null keeps the backend default.";
              };
            };
          }
        );
        default = null;
        description = "Required when `backend` is `opencode`; must be unset otherwise.";
      };

      endpoint = mkOption {
        type = types.nullOr (
          types.submodule {
            options = {
              baseURL = mkOption {
                type = types.str;
                example = "http://127.0.0.1:11434/v1";
                description = "Base URL ending before `/chat/completions`: HTTPS, or HTTP on `localhost`, `127.0.0.1` or `[::1]`, without credentials.";
              };
              model = mkOption {
                type = types.str;
                description = "The server's model name.";
              };
              apiKeyFile = mkOption {
                type = types.nullOr types.str;
                default = null;
                example = "~/.config/secrets/review-key";
                description = ''
                  A file that holds the key, read by the plugin at runtime; null
                  when the server needs none. A string, not a Nix path, so the key
                  never enters the world-readable Nix store.
                '';
              };
              deadlineMs = mkOption {
                type = types.ints.between 1 30000;
                default = 20000;
                description = "Review deadline in milliseconds.";
              };
              maxRequestBytes = mkOption {
                type = types.nullOr (types.ints.between 32000 360000);
                default = null;
                description = "The largest review request in bytes; null keeps the backend default.";
              };
            };
          }
        );
        default = null;
        description = "Required when `backend` is `endpoint`; must be unset otherwise.";
      };
    };

    # Read-only outputs. The module deliberately does not write into
    # programs.opencode: consumers assemble their own opencode settings, and
    # reaching into another module's option tree invites merge conflicts over
    # values this module cannot see.
    #
    # Both are null when they do not apply, so a consumer that wires them
    # unconditionally fails at evaluation instead of producing a configuration
    # that looks installed and aborts every command.
    shellPath = mkOption {
      type = types.nullOr types.str;
      readOnly = true;
      default =
        if cfg.enable && cfg.mode == "shell+files" then
          "${cfg.package}/bin/opencode-secret-guard"
        else
          null;
      defaultText = literalExpression ''"''${package}/bin/opencode-secret-guard", or null'';
      description = ''
        Set this as `programs.opencode.settings.shell`.

        Null unless the guard is enabled in `shell+files` mode: the wrapper
        refuses to run under `files-only`, so configuring it as the shell there
        would break every command.
      '';
    };

    pluginPath = mkOption {
      type = types.nullOr types.str;
      readOnly = true;
      default = if cfg.enable then "file://${cfg.package}/lib" else null;
      defaultText = literalExpression ''"file://''${package}/lib", or null'';
      description = ''
        Add this to `programs.opencode.settings.plugin`. It names a directory:
        OpenCode V1 (1.18.29 or newer) and V2 both load the `index.ts` in it,
        and V2 accepts the `plugin` key and rewrites it to `plugins`.
      '';
    };

    policyFile = mkOption {
      type = types.path;
      readOnly = true;
      default = policy;
      defaultText = literalExpression "a generated JSON file";
      description = "The generated policy, linked into the opencode config directory.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.permissionReview.mode == "off" || cfg.permissionReview.backend != null;
        message = ''
          programs.opencode-secret-guard.permissionReview.backend must be set
          when permissionReview.mode is not "off".
        '';
      }
    ]
    ++
      map
        (block: {
          assertion = (cfg.permissionReview.backend == block) == (cfg.permissionReview.${block} != null);
          message = ''
            programs.opencode-secret-guard.permissionReview.${block} must be set
            exactly when permissionReview.backend = "${block}".
          '';
        })
        [
          "opencode"
          "endpoint"
        ];

    # The plugin resolves this path at runtime, so no environment plumbing into
    # the OpenCode process is needed.
    xdg.configFile."opencode/secret-guard.json".source = cfg.policyFile;
    home.packages = lib.optional (cfg.mode == "shell+files") (
      pkgs.runCommand "secret-guard-cli" { } ''
        mkdir -p "$out/bin"
        ln -s ${cfg.package}/bin/secret-guard "$out/bin/secret-guard"
      ''
    );
  };
}
