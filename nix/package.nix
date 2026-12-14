{
  lib,
  runCommand,
  makeWrapper,
  bash,
  bun,
  callPackage,
  stdenv,
  pkg-config,
  libseccomp,
  bubblewrap,
  zsh,
  # The flake's source revision, recorded in the decision log; null when unknown.
  revision ? null,
}:

let
  zod = callPackage ./zod.nix { };
  # A literal string, so the revision cannot inject code into the plugin.
  buildInfo = builtins.toFile "build-info.ts" ''
    /** The guard's source revision, for the decision log. Written by nix/package.nix. */
    export const GUARD_REVISION: string | null = ${builtins.toJSON revision};
  '';
in
# The plugin and its shell wrapper install as one package. The wrapper locates
# the resolver relative to itself and the plugin verifies that opencode's shell
# is this package's own bin/, so neither file is substituted and the same layout
# works from a checkout.
runCommand "opencode-secret-guard"
  {
    nativeBuildInputs = [
      makeWrapper
      bash
      stdenv.cc
    ]
    ++ lib.optional stdenv.hostPlatform.isLinux pkg-config;
    buildInputs = lib.optional stdenv.hostPlatform.isLinux libseccomp;

    meta = {
      description = "Keeps secrets out of an OpenCode agent's context";
      platforms = lib.platforms.unix;
      mainProgram = "opencode-secret-guard";
    };
  }
  (
    ''
      mkdir -p "$out/lib" "$out/bin" "$out/share/opencode-secret-guard"
      cc -std=c11 -O2 -Wall -Wextra -Werror ${../native/path-lookup.c} -o "$out/bin/path-lookup"
      cc -std=c11 -O2 -Wall -Wextra -Werror ${../native/cleanup-worker.c} -o "$out/bin/cleanup-worker"
    ''
    + lib.optionalString stdenv.hostPlatform.isLinux ''
      # The Linux shell sandbox. bubblewrap and zsh are fixed store paths, so a
      # command cannot plant a replacement on PATH.
      cc -std=gnu11 -O2 -Wall -Wextra -Werror \
        -DSECRET_GUARD_BWRAP='"${bubblewrap}/bin/bwrap"' \
        -DSECRET_GUARD_ZSH='"${zsh}/bin/zsh"' \
        ${../native/secret-guard-launch.c} $(pkg-config --cflags --libs libseccomp) -pthread \
        -o "$out/bin/secret-guard-launch"
    ''
    + ''
      cp ${../src}/*.ts "$out/lib/"
      install -m644 ${buildInfo} "$out/lib/build-info.ts"
      # Prebuilt CJS bundle for OpenCode 2.5.1+ desktop GUI (./gui-experimental).
      ${bun}/bin/bun build "$out/lib/gui.ts" \
        --target=browser \
        --format=cjs \
        --outfile="$out/lib/gui-experimental.cjs" \
        --external=@opencode/plugin/gui \
        --external=solid-js \
        --external=solid-js/web
      mkdir -p "$out/lib/node_modules"
      ln -s ${zod} "$out/lib/node_modules/zod"
      cp ${../policy/default.json} "$out/share/opencode-secret-guard/default-policy.json"

      install -m755 ${../bin/opencode-secret-guard} "$out/bin/opencode-secret-guard"
      # A store-path interpreter: the wrapper must not resolve bash through PATH.
      patchShebangs "$out/bin/opencode-secret-guard"
      # Resolve policy before running project code. Neither entry point should
      # inherit Bun settings or environment files from the working directory.
      touch "$out/lib/bunfig.toml"
      makeWrapper ${bun}/bin/bun "$out/lib/guard-bun" \
        --add-flags "--no-env-file --config=$out/lib/bunfig.toml"
      wrapProgram "$out/bin/opencode-secret-guard" \
        --set SECRET_GUARD_BUN "$out/lib/guard-bun"
      makeWrapper "$out/lib/guard-bun" "$out/bin/secret-guard" --add-flags "$out/lib/policy-cli.ts"
    ''
  )
