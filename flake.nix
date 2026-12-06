{
  # The PKCS#11 provider as a Nix package, for Flox and Nix (docs/milestone-7.md, Distribution):
  #   flox install github:<owner>/pkcs11-relay/<tag>#relay-pkcs11   → $FLOX_ENV/lib/librelay_pkcs11.{dylib,so}
  #   nix build .#relay-pkcs11                                       → result/lib/…
  # Built from source with the rustc in the pinned nixpkgs. mise's Rust follows that version
  # (`mise run sync-rust`); `nix flake check` fails if mise.toml pins a different one.
  # Built with crane in two steps: the dependencies, which change only with Cargo.lock, the
  # Cargo.toml files or the toolchain, then the provider on top of them. CI caches the first
  # step and the vendored crate sources (relay-pkcs11.passthru) between runs.
  description = "relay-pkcs11: approval-gated PKCS#11 provider";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  inputs.crane.url = "github:ipetkov/crane/v0.24.0";

  outputs =
    {
      self,
      nixpkgs,
      crane,
    }:
    let
      lib = nixpkgs.lib;
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAll = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      workspace = (lib.importTOML ./Cargo.toml).workspace.package;
      miseRust = (lib.importTOML ./mise.toml).tools.rust.version;
    in
    {
      packages = forAll (
        pkgs:
        let
          craneLib = crane.mkLib pkgs;
          common = {
            pname = "relay-pkcs11";
            inherit (workspace) version;
            # Only what cargo needs, so docs or app changes don't rebuild the package.
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./LICENSE
                ./crates
              ];
            };
            strictDeps = true;
            cargoExtraArgs = "--locked -p relay-pkcs11";
            # The provider's tests run under mise in CI with the same rustc (versions synced);
            # here they would also build the relay and test approver for every install.
            doCheck = false;
          };
          cargoVendorDir = craneLib.vendorCargoDeps { inherit (common) src; };
          cargoArtifacts = craneLib.buildDepsOnly (
            common
            // {
              inherit cargoVendorDir;
              # crane runs `cargo check` before `cargo build` here; only the build is used.
              cargoCheckCommand = "true";
            }
          );
        in
        rec {
          default = relay-pkcs11;
          relay-pkcs11 = craneLib.buildPackage (
            common
            // {
              inherit cargoVendorDir cargoArtifacts;
              # On macOS this builds for nixpkgs' deployment target (14.0), which nixpkgs itself
              # requires; darwinMinVersionHook can only raise it. The release-asset dylib from
              # deploy/macos/build-provider.sh targets 13.0 for people without Nix.
              installPhaseCommand = ''
                lib=$(find target -path '*/release/librelay_pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}' | head -n1)
                install -Dm644 "$lib" "$out/lib/$(basename "$lib")"
                install -Dm644 LICENSE "$out/share/licenses/relay-pkcs11/LICENSE"
              ''
              + lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
                # Callers dlopen the module by path; @rpath only matters for tools that link it.
                # The fixup phase re-signs it (ad hoc) after this change.
                install_name_tool -id "@rpath/$(basename "$lib")" "$out/lib/$(basename "$lib")"
              '';
              # The intermediate store paths CI caches (.github/workflows/ci.yml, flake jobs).
              passthru = { inherit cargoVendorDir cargoArtifacts; };
              meta = {
                description = "Approval-gated PKCS#11 provider: forwards each sign or decrypt to an approver app";
                license = lib.licenses.asl20;
                platforms = systems;
              };
            }
          );
        }
      );

      checks = forAll (pkgs: {
        relay-pkcs11 = self.packages.${pkgs.stdenv.hostPlatform.system}.relay-pkcs11;
        rust-version-in-sync =
          if pkgs.rustc.version == miseRust then
            pkgs.runCommand "rust-version-in-sync" { } "touch $out"
          else
            throw "mise.toml pins Rust ${miseRust}, but the flake's nixpkgs has ${pkgs.rustc.version}: run `mise run sync-rust`";
      });
    };
}
