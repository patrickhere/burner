{
  description = "burner, throwaway linux VMs on your own hardware";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
    in
    {
      packages = forAll (pkgs: rec {
        burner = pkgs.callPackage ./dist/nix/package.nix { };
        default = burner;
      });

      nixosModules.default = import ./dist/nix/module.nix self;
    };
}
