{
  lib,
  rustPlatform,
  pkg-config,
  sqlite,
  darwin,
  stdenv,
}:

let
  cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
in
rustPlatform.buildRustPackage {
  pname = cargoToml.package.name;
  version = cargoToml.package.version;
  src = lib.cleanSource ./.;
  cargoLock = {
    lockFile = ./Cargo.lock;
    outputHashes = {
      "bitcoin-p2p-messages-0.1.0" = "sha256-t2ZW30DSa+K+cvkuoHBQ8AU8Jqhfkazh6Z8lVah05PQ=";
    };
  };

  nativeBuildInputs = [ pkg-config ];
  buildInputs =
    [ sqlite ]
    ++ lib.optionals stdenv.hostPlatform.isDarwin [
      darwin.apple_sdk.frameworks.Security
      darwin.apple_sdk.frameworks.SystemConfiguration
    ];

  meta = {
    description = "Bitcoin DNS seeder";
    mainProgram = "dnsseedrs";
  };
}
