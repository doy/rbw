{
  lib,
  stdenv,
  rustPlatform,
  bash,
  gnused,
  installShellFiles,
  makeWrapper,
  pinentry-curses,
  sharedAgent ? false,
}:

rustPlatform.buildRustPackage {
  pname = "frbw";
  version = (lib.importTOML ./Cargo.toml).package.version;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
      ./bin/git-credential-frbw
      ./LICENSE
      ./README.md
    ];
  };

  cargoHash = "sha256-qHNoRTlHhgQWwJCK8uuVY6dEFnv6raR7yJq0q1dXeXo=";

  nativeBuildInputs = [
    installShellFiles
    makeWrapper
  ];
  buildInputs = [ bash ];

  postInstall = ''
    install -Dm755 bin/git-credential-frbw "$out/bin/git-credential-frbw"
  ''
  + lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    installShellCompletion --cmd frbw \
      --bash <("$out/bin/frbw" gen-completions bash) \
      --fish <("$out/bin/frbw" gen-completions fish) \
      --nushell <("$out/bin/frbw" gen-completions nushell) \
      --zsh <("$out/bin/frbw" gen-completions zsh)
  '';

  postFixup = ''
    agentArgs=()
    ${lib.optionalString (sharedAgent && stdenv.hostPlatform.isDarwin) ''
      # Use the per-user temp directory for both client and agent.
      agentArgs+=(--run 'TMPDIR=$(/usr/bin/getconf DARWIN_USER_TEMP_DIR) || exit 1; export TMPDIR')
    ''}
    wrapProgram "$out/bin/frbw" --set-default FRBW_AGENT "$out/bin/frbw-agent" "''${agentArgs[@]}"
    wrapProgram "$out/bin/frbw-agent" --suffix PATH : "${pinentry-curses}/bin" "''${agentArgs[@]}"
    # The helper's sed script and its frbw calls come from this closure, not the system's.
    wrapProgram "$out/bin/git-credential-frbw" --prefix PATH : "${lib.makeBinPath [ gnused ]}:$out/bin"
  '';

  meta = {
    description = "Unofficial command-line client for Bitwarden and Vaultwarden";
    homepage = "https://github.com/mi-skam/frbw";
    license = lib.licenses.mit;
    mainProgram = "frbw";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
