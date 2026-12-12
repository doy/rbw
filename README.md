# rbw

[![tests](https://github.com/D3anDark/rbw/actions/workflows/tests.yaml/badge.svg)](https://github.com/D3anDark/rbw/actions/workflows/tests.yaml)
[![release](https://img.shields.io/github/v/release/D3anDark/rbw?include_prereleases)](https://github.com/D3anDark/rbw/releases)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A command line client for [Bitwarden](https://bitwarden.com/) and
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) that stays
unlocked. A background agent holds the keys, like `ssh-agent`, so there is
no session key to pass around.

```console
$ rbw get github
correct-horse-battery-staple
$ rbw code github
492039
```

## Features

* **[Terminal UI](docs/tui.md):** `rbw tui` to search, copy and edit entries.
* **[`bw` syntax](docs/bw.md):** `rbw bw` runs scripts written for the
  official CLI.
* **[AI agents](docs/mcp.md):** `rbw mcp` lets an agent sort the vault
  without seeing secrets.
* **Never lock:** with `lock_timeout = 0` the key waits in the system
  keyring.
* **Live sync:** changes from other devices arrive within seconds.

A fork of [doy/rbw](https://github.com/doy/rbw), maintained on its own.

## Install

Grab a package from the [releases](https://github.com/D3anDark/rbw/releases)
page:

```sh
sudo apt install ./rbw_*_amd64.deb            # Debian, Ubuntu
sudo dnf install ./rbw-*.x86_64.rpm           # Fedora
sudo pacman -U rbw-*-x86_64.pkg.tar.zst       # Arch
```

Static Linux binaries, macOS builds and building from source:
[docs/installation.md](docs/installation.md).

## Start

```sh
rbw config set email you@example.com
rbw config set base_url https://vault.example.com   # self-hosted only
rbw login
rbw ls
```

## Docs

[Commands](docs/commands.md) ·
[Configuration](docs/configuration.md) ·
[Terminal UI](docs/tui.md) ·
[`bw` syntax](docs/bw.md) ·
[MCP](docs/mcp.md) ·
[Installation](docs/installation.md)

## License

MIT. Based on [rbw](https://github.com/doy/rbw) by Jesse Luehrs.
