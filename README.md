# rbw

[![tests](https://github.com/D3anDark/rbw/actions/workflows/tests.yaml/badge.svg)](https://github.com/D3anDark/rbw/actions/workflows/tests.yaml)
[![build](https://github.com/D3anDark/rbw/actions/workflows/build.yaml/badge.svg)](https://github.com/D3anDark/rbw/actions/workflows/build.yaml)
[![release](https://img.shields.io/github/v/release/D3anDark/rbw?include_prereleases)](https://github.com/D3anDark/rbw/releases)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A fast, stateful command line client for [Bitwarden](https://bitwarden.com/)
and [Vaultwarden](https://github.com/dani-garcia/vaultwarden), with a
terminal UI, a server for AI agents and a drop-in `bw` command.

The official [Bitwarden CLI](https://bitwarden.com/help/cli/) is stateless:
you unlock it by hand and pass a session key around in an environment
variable. `rbw` instead keeps the keys in a background agent, the way
`ssh-agent` and `gpg-agent` do, so every command just works and the agent
takes care of logging in, unlocking and syncing.

```console
$ rbw get github
correct-horse-battery-staple
$ rbw code github
492039
$ rbw bw list items --search mail | jq -r '.[].name'
Gmail
Proton Mail
```

## Contents

* [What this fork adds](#what-this-fork-adds)
* [Installation](#installation)
* [Quick start](#quick-start)
* [Commands](#commands)
* [Terminal UI](#terminal-ui)
* [The `bw` command syntax](#the-bw-command-syntax)
* [AI agents (MCP)](#ai-agents-mcp)
* [SSH agent](#ssh-agent)
* [Configuration](#configuration)
* [Two-factor authentication](#two-factor-authentication)
* [Related projects](#related-projects)

## What this fork adds

This is a fork of [doy/rbw](https://github.com/doy/rbw), maintained on its
own. On top of upstream `rbw` it has:

| Feature | What it does |
| --- | --- |
| `rbw tui` | A full terminal UI: search, folders, copying, TOTP codes, password history, a generator, and creating, editing and trashing every entry type. |
| `rbw bw` | The official `bw` command syntax and output, so `bw` scripts run without a session key. |
| `rbw mcp` | A Model Context Protocol server that lets AI agents organize the vault without seeing secrets. |
| `lock_timeout = 0` | Never lock. The key is kept in the system keyring, so a restarted agent unlocks without a password. |
| Live sync | Changes made on other devices arrive within seconds, and the connection comes back on its own. |
| Clipboard clearing | Copied secrets are cleared after `clipboard_timeout` seconds, unless you copied something else. |

Bugs and requests go to the [issue
tracker](https://github.com/D3anDark/rbw/issues).

## Installation

Every [release](https://github.com/D3anDark/rbw/releases) has packages for
Debian, Fedora and Arch, static Linux binaries and macOS builds, with a
`SHA256SUMS` file. You also need
[`pinentry`](https://www.gnupg.org/related_software/pinentry/index.en.html)
for password prompts, and `secret-tool` (libsecret) to keep the key in the
system keyring with `lock_timeout = 0`.

The packages are named `rbw` and replace the `rbw` package of your
distribution, which builds the upstream version.

| System | Install |
| --- | --- |
| Debian, Ubuntu | `sudo apt install ./rbw_<version>_amd64.deb` |
| Fedora | `sudo dnf install ./rbw-<version>.x86_64.rpm` |
| Arch Linux | `sudo pacman -U rbw-<version>-x86_64.pkg.tar.zst` |
| Other Linux (x86_64) | Unpack `rbw_<version>_linux_x86_64_static.tar.gz` and put `rbw` and `rbw-agent` on your `PATH`. Shell completions are in `completion/`. |
| macOS | See below. |
| Windows | Use the Linux build inside WSL. |
| From source | `cargo install --locked --git https://github.com/D3anDark/rbw rbw` |

**macOS:** download `rbw_<version>_aarch64-apple-darwin.tar.gz` (Apple
Silicon) or `rbw_<version>_x86_64-apple-darwin.tar.gz` (Intel) and put `rbw`
and `rbw-agent` on your `PATH`. The binaries are not signed, so remove the
quarantine flag first, and use the macOS pinentry:

```sh
xattr -d com.apple.quarantine rbw rbw-agent
brew install pinentry-mac
rbw config set pinentry pinentry-mac
```

The system keyring is not supported on macOS.

**Upgrading:** a new `rbw` replaces an agent left running by an older
version on its next command, then unlocks again (from the keyring with
`lock_timeout = 0`, otherwise with the master password).

## Quick start

```sh
rbw config set email you@example.com
rbw config set base_url https://vault.example.com   # self-hosted servers only
rbw login                                           # also asks for 2FA
rbw sync
rbw ls
rbw get github
```

Commands log in and unlock as needed: `rbw ls` unlocks the database first,
`rbw sync` logs in first, and `rbw add` does both. Running `rbw login` or
`rbw unlock` when that is already done does nothing. `rbw lock` or `rbw
stop-agent` locks the database, `rbw purge` logs out.

**Official server (bitwarden.com):** the official server tends to treat
command line traffic as a bot (see [this
issue](https://github.com/bitwarden/cli/issues/383)). Run `rbw register`
once on each device first; it asks for your [personal API
key](https://bitwarden.com/help/article/personal-api-key/).

## Commands

| Command | Does |
| --- | --- |
| `rbw get <name>` | Print the password. `--full` adds the username and notes, `--field <field>` prints any field, `--raw` prints JSON. The name can also be an id or a URL. |
| `rbw code <name>` | Print the current TOTP code (alias `totp`). |
| `rbw list`, `rbw search <term>` | List all entries, or the ones matching a term (alias `ls`). |
| `rbw add`, `rbw edit` | Create an entry, or edit one in `$EDITOR`. |
| `rbw generate <length> [name]` | Generate a password, and save it as a new entry when a name is given (alias `gen`). |
| `rbw remove <name>` | Delete an entry for good (alias `rm`). The TUI moves entries to the trash instead. |
| `rbw history <name>` | Show the password history. |
| `rbw tui` | Open the [terminal UI](#terminal-ui). |
| `rbw bw ...` | Run a command in [`bw`'s syntax](#the-bw-command-syntax). |
| `rbw mcp` | Run the [MCP server](#ai-agents-mcp). |
| `rbw login`, `rbw unlock`, `rbw unlocked`, `rbw sync` | Log in, unlock, check whether unlocked, sync now. |
| `rbw lock`, `rbw purge`, `rbw stop-agent` | Lock, log out and delete the local copy, stop the agent. |
| `rbw config show\|set\|unset` | Read or change the [configuration](#configuration). |
| `rbw gen-completions <shell>` | Print a completion script for bash, zsh, fish, nushell, elvish, PowerShell or Fig. |

`rbw help <command>` describes every option.

## Terminal UI

Run `rbw tui` for an interactive view of the vault. `F1` lists every key.

* **Search:** type to filter; every word has to match the name, username,
  folder or a URI. `Tab` moves to the folder list on the left.
* **Copy without opening:** `Ctrl-y` copies the password, `Ctrl-b` the
  username and `Ctrl-t` the TOTP code of the selected entry. `Ctrl-o` opens
  its first URI in the browser.
* **In an entry:** `Enter` copies the selected field, `s` shows secrets, `h`
  shows the password history, `e` edits and `d` moves the entry to the
  trash. TOTP codes refresh by themselves and show how many seconds they
  have left.
* **New entries:** `Ctrl-a` creates a login, secure note, card, identity or
  SSH key. The form edits every field, including the name, the folder
  (created when it does not exist yet), URIs and custom fields. `Ctrl-g`
  opens the password generator, `Enter` on a multi-line field opens
  `$EDITOR`, `Ctrl-s` saves. A changed password goes into the password
  history.
* **Vault:** `Ctrl-r` syncs, `Ctrl-l` locks. When the agent locks itself the
  UI hides the vault until it is unlocked again.

## The `bw` command syntax

`rbw bw` takes the official Bitwarden CLI's commands, so scripts written for
`bw` work without a session key:

```sh
rbw bw get password github
rbw bw list items --search mail | jq -r '.[].name'
rbw bw status
```

Called through a link named `bw`, `rbw` does the same, so `bw` itself can
point at it:

```sh
ln -s "$(command -v rbw)" ~/.local/bin/bw    # or: alias bw='rbw bw'
```

The packages do not install this link, since `bw` may already be installed.

**Supported:** `login`, `logout`, `lock`, `unlock`, `sync`, `status`, `list
items|folders`, `get password|username|totp|notes|uri|item|folder`,
`generate`, `delete item` and `config server`, with `--raw`, `--pretty` and
`--quiet`. Searching, error messages, exit codes and the item JSON follow
`bw`.

**Differences:**

* Items have no `favorite`, `collectionIds`, `attachments`, `creationDate`
  or `revisionDate`, which rbw does not keep.
* Searching does not ignore accents (`zolw` does not find `żółw`).
* `unlock` asks through pinentry, and `BW_SESSION` is ignored.
* `create`, `edit`, `export` and `send` are not supported: use `rbw add` and
  `rbw edit`.

## AI agents (MCP)

`rbw mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io)
server on stdin and stdout, so an AI agent can help organize the vault. Its
tools:

* list entries (name, username, folder, URIs and type) and folders;
* move entries between folders, creating a folder when needed;
* rename and delete folders;
* copy a username, password or TOTP code to the clipboard;
* return a TOTP code, and sync.

**What the agent never sees:** responses never contain passwords, notes,
custom field values or card data. Moving an entry changes only its folder,
so nothing else about it is rewritten. Entries that ask for the master
password are refused for `copy` and `get_totp`. The vault has to be unlocked
first (`rbw unlock`); the server never asks for the master password. Each
tool call is logged to stderr.

Add it to an MCP client as a stdio server:

```sh
claude mcp add rbw -- rbw mcp
```

or, in a JSON configuration:

```json
{ "mcpServers": { "rbw": { "command": "rbw", "args": ["mcp"] } } }
```

## SSH agent

`rbw-agent` includes an SSH agent that signs authentication challenges with
the SSH keys in your vault. Unlock `rbw` and point your SSH client at its
socket:

```sh
rbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
```

With a profile, the socket is `$XDG_RUNTIME_DIR/rbw-<profile>/ssh-agent-socket`.

## Configuration

Set options with `rbw config set <option> <value>` and see them with `rbw
config show`.

| Option | Default | Meaning |
| --- | --- | --- |
| `email` | (required) | The account's email address. |
| `base_url` | `https://api.bitwarden.com/` | The server to use, for example your Vaultwarden. |
| `identity_url` | `<base_url>/identity` | The identity server, if it lives elsewhere. |
| `notifications_url` | `<base_url>/notifications` | The notifications server, used for live sync. |
| `ui_url` | `https://vault.bitwarden.com/` | The web vault. |
| `sso_id` | (unset) | The SSO organization id; without it, the regular login is used. |
| `lock_timeout` | `3600` | Seconds to keep the keys in memory. `0` never locks, see below. |
| `sync_interval` | `3600` | Seconds between automatic syncs while the agent runs. `0` turns them off. |
| `clipboard_timeout` | `30` | Seconds until copied values are cleared, unless something else was copied. `0` turns this off. |
| `pinentry` | `pinentry` | The [pinentry](https://www.gnupg.org/related_software/pinentry/index.html) program for password prompts. |

**`lock_timeout = 0`** disables automatic locking and also keeps the account
key in the system keyring (Secret Service, through libsecret's
`secret-tool`), so a restarted agent unlocks without asking for the password
again. Any process that can read your keyring can then read your vault.
`rbw lock`, `rbw purge` and any other `lock_timeout` remove the key from the
keyring.

**Profiles:** set `RBW_PROFILE` (for example `RBW_PROFILE=work`) to use
several vaults. Each profile has its own configuration, local copy and
agent.

## Two-factor authentication

Supported: email, authenticator apps (TOTP) and [Yubico
OTP](https://support.yubico.com/hc/en-us/articles/360013712639-Testing-Yubico-OTP)
security keys. WebAuthn, passkeys and Duo are not supported; if your account
uses only those, add a supported method as well and keep using the others in
other clients.

## Related projects

* [rofi-rbw](https://github.com/fdw/rofi-rbw): a rofi frontend
* [fuzzel-rbw](https://github.com/sammhansen/fuzzel-rbw): a fuzzel frontend
* [rbw-menu](https://github.com/rbuchberger/rbw-menu): a tiny menu picker
* [ulauncher-rbw](https://0xacab.org/varac-projects/ulauncher-rbw): an
  [Ulauncher](https://ulauncher.io/) extension
* [bw-ssh](https://framagit.org/Glandos/bw-ssh/): SSH key passphrases in
  Bitwarden

## License

MIT, see [LICENSE](LICENSE). Based on [rbw](https://github.com/doy/rbw) by
Jesse Luehrs.
