# rbw

This is an unofficial command line client for
[Bitwarden](https://bitwarden.com/). Although Bitwarden does come with its own
[command line client](https://help.bitwarden.com/article/cli/), it is
limited by being stateless - to use it, you're required to manually lock and
unlock the client, and pass the temporary keys around in environment variables,
which makes it very difficult to use. `rbw` avoids this problem by
maintaining a background process which is able to hold the keys in memory,
similar to the way that `ssh-agent` or `gpg-agent` work. This allows the client
to be used in a much simpler way, with the background agent taking care of
maintaining the necessary state.

This is a fork of [doy/rbw](https://github.com/doy/rbw), maintained on its
own. On top of upstream `rbw` it adds:

* `rbw tui`, a full terminal UI for browsing and editing the vault;
* `rbw mcp`, a server that lets AI agents organize the vault without seeing
  secrets;
* `rbw bw`, the official `bw` command syntax for existing scripts;
* `lock_timeout = 0`, to never lock, with the key kept in the system keyring
  so a restarted agent unlocks without a password;
* live sync that reconnects on its own, clipboard clearing, and fixes for
  vaultwarden.

Bugs and requests go to the [issue
tracker](https://github.com/D3anDark/rbw/issues).

## Installation

Packages and archives for each release are on the [releases
page](https://github.com/D3anDark/rbw/releases). Each one needs
[`pinentry`](https://www.gnupg.org/related_software/pinentry/index.en.html)
for password prompts, and `secret-tool` (libsecret) to keep the key in the
system keyring with `lock_timeout = 0`.

The packages are named `rbw` and replace the `rbw` package of your
distribution, which builds the upstream version.

### Debian/Ubuntu

    sudo apt install ./rbw_<version>_amd64.deb

### Fedora

    sudo dnf install ./rbw-<version>.x86_64.rpm

### Arch Linux

    sudo pacman -U rbw-<version>-x86_64.pkg.tar.zst

### Other Linux (x86_64)

`rbw_<version>_linux_x86_64_static.tar.gz` holds static binaries that run on
any distribution: put `rbw` and `rbw-agent` in a directory on your `PATH`.
Shell completions are in `completion/`.

### macOS

Download `rbw_<version>_aarch64-apple-darwin.tar.gz` (Apple Silicon) or
`rbw_<version>_x86_64-apple-darwin.tar.gz` (Intel), put `rbw` and
`rbw-agent` on your `PATH` and install pinentry (`brew install
pinentry-mac`, then `rbw config set pinentry pinentry-mac`). The binaries
are not signed, so remove the quarantine flag first:
`xattr -d com.apple.quarantine rbw rbw-agent`. The system keyring is not
supported on macOS.

### Windows

`rbw` runs on Windows inside WSL, with the Linux build.

### From source

    cargo install --locked --git https://github.com/D3anDark/rbw rbw

## Configuration

Configuration options are set using the `rbw config` command. Available
configuration options:

* `email`: The email address to use as the account name when logging into the
  Bitwarden server. Required.
* `sso_id`: The SSO organization ID. Defaults to regular login process if unset.
* `base_url`: The URL of the Bitwarden server to use. Defaults to the official
  server at `https://api.bitwarden.com/` if unset.
* `identity_url`: The URL of the Bitwarden identity server to use. If unset,
  will use the `/identity` path on the configured `base_url`, or
  `https://identity.bitwarden.com/` if no `base_url` is set.
* `ui_url`: The URL of the Bitwarden UI to use. If unset,
  will default to `https://vault.bitwarden.com/`.
* `notifications_url`: The URL of the Bitwarden notifications server to use.
  If unset, will use the `/notifications` path on the configured `base_url`,
  or `https://notifications.bitwarden.com/` if no `base_url` is set.
* `lock_timeout`: The number of seconds to keep the master keys in memory for
  before requiring the password to be entered again. Setting this value to `0`
  disables automatic locking, and the account key is then also kept in the
  system keyring (Secret Service, through libsecret's `secret-tool`), so a
  restarted agent unlocks without asking for the password again. Any process
  that can read your keyring can then read your vault. `rbw lock`, `rbw purge`
  and any other `lock_timeout` remove the key from the keyring. Defaults to
  `3600` (one hour).
* `sync_interval`: `rbw` will automatically sync the database from the server
  at an interval of this many seconds, while the agent is running. Setting
  this value to `0` disables this behavior. Defaults to `3600` (one hour).
* `clipboard_timeout`: The number of seconds after which values copied to the
  clipboard by `rbw` are cleared again, unless something else was copied in
  the meantime. Setting this value to `0` disables this behavior. Defaults to
  `30`.
* `pinentry`: The
  [pinentry](https://www.gnupg.org/related_software/pinentry/index.html)
  executable to use. Defaults to `pinentry`.

### Profiles

`rbw` supports different configuration profiles, which can be switched
between by using the `RBW_PROFILE` environment variable. Setting it to a name
(for example, `RBW_PROFILE=work` or `RBW_PROFILE=personal`) can be used to
switch between several different vaults - each will use its own separate
configuration, local vault, and agent.

## Usage

Commands can generally be used directly, and will handle logging in or
unlocking as necessary. For instance, running `rbw ls` will run `rbw unlock` to
unlock the password database before generating the list of entries (but will
not attempt to log in to the server), `rbw sync` will automatically run `rbw
login` to log in to the server before downloading the password database (but
will not unlock the database), and `rbw add` will do both.

Logging into the server and unlocking the database will only be done as
necessary, so running `rbw login` when you are already logged in will do
nothing, and similarly for `rbw unlock`. If necessary, you can explicitly log
out by running `rbw purge`, and you can explicitly lock the database by running
`rbw lock` or `rbw stop-agent`.

`rbw help` can be used to get more information about the available
functionality.

Run `rbw get <name>` to get your passwords. If you also want to get the username
or the note associated, you can use the flag `--full`. You can also use the flag
`--field={field}` to get whatever default or custom field you want. The `--raw`
flag will show the output as JSON. In addition to matching against the name,
you can pass a UUID as the name to search for the entry with that id, or a
URL to search for an entry with a matching website entry.

### Terminal UI

Run `rbw tui` for an interactive view of the vault. `F1` lists every key.

* Type to filter; every word has to match the name, username, folder or a URI.
  `Tab` moves to the folder list on the left.
* `Enter` opens an entry. `Ctrl-y`, `Ctrl-b` and `Ctrl-t` copy the password,
  username and TOTP code of the selected entry without opening it, `Ctrl-o`
  opens its first URI in the browser.
* In an entry, `Enter` copies the selected field, `s` shows secrets, `h` shows
  the password history, `e` edits and `d` moves the entry to the trash. TOTP
  codes refresh by themselves and show how many seconds they have left.
* `Ctrl-a` creates a login, secure note, card, identity or SSH key. The form
  edits every field, including the name, folder (created when it does not
  exist yet), URIs and custom fields. `Ctrl-g` opens the password generator,
  `Enter` on a multi-line field opens `$EDITOR`, `Ctrl-s` saves. A changed
  password goes into the password history.
* `Ctrl-r` syncs, `Ctrl-l` locks. When the agent locks itself the UI hides the
  vault until it is unlocked again.

Copied values are cleared from the clipboard after `clipboard_timeout` seconds
(unless something else was copied in the meantime).

*Note to users of the official Bitwarden server (at bitwarden.com)*: The
official server has a tendency to detect command line traffic as bot traffic
(see [this issue](https://github.com/bitwarden/cli/issues/383) for details). In
order to use `rbw` with the official Bitwarden server, you will need to first
run `rbw register` to register each device using `rbw` with the Bitwarden
server. This will prompt you for your personal API key which you can find using
the instructions [here](https://bitwarden.com/help/article/personal-api-key/).

### AI agents (MCP)

`rbw mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io)
server on stdin and stdout, so an AI agent can help organize the vault. Its
tools list entries (name, username, folder, URIs and type) and folders, move
entries between folders (creating a folder when needed), rename and delete
folders, copy a username, password or TOTP code to the clipboard, return a
TOTP code, and sync.

Responses never contain passwords, notes, custom field values or card data.
Moving an entry changes only its folder, so nothing else about it is
rewritten. Entries that ask for the master password are refused for `copy`
and `get_totp`. The vault has to be unlocked first (`rbw unlock`); the server
never asks for the master password. Each tool call is logged to stderr.

To add it to an MCP client, run `rbw mcp` as a stdio server, for example:

    claude mcp add rbw -- rbw mcp

or, in a JSON configuration:

    { "mcpServers": { "rbw": { "command": "rbw", "args": ["mcp"] } } }

### The `bw` command syntax

`rbw bw` takes the official Bitwarden CLI's commands, so scripts written for
`bw` work without a session key:

    rbw bw get password github
    rbw bw list items --search mail | jq -r '.[].name'
    rbw bw status

Called through a link named `bw`, `rbw` does the same, so `bw` itself can
point at it:

    ln -s "$(command -v rbw)" ~/.local/bin/bw    # or: alias bw='rbw bw'

Supported: `login`, `logout`, `lock`, `unlock`, `sync`, `status`, `list
items|folders`, `get password|username|totp|notes|uri|item|folder`,
`generate`, `delete item`, `config server`, with `--raw`, `--pretty` and
`--quiet`. Searching, error messages, exit codes and the item JSON follow
`bw`, except that items have no `favorite`, `collectionIds`,
`attachments`, `creationDate` or `revisionDate`, which rbw does not keep,
and searching does not ignore accents (`zolw` does not find `żółw`).
`unlock` asks through pinentry, and `BW_SESSION` is ignored. `create`,
`edit`, `export` and `send` are not supported: use `rbw add` and `rbw edit`.

### SSH Agent

`rbw-agent` includes a built-in SSH agent for signing SSH authentication
challenges directly. To use it, ensure that rbw is running (in order to make
it start handling ssh agent requests), and then point your SSH client to the
SSH agent socket:

```sh
rbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
```

If you're using a profile, the socket will be located at
`"XDG_RUNTIME_DIR/rbw-<profile>/ssh-agent-socket"`.

### 2FA support

`rbw` supports the following 2FA mechanisms :

* Email
* Authenticator App
* Yubico OTP security key (https://support.yubico.com/hc/en-us/articles/360013712639-Testing-Yubico-OTP)

WebAuthn / Passkey and Duo security are unsupported 2FA mechanisms.

If you use only unsupported 2FA mechanism, you need to add a supported 2FA
mechanism on your bitwarden account to use rbw. It allows you to use rbw
with a supported mechanism, and use other clients with you preferred
2FA mechanism.

## Related projects

* [rofi-rbw](https://github.com/fdw/rofi-rbw): A rofi frontend for Bitwarden
* [bw-ssh](https://framagit.org/Glandos/bw-ssh/): Manage SSH key passphrases in Bitwarden
* [rbw-menu](https://github.com/rbuchberger/rbw-menu): Tiny menu picker for rbw
* [ulauncher-rbw](https://0xacab.org/varac-projects/ulauncher-rbw): [Ulauncher](https://ulauncher.io/) rbw extension
* [fuzzel-rbw](https://github.com/sammhansen/fuzzel-rbw): A fuzzel frontend for Bitwarden
