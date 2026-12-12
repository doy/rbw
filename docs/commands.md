# Commands

| Command | Does |
| --- | --- |
| `rbw get <name>` | Print the password. `--full` adds the username and notes, `--field <field>` prints any field, `--raw` prints JSON. The name can also be an id or a URL. |
| `rbw code <name>` | Print the current TOTP code (alias `totp`). |
| `rbw list`, `rbw search <term>` | List all entries, or the ones matching a term (alias `ls`). |
| `rbw add`, `rbw edit` | Create an entry, or edit one in `$EDITOR`. |
| `rbw generate <length> [name]` | Generate a password, and save it as a new entry when a name is given (alias `gen`). |
| `rbw remove <name>` | Delete an entry for good (alias `rm`). The TUI moves entries to the trash instead. |
| `rbw history <name>` | Show the password history. |
| `rbw tui` | Open the [terminal UI](tui.md). |
| `rbw bw ...` | Run a command in [`bw`'s syntax](bw.md). |
| `rbw mcp` | Run the [MCP server](mcp.md). |
| `rbw login`, `rbw unlock`, `rbw unlocked`, `rbw sync` | Log in, unlock, check whether unlocked, sync now. |
| `rbw lock`, `rbw purge`, `rbw stop-agent` | Lock, log out and delete the local copy, stop the agent. |
| `rbw config show\|set\|unset` | Read or change the [configuration](configuration.md). |
| `rbw gen-completions <shell>` | Print a completion script for bash, zsh, fish, nushell, elvish, PowerShell or Fig. |

`rbw help <command>` describes every option.

## SSH agent

`rbw-agent` includes an SSH agent that signs authentication challenges with
the SSH keys in your vault. Unlock `rbw` and point your SSH client at its
socket:

```sh
rbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
```

With a profile, the socket is `$XDG_RUNTIME_DIR/rbw-<profile>/ssh-agent-socket`.

## Two-factor authentication

Supported: email, authenticator apps (TOTP) and [Yubico
OTP](https://support.yubico.com/hc/en-us/articles/360013712639-Testing-Yubico-OTP)
security keys. WebAuthn, passkeys and Duo are not supported; if your account
uses only those, add a supported method as well and keep using the others in
other clients.

## Logging in

Commands log in and unlock as needed: `rbw ls` unlocks the database first,
`rbw sync` logs in first, and `rbw add` does both. Running `rbw login` or
`rbw unlock` when that is already done does nothing. `rbw lock` or `rbw
stop-agent` locks the database, `rbw purge` logs out.

**Official server (bitwarden.com):** the official server tends to treat
command line traffic as a bot (see [this
issue](https://github.com/bitwarden/cli/issues/383)). Run `rbw register`
once on each device first; it asks for your [personal API
key](https://bitwarden.com/help/article/personal-api-key/).

## Related projects

* [rofi-rbw](https://github.com/fdw/rofi-rbw): a rofi frontend
* [fuzzel-rbw](https://github.com/sammhansen/fuzzel-rbw): a fuzzel frontend
* [rbw-menu](https://github.com/rbuchberger/rbw-menu): a tiny menu picker
* [ulauncher-rbw](https://0xacab.org/varac-projects/ulauncher-rbw): an
  [Ulauncher](https://ulauncher.io/) extension
* [bw-ssh](https://framagit.org/Glandos/bw-ssh/): SSH key passphrases in
  Bitwarden
