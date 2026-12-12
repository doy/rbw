# Configuration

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
| `client_cert_path` | (unset) | A PEM file with a client certificate and key, for servers behind mutual TLS. |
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
