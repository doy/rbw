# The `bw` command syntax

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
