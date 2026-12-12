# Terminal UI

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
