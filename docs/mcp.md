# AI agents (MCP)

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
