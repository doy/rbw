// A Model Context Protocol server on stdin/stdout, for AI agents that help
// organize the vault. Secrets never appear in a response: the agent sees
// names, usernames, folders, URIs and types, can move entries between
// folders, and can put a password on the clipboard without reading it.

use std::io::{BufRead as _, Read as _};

use anyhow::Context as _;
use serde_json::{json, Value};

use super::{
    decrypt_cipher, decrypt_list_cipher, ensure_agent, load_db,
    resolve_folder, save_db, DecryptedData, ListField,
};

const PROTOCOL_VERSIONS: &[&str] =
    &["2025-06-18", "2025-03-26", "2024-11-05"];
// one JSON-RPC message per line; anything longer is not a request we serve
const MAX_LINE: u64 = 1024 * 1024;

pub fn run() -> anyhow::Result<()> {
    ensure_agent()?;
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut line = String::new();
    loop {
        line.clear();
        let n = (&mut stdin).take(MAX_LINE).read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        if !line.ends_with('\n') && u64::try_from(n) == Ok(MAX_LINE) {
            // drop the rest of the oversized line
            let mut rest = Vec::new();
            stdin.read_until(b'\n', &mut rest)?;
            write_message(
                &mut stdout,
                &error_response(&Value::Null, -32700, "message too long"),
            )?;
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle_message(&line) {
            write_message(&mut stdout, &response)?;
        }
    }
}

fn write_message(
    out: &mut impl std::io::Write,
    msg: &Value,
) -> anyhow::Result<()> {
    serde_json::to_writer(&mut *out, msg)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn error_response(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn handle_message(line: &str) -> Option<Value> {
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        return Some(error_response(&Value::Null, -32700, "parse error"));
    };
    // notifications have no id and get no answer
    let id = msg.get("id")?.clone();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let version = PROTOCOL_VERSIONS
                .iter()
                .find(|v| **v == requested)
                .unwrap_or(&PROTOCOL_VERSIONS[0]);
            json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "rbw",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "instructions": "Organize a Bitwarden vault. Responses never \
                    contain passwords; use copy to put one on the clipboard.",
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools() }),
        "tools/call" => {
            let name =
                params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            // the client keeps stderr as the server log
            eprintln!("rbw mcp: {name} {args}");
            match call_tool(name, &args) {
                Ok(value) => json!({
                    "content": [{ "type": "text", "text": value.to_string() }],
                    "isError": false,
                }),
                Err(err) => json!({
                    "content": [{ "type": "text", "text": format!("{err:#}") }],
                    "isError": true,
                }),
            }
        }
        _ => return Some(error_response(&id, -32601, "method not found")),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn tools() -> Value {
    let id = json!({ "type": "string", "description": "Entry id from list_entries" });
    json!([
        {
            "name": "list_entries",
            "description": "List vault entries with id, name, username, folder, URIs and type. No secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Case-insensitive words that must all appear in the name, username, folder or a URI" },
                    "folder": { "type": "string", "description": "Only entries in this folder; an empty string means entries without a folder" },
                },
            },
            "annotations": { "readOnlyHint": true },
        },
        {
            "name": "list_folders",
            "description": "List folders with the number of entries in each.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true },
        },
        {
            "name": "move_entries",
            "description": "Move entries to a folder, creating the folder if it does not exist. Only the folder changes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ids": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "folder": { "type": "string", "description": "Folder name; an empty string removes the entries from their folder" },
                },
                "required": ["ids", "folder"],
            },
            "annotations": { "destructiveHint": false, "idempotentHint": true },
        },
        {
            "name": "rename_folder",
            "description": "Rename a folder.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "folder": { "type": "string" },
                    "new_name": { "type": "string" },
                },
                "required": ["folder", "new_name"],
            },
            "annotations": { "destructiveHint": false, "idempotentHint": true },
        },
        {
            "name": "delete_folder",
            "description": "Delete a folder. Its entries are kept and end up without a folder.",
            "inputSchema": {
                "type": "object",
                "properties": { "folder": { "type": "string" } },
                "required": ["folder"],
            },
            "annotations": { "destructiveHint": false, "idempotentHint": true },
        },
        {
            "name": "copy",
            "description": "Copy the username, password or current TOTP code of an entry to the clipboard without returning it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": id,
                    "field": { "type": "string", "enum": ["username", "password", "totp"] },
                },
                "required": ["id", "field"],
            },
            "annotations": { "readOnlyHint": true },
        },
        {
            "name": "get_totp",
            "description": "Return the current TOTP code of an entry.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": id },
                "required": ["id"],
            },
            "annotations": { "readOnlyHint": true },
        },
        {
            "name": "sync",
            "description": "Fetch the latest vault from the server.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true },
        },
    ])
}

fn str_arg<'a>(args: &'a Value, name: &str) -> anyhow::Result<&'a str> {
    args.get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string argument '{name}'"))
}

fn call_tool(name: &str, args: &Value) -> anyhow::Result<Value> {
    crate::actions::unlocked().map_err(|_| {
        anyhow::anyhow!(
            "the vault is locked; ask the user to run `rbw unlock`"
        )
    })?;
    match name {
        "list_entries" => list_entries(
            args.get("query").and_then(Value::as_str),
            args.get("folder").and_then(Value::as_str),
        ),
        "list_folders" => list_folders(),
        "move_entries" => {
            let ids = args
                .get("ids")
                .and_then(Value::as_array)
                .context("missing array argument 'ids'")?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .context("ids must be strings")
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            move_entries(&ids, str_arg(args, "folder")?)
        }
        "rename_folder" => rename_folder(
            str_arg(args, "folder")?,
            str_arg(args, "new_name")?,
        ),
        "delete_folder" => delete_folder(str_arg(args, "folder")?),
        "copy" => copy(str_arg(args, "id")?, str_arg(args, "field")?),
        "get_totp" => Ok(json!({ "code": totp(str_arg(args, "id")?)? })),
        "sync" => {
            crate::actions::sync()?;
            Ok(json!({ "synced": true }))
        }
        _ => Err(anyhow::anyhow!("unknown tool '{name}'")),
    }
}

fn list_entries(
    query: Option<&str>,
    folder: Option<&str>,
) -> anyhow::Result<Value> {
    let db = load_db()?;
    let fields = [
        ListField::Name,
        ListField::User,
        ListField::Folder,
        ListField::Uri,
        ListField::EntryType,
    ];
    let words: Vec<String> = query
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let mut entries = Vec::new();
    for entry in &db.entries {
        let c = decrypt_list_cipher(entry, &fields)?;
        if let Some(folder) = folder {
            if c.folder.as_deref().unwrap_or("") != folder {
                continue;
            }
        }
        if !words.is_empty() {
            let mut haystack = format!(
                "{}\n{}\n{}",
                c.name.as_deref().unwrap_or(""),
                c.user.as_deref().unwrap_or(""),
                c.folder.as_deref().unwrap_or(""),
            );
            for uri in c.uris.iter().flatten() {
                haystack.push('\n');
                haystack.push_str(uri);
            }
            let haystack = haystack.to_lowercase();
            if !words.iter().all(|w| haystack.contains(w)) {
                continue;
            }
        }
        entries.push(c);
    }
    entries.sort_by_cached_key(|c| {
        c.name.as_deref().unwrap_or("").to_lowercase()
    });
    Ok(serde_json::to_value(entries)?)
}

// folder ids and names as the server has them, so empty folders show up too
pub(super) fn server_folders(
    db: &mut rbw::db::Db,
) -> anyhow::Result<Vec<(String, String)>> {
    let folders = with_token(db, |access, refresh| {
        rbw::actions::list_folders(access, refresh)
    })?;
    folders
        .into_iter()
        .map(|(id, name)| {
            Ok((id, crate::actions::decrypt(&name, None, None)?))
        })
        .collect()
}

fn find_folder(db: &mut rbw::db::Db, name: &str) -> anyhow::Result<String> {
    server_folders(db)?
        .into_iter()
        .find(|(_, n)| n == name)
        .map(|(id, _)| id)
        .with_context(|| format!("no folder named '{name}'"))
}

fn list_folders() -> anyhow::Result<Value> {
    let mut db = load_db()?;
    let mut folders = server_folders(&mut db)?;
    folders.sort_by_cached_key(|(_, name)| name.to_lowercase());
    let count = |id: Option<&str>| {
        db.entries
            .iter()
            .filter(|e| e.folder_id.as_deref() == id)
            .count()
    };
    let mut out: Vec<Value> = folders
        .iter()
        .map(|(id, name)| json!({ "name": name, "entries": count(Some(id)) }))
        .collect();
    out.push(json!({ "name": "", "entries": count(None), "note": "entries without a folder" }));
    Ok(Value::Array(out))
}

fn move_entries(ids: &[String], folder: &str) -> anyhow::Result<Value> {
    let mut db = load_db()?;
    if ids.is_empty() {
        return Err(anyhow::anyhow!("'ids' is empty"));
    }
    if let Some(missing) = ids
        .iter()
        .find(|id| !db.entries.iter().any(|e| &e.id == *id))
    {
        return Err(anyhow::anyhow!("no entry with id '{missing}'"));
    }
    let folder_id = if folder.is_empty() {
        None
    } else {
        Some(resolve_folder(&mut db, folder)?)
    };
    with_token(&mut db, |access, refresh| {
        rbw::actions::move_ciphers(access, refresh, ids, folder_id.as_deref())
    })?;
    crate::actions::sync()?;
    Ok(json!({ "moved": ids.len(), "folder": folder }))
}

fn rename_folder(folder: &str, new_name: &str) -> anyhow::Result<Value> {
    if new_name.trim().is_empty() {
        return Err(anyhow::anyhow!("the new name is empty"));
    }
    let mut db = load_db()?;
    let id = find_folder(&mut db, folder)?;
    let name = crate::actions::encrypt(new_name, None)?;
    with_token(&mut db, |access, refresh| {
        rbw::actions::rename_folder(access, refresh, &id, &name)
    })?;
    crate::actions::sync()?;
    Ok(json!({ "renamed": folder, "to": new_name }))
}

fn delete_folder(folder: &str) -> anyhow::Result<Value> {
    let mut db = load_db()?;
    let id = find_folder(&mut db, folder)?;
    let freed = db
        .entries
        .iter()
        .filter(|e| e.folder_id.as_deref() == Some(id.as_str()))
        .count();
    with_token(&mut db, |access, refresh| {
        rbw::actions::delete_folder(access, refresh, &id)
    })?;
    crate::actions::sync()?;
    Ok(json!({ "deleted": folder, "entries_without_folder_now": freed }))
}

fn login_data(
    id: &str,
) -> anyhow::Result<(Option<String>, Option<String>, Option<String>)> {
    let db = load_db()?;
    let entry = db
        .entries
        .iter()
        .find(|e| e.id == id)
        .with_context(|| format!("no entry with id '{id}'"))?;
    if entry.master_password_reprompt() {
        return Err(anyhow::anyhow!(
            "this entry asks for the master password; the user has to open it"
        ));
    }
    match decrypt_cipher(entry)?.data {
        DecryptedData::Login {
            username,
            password,
            totp,
            ..
        } => Ok((username, password, totp)),
        _ => Err(anyhow::anyhow!("entry '{id}' is not a login")),
    }
}

fn totp(id: &str) -> anyhow::Result<String> {
    let (_, _, totp) = login_data(id)?;
    super::generate_totp(&totp.context("this entry has no TOTP secret")?)
}

fn copy(id: &str, field: &str) -> anyhow::Result<Value> {
    let value = match field {
        "totp" => totp(id)?,
        "username" => {
            login_data(id)?.0.context("this entry has no username")?
        }
        "password" => {
            login_data(id)?.1.context("this entry has no password")?
        }
        _ => {
            return Err(anyhow::anyhow!(
                "field must be username, password or totp"
            ))
        }
    };
    crate::actions::clipboard_store(&value)?;
    Ok(json!({ "copied": field }))
}

// runs an API call and keeps a refreshed access token
fn with_token<T>(
    db: &mut rbw::db::Db,
    f: impl FnOnce(&str, &str) -> rbw::error::Result<(Option<String>, T)>,
) -> anyhow::Result<T> {
    let (access, refresh) = db
        .access_token
        .clone()
        .zip(db.refresh_token.clone())
        .context("not logged in; ask the user to run `rbw login`")?;
    let (new_access, value) = f(&access, &refresh)?;
    if let Some(new_access) = new_access {
        db.access_token = Some(new_access);
        save_db(db)?;
    }
    Ok(value)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn protocol_messages() {
        let init = handle_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");

        let newer = handle_message(
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}"#,
        )
        .unwrap();
        assert_eq!(newer["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);

        assert!(handle_message(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none());
        assert_eq!(handle_message("{oops").unwrap()["error"]["code"], -32700);
        assert_eq!(
            handle_message(r#"{"jsonrpc":"2.0","id":"x","method":"nope"}"#)
                .unwrap()["error"]["code"],
            -32601
        );

        let list = handle_message(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        )
        .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"move_entries") && names.contains(&"copy"));
    }
}
