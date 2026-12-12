// The official Bitwarden CLI's command syntax (`bw get password github`,
// `bw list items --search x`, `bw status`, ...) on top of rbw's agent, so
// scripts written for `bw` keep working. Runs as `rbw bw ...`, or as `bw`
// when the rbw binary is called through a link of that name. Output follows
// bw: JSON in bw's item format, no trailing newline unless stdout is a
// terminal, "Not found." and exit code 1 on errors. BW_SESSION and --session
// are accepted and ignored: the agent holds the keys.

use std::io::{IsTerminal as _, Write as _};

use anyhow::Context as _;

use super::{
    decrypt_cipher, generate_totp, load_db, matches_url, DecryptedCipher,
    DecryptedData,
};

const USAGE: &str = "Usage: bw <command> [options]

rbw's bw compatibility. Commands:
  login [email]            log in and unlock
  logout                   log out and remove the local vault
  lock                     lock the vault
  unlock [--raw]           unlock the vault (rbw asks through pinentry)
  sync [--last]            sync the vault
  status                   login and lock status as JSON
  list items [--search <term>] [--url <url>] [--folderid <id|null|notnull>]
  list folders [--search <term>]
  get password|username|totp|notes|uri|item|folder <id or search term>
  generate [-u] [-l] [-n] [-s] [--length <n>]
  generate -p [--words <n>] [--separator <s>] [--capitalize] [--includeNumber]
  delete item <id> [--permanent]
  config server [url]

Global options: --raw, --pretty, --quiet; --session and --nointeraction are
accepted and ignored.";

// what `bw unlock --raw` prints: scripts store it in BW_SESSION, which rbw
// never reads
const SESSION: &str = "rbw-agent-holds-the-keys";

struct Opts {
    args: Vec<String>,
    flags: Vec<String>,
    values: Vec<(String, String)>,
    pretty: bool,
    quiet: bool,
}

impl Opts {
    fn parse(argv: &[String]) -> anyhow::Result<Self> {
        const WITH_VALUE: &[&str] = &[
            "--session",
            "--search",
            "--url",
            "--folderid",
            "--collectionid",
            "--organizationid",
            "--length",
            "--words",
            "--separator",
            "--passwordenv",
            "--passwordfile",
            "--method",
            "--code",
            "--apikey",
            "--sso",
        ];
        let mut opts = Self {
            args: vec![],
            flags: vec![],
            values: vec![],
            pretty: false,
            quiet: false,
        };
        let mut it = argv.iter();
        while let Some(arg) = it.next() {
            if let Some((name, value)) =
                arg.split_once('=').filter(|_| arg.starts_with("--"))
            {
                opts.values.push((name.to_string(), value.to_string()));
            } else if WITH_VALUE.contains(&arg.as_str()) {
                let value = it
                    .next()
                    .with_context(|| format!("{arg} needs a value"))?;
                opts.values.push((arg.clone(), value.clone()));
            } else if arg == "--pretty" {
                opts.pretty = true;
            } else if arg == "--quiet" {
                opts.quiet = true;
            } else if arg == "--response" {
                anyhow::bail!("--response is not supported by rbw's bw");
            } else if arg.starts_with('-') && arg.len() > 1 {
                // -uln is -u -l -n
                if arg.starts_with("--") {
                    opts.flags.push(arg.clone());
                } else {
                    opts.flags
                        .extend(arg[1..].chars().map(|c| format!("-{c}")));
                }
            } else {
                opts.args.push(arg.clone());
            }
        }
        Ok(opts)
    }

    fn flag(&self, names: &[&str]) -> bool {
        self.flags.iter().any(|f| names.contains(&f.as_str()))
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn arg(&self, i: usize) -> Option<&str> {
        self.args.get(i).map(String::as_str)
    }
}

// errors bw users and scripts already know how to read
#[derive(Debug)]
struct BwError(String);

impl std::fmt::Display for BwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BwError {}

fn not_found() -> anyhow::Error {
    BwError("Not found.".to_string()).into()
}

pub fn main(argv: &[String]) -> ! {
    let res = Opts::parse(argv).and_then(|opts| {
        let out = run(&opts)?;
        if !opts.quiet {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(out.as_bytes())?;
            if std::io::stdout().is_terminal() && !out.is_empty() {
                stdout.write_all(b"\n")?;
            }
            stdout.flush()?;
        }
        Ok(())
    });
    if let Err(e) = res {
        let quiet = argv.iter().any(|a| a == "--quiet");
        if !quiet {
            match e.downcast_ref::<BwError>() {
                Some(e) => eprint!("{e}"),
                None => eprint!("{e:#}"),
            }
            if std::io::stderr().is_terminal() {
                eprintln!();
            }
        }
        std::process::exit(1);
    }
    std::process::exit(0);
}

fn run(opts: &Opts) -> anyhow::Result<String> {
    if opts.flag(&["--version", "-v"]) && opts.args.is_empty() {
        return Ok(env!("CARGO_PKG_VERSION").to_string());
    }
    let Some(command) = opts.arg(0) else {
        return Ok(USAGE.to_string());
    };
    if opts.flag(&["--help", "-h"]) || command == "help" {
        return Ok(USAGE.to_string());
    }
    let what = opts.arg(1);
    match command {
        "login" => {
            if let Some(email) = what {
                let config = rbw::config::Config::load().unwrap_or_default();
                if config.email.as_deref() != Some(email) {
                    super::config_set("email", email)?;
                }
            }
            super::unlock()?;
            Ok("You are logged in!".to_string())
        }
        "logout" => {
            super::purge()?;
            Ok("You have logged out.".to_string())
        }
        "lock" => {
            super::lock()?;
            Ok("Your vault is locked.".to_string())
        }
        "unlock" => {
            if what.is_some()
                || opts.value("--passwordenv").is_some()
                || opts.value("--passwordfile").is_some()
            {
                eprintln!(
                    "rbw's bw ignores the given password and asks through pinentry"
                );
            }
            super::unlock()?;
            Ok(if opts.flag(&["--raw"]) {
                SESSION.to_string()
            } else {
                "Your vault is now unlocked!".to_string()
            })
        }
        "sync" => {
            if opts.flag(&["--last"]) {
                return Ok(last_sync().unwrap_or_default());
            }
            super::sync()?;
            Ok("Syncing complete.".to_string())
        }
        "status" => status(opts),
        "list" => list(opts, what),
        "get" => get(opts, what, opts.arg(2)),
        "generate" => Ok(generate(opts)?),
        "delete" => delete(opts, what, opts.arg(2)),
        "config" => config(what, opts.arg(2)),
        "create" | "edit" | "restore" | "move" | "share" | "confirm"
        | "import" | "export" | "encode" | "send" | "receive" | "serve"
        | "device-approval" => Err(BwError(format!(
            "`bw {command}` is not supported by rbw's bw compatibility; use \
             rbw add, rbw edit or rbw generate instead"
        ))
        .into()),
        _ => Err(BwError(format!(
            "Invalid command: {command}\nSee --help for a list of available \
             commands."
        ))
        .into()),
    }
}

fn to_json(
    opts: &Opts,
    value: &impl serde::Serialize,
) -> anyhow::Result<String> {
    Ok(if opts.pretty {
        serde_json::to_string_pretty(value)?
    } else {
        serde_json::to_string(value)?
    })
}

fn last_sync() -> Option<String> {
    let config = rbw::config::Config::load().ok()?;
    let email = config.email.as_ref()?;
    let path = rbw::dirs::db_file(&config.server_name(), email);
    let mtime = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(humantime::format_rfc3339_millis(mtime).to_string())
}

fn status(opts: &Opts) -> anyhow::Result<String> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Status {
        server_url: Option<String>,
        last_sync: Option<String>,
        user_email: Option<String>,
        status: &'static str,
    }
    let config = rbw::config::Config::load().unwrap_or_default();
    let logged_in = load_db().is_ok_and(|db| !db.needs_login());
    let status = if !logged_in {
        "unauthenticated"
    } else if super::unlocked().is_ok() {
        "unlocked"
    } else {
        "locked"
    };
    to_json(
        opts,
        &Status {
            server_url: config.base_url.clone(),
            last_sync: last_sync().filter(|_| logged_in),
            user_email: config.email.filter(|_| logged_in),
            status,
        },
    )
}

#[derive(serde::Serialize)]
struct Folder {
    name: String,
    object: &'static str,
    id: Option<String>,
}

fn folders() -> anyhow::Result<Vec<Folder>> {
    let mut db = load_db()?;
    let mut folders: Vec<Folder> = super::mcp::server_folders(&mut db)?
        .into_iter()
        .map(|(id, name)| Folder {
            name,
            object: "folder",
            id: Some(id),
        })
        .collect();
    folders.sort_by_cached_key(|f| f.name.to_lowercase());
    folders.push(Folder {
        name: "No Folder".to_string(),
        object: "folder",
        id: Some(String::new()),
    });
    Ok(folders)
}

// bw's basic search: every word of the query occurs in the name, the
// subtitle (username, card brand and last digits, identity name, SSH key
// fingerprint), a URI's host name or the notes, or is the start of the id.
// shortcut: no Unicode NFD folding, so "zolw" does not find "żółw" as bw does;
// add it if users ask.
fn search_matches(cipher: &DecryptedCipher, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    let has = |s: &str, term: &str| s.to_lowercase().contains(term);
    let subtitle = subtitle(&cipher.data);
    let hosts: Vec<String> = match &cipher.data {
        DecryptedData::Login {
            uris: Some(uris), ..
        } => uris.iter().filter_map(|u| host_name(&u.uri)).collect(),
        _ => vec![],
    };
    query.split_whitespace().all(|term| {
        has(&cipher.name, term)
            || (term.len() >= 8 && cipher.id.starts_with(term))
            || subtitle.as_deref().is_some_and(|s| has(s, term))
            || hosts.iter().any(|h| has(h, term))
            || cipher.notes.as_deref().is_some_and(|n| has(n, term))
    })
}

fn subtitle(data: &DecryptedData) -> Option<String> {
    match data {
        DecryptedData::Login { username, .. } => username.clone(),
        DecryptedData::Card { brand, number, .. } => {
            let mut s = brand.clone();
            if let Some(number) = number.as_deref().filter(|n| n.len() >= 4) {
                let s = s.get_or_insert_with(String::new);
                if !s.is_empty() {
                    s.push_str(", ");
                }
                // bw shows the last 5 digits of an Amex card
                let amex = number.len() >= 5
                    && (number.starts_with("34") || number.starts_with("37"));
                let count = if amex { 5 } else { 4 };
                s.push('*');
                s.push_str(
                    number.get(number.len() - count..).unwrap_or(number),
                );
            }
            s
        }
        DecryptedData::Identity {
            first_name,
            last_name,
            ..
        } => match (first_name, last_name) {
            (None, None) => None,
            (first, last) => Some(
                [first.as_deref(), last.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
        },
        DecryptedData::SshKey { fingerprint, .. } => fingerprint.clone(),
        DecryptedData::SecureNote => None,
    }
}

fn host_name(uri: &str) -> Option<String> {
    url::Url::parse(uri)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| url::Url::parse(&format!("http://{uri}")).ok())
        .and_then(|u| u.host_str().map(str::to_string))
}

fn search(
    db: &rbw::db::Db,
    keep: impl Fn(&rbw::db::Entry, &DecryptedCipher) -> bool,
) -> anyhow::Result<Vec<(rbw::db::Entry, DecryptedCipher)>> {
    let mut found = vec![];
    for entry in &db.entries {
        let cipher = decrypt_cipher(entry)?;
        if keep(entry, &cipher) {
            found.push((entry.clone(), cipher));
        }
    }
    found.sort_by_cached_key(|(_, c)| c.name.to_lowercase());
    Ok(found)
}

fn find_one(
    db: &rbw::db::Db,
    term: &str,
    keep: impl Fn(&DecryptedCipher) -> bool,
) -> anyhow::Result<(rbw::db::Entry, DecryptedCipher)> {
    if let Some(entry) = db.entries.iter().find(|e| e.id == term) {
        let cipher = decrypt_cipher(entry)?;
        return if keep(&cipher) {
            Ok((entry.clone(), cipher))
        } else {
            Err(not_found())
        };
    }
    // like bw, entries without the requested field drop out before an
    // ambiguous match is an error
    let mut found = search(db, |_, c| search_matches(c, term))?;
    found.retain(|(_, c)| keep(c));
    match found.len() {
        0 => Err(not_found()),
        1 => Ok(found.remove(0)),
        _ => Err(multiple_results(found.iter().map(|(e, _)| e.id.as_str()))),
    }
}

fn multiple_results<'a>(ids: impl Iterator<Item = &'a str>) -> anyhow::Error {
    let mut msg = "More than one result was found. Try getting a specific \
                   object by `id` instead. The following objects were found:"
        .to_string();
    for id in ids {
        msg.push('\n');
        msg.push_str(id);
    }
    BwError(msg).into()
}

fn list(opts: &Opts, what: Option<&str>) -> anyhow::Result<String> {
    match what {
        Some("items") => {
            super::unlock()?;
            let db = load_db()?;
            let url = opts
                .value("--url")
                .map(|u| {
                    url::Url::parse(u)
                        .with_context(|| format!("couldn't parse url {u}"))
                })
                .transpose()?;
            let term = opts.value("--search");
            let folder = opts.value("--folderid");
            let found = search(&db, |entry, c| {
                term.is_none_or(|t| search_matches(c, t))
                    && url.as_ref().is_none_or(|url| match &c.data {
                        DecryptedData::Login {
                            uris: Some(uris), ..
                        } => uris
                            .iter()
                            .any(|u| matches_url(&u.uri, u.match_type, url)),
                        _ => false,
                    })
                    && match folder {
                        None => true,
                        Some("null") => entry.folder_id.is_none(),
                        Some("notnull") => entry.folder_id.is_some(),
                        Some(id) => entry.folder_id.as_deref() == Some(id),
                    }
            })?;
            let items: Vec<Item> =
                found.iter().map(|(e, c)| Item::new(e, c)).collect();
            to_json(opts, &items)
        }
        Some("folders") => {
            super::unlock()?;
            let term = opts.value("--search").map(str::to_lowercase);
            let folders: Vec<Folder> = folders()?
                .into_iter()
                .filter(|f| {
                    term.as_ref()
                        .is_none_or(|t| f.name.to_lowercase().contains(t))
                })
                .collect();
            to_json(opts, &folders)
        }
        Some(
            "collections" | "organizations" | "org-collections"
            | "org-members",
        ) => Ok("[]".to_string()),
        _ => Err(BwError(format!(
            "Unknown object '{}'.",
            what.unwrap_or_default()
        ))
        .into()),
    }
}

fn get(
    opts: &Opts,
    what: Option<&str>,
    term: Option<&str>,
) -> anyhow::Result<String> {
    let Some(term) = term else {
        return Err(
            BwError("error: missing required argument 'id'".into()).into()
        );
    };
    super::unlock()?;
    if what == Some("folder") {
        let term_lower = term.to_lowercase();
        let mut found: Vec<Folder> = folders()?
            .into_iter()
            .filter(|f| {
                f.id.as_deref() == Some(term)
                    || f.name.to_lowercase().contains(&term_lower)
            })
            .collect();
        return match found.len() {
            1 => to_json(opts, &found.remove(0)),
            0 => Err(not_found()),
            _ => Err(multiple_results(
                found.iter().map(|f| f.id.as_deref().unwrap_or_default()),
            )),
        };
    }
    let db = load_db()?;
    match what {
        Some("item") => {
            let (entry, cipher) = find_one(&db, term, |_| true)?;
            to_json(opts, &Item::new(&entry, &cipher))
        }
        Some(
            field @ ("password" | "username" | "totp" | "uri" | "notes"),
        ) => {
            let (_, cipher) =
                find_one(&db, term, |c| field_value(c, field).is_some())?;
            let value = field_value(&cipher, field).ok_or_else(not_found)?;
            if field == "totp" {
                generate_totp(&value)
            } else {
                Ok(value)
            }
        }
        Some("exposed") => Err(BwError(
            "`bw get exposed` is not supported by rbw's bw".to_string(),
        )
        .into()),
        _ => Err(BwError(format!(
            "Unknown object '{}'.",
            what.unwrap_or_default()
        ))
        .into()),
    }
}

// the field `bw get <field>` prints (the TOTP secret for totp), if it is
// not blank
fn field_value(cipher: &DecryptedCipher, field: &str) -> Option<String> {
    let value = match (&cipher.data, field) {
        (_, "notes") => cipher.notes.as_ref(),
        (DecryptedData::Login { password, .. }, "password") => {
            password.as_ref()
        }
        (DecryptedData::Login { username, .. }, "username") => {
            username.as_ref()
        }
        (DecryptedData::Login { totp, .. }, "totp") => totp.as_ref(),
        (DecryptedData::Login { uris, .. }, "uri") => {
            uris.as_ref().and_then(|u| u.first()).map(|u| &u.uri)
        }
        _ => None,
    }?;
    (!value.trim().is_empty()).then(|| value.clone())
}

fn delete(
    opts: &Opts,
    what: Option<&str>,
    id: Option<&str>,
) -> anyhow::Result<String> {
    if what != Some("item") {
        return Err(
            BwError("rbw's bw can only delete items".to_string()).into()
        );
    }
    let id = id.ok_or_else(not_found)?;
    super::unlock()?;
    let mut db = load_db()?;
    if !db.entries.iter().any(|e| e.id == id) {
        return Err(not_found());
    }
    let access_token = db.access_token.clone().context("not logged in")?;
    let refresh_token = db.refresh_token.clone().context("not logged in")?;
    let trash = !opts.flag(&["--permanent", "-p"]);
    if let (Some(access_token), ()) =
        rbw::actions::remove(&access_token, &refresh_token, id, trash)?
    {
        db.access_token = Some(access_token);
        super::save_db(&db)?;
    }
    crate::actions::sync()?;
    Ok(String::new())
}

fn config(what: Option<&str>, value: Option<&str>) -> anyhow::Result<String> {
    if what != Some("server") {
        return Err(BwError(
            "rbw's bw only supports `bw config server`".to_string(),
        )
        .into());
    }
    if let Some(url) = value {
        super::config_set("base_url", url)?;
        return Ok("Saved setting `config`.".to_string());
    }
    let config = rbw::config::Config::load().unwrap_or_default();
    Ok(config
        .base_url
        .unwrap_or_else(|| "https://vault.bitwarden.com".to_string()))
}

fn generate(opts: &Opts) -> anyhow::Result<String> {
    use rand::seq::{IndexedMutRandom as _, IndexedRandom as _};
    let mut rng = rand::rng();
    if opts.flag(&["--passphrase", "-p"]) {
        let words: usize = opts
            .value("--words")
            .map_or(Ok(3), str::parse)
            .context("--words must be a number")?;
        anyhow::ensure!(words >= 3, "--words must be at least 3");
        let mut words: Vec<String> =
            rbw::pwgen::pwgen(rbw::pwgen::Type::Diceware, words)
                .split(' ')
                .map(str::to_string)
                .collect();
        if opts.flag(&["--capitalize"]) {
            for w in &mut words {
                let mut c = w.chars();
                if let Some(first) = c.next() {
                    *w = first.to_uppercase().chain(c).collect();
                }
            }
        }
        if opts.flag(&["--includeNumber"]) {
            let digits: Vec<char> = ('0'..='9').collect();
            if let Some(w) = words.choose_mut(&mut rng) {
                w.push(*digits.choose(&mut rng).unwrap());
            }
        }
        return Ok(words.join(opts.value("--separator").unwrap_or("-")));
    }
    let length: usize = opts
        .value("--length")
        .map_or(Ok(14), str::parse)
        .context("--length must be a number")?;
    anyhow::ensure!(length >= 5, "Length must be at least 5.");
    let mut classes: Vec<&[u8]> = vec![];
    for (flag, class) in [
        ("-u", &b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"[..]),
        ("-l", &b"abcdefghijklmnopqrstuvwxyz"[..]),
        ("-n", &b"0123456789"[..]),
        ("-s", &b"!@#$%^&*"[..]),
    ] {
        if opts.flag(&[flag]) {
            classes.push(class);
        }
    }
    if classes.is_empty() {
        classes = vec![
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            b"abcdefghijklmnopqrstuvwxyz",
            b"0123456789",
        ];
    }
    let all: Vec<u8> = classes.concat();
    // one of each chosen class, like bw, then shuffle
    let mut pw: Vec<u8> = classes
        .iter()
        .map(|c| *c.choose(&mut rng).unwrap())
        .collect();
    while pw.len() < length {
        pw.push(*all.choose(&mut rng).unwrap());
    }
    rand::seq::SliceRandom::shuffle(&mut pw[..], &mut rng);
    Ok(String::from_utf8(pw)?)
}

// bw's item JSON. rbw does not keep favorite, collections, attachments or
// the creation and revision dates, so those keys are left out.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(rename = "type")]
    ty: u8,
    name: String,
    reprompt: u8,
    id: String,
    object: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    fields: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_note: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<serde_json::Value>,
    password_history: Vec<serde_json::Value>,
}

// bw leaves out keys whose value is null
fn compact(pairs: &[(&str, Option<&String>)]) -> serde_json::Value {
    serde_json::Value::Object(
        pairs
            .iter()
            .filter_map(|(k, v)| {
                v.map(|v| ((*k).to_string(), v.clone().into()))
            })
            .collect(),
    )
}

impl Item {
    fn new(entry: &rbw::db::Entry, c: &DecryptedCipher) -> Self {
        let mut item = Self {
            ty: 0,
            name: c.name.clone(),
            reprompt: u8::from(entry.master_password_reprompt()),
            id: entry.id.clone(),
            object: "item",
            organization_id: entry.org_id.clone(),
            folder_id: entry.folder_id.clone(),
            notes: c.notes.clone(),
            key: entry.key.clone(),
            fields: c
                .fields
                .iter()
                .map(|f| {
                    let mut v = compact(&[
                        ("name", f.name.as_ref()),
                        ("value", f.value.as_ref()),
                    ]);
                    v["type"] = serde_json::json!(f
                        .ty
                        .unwrap_or(rbw::api::FieldType::Text));
                    v
                })
                .collect(),
            login: None,
            secure_note: None,
            card: None,
            identity: None,
            ssh_key: None,
            password_history: c
                .history
                .iter()
                .map(|h| {
                    serde_json::json!({
                        "lastUsedDate": h.last_used_date,
                        "password": h.password,
                    })
                })
                .collect(),
        };
        match &c.data {
            DecryptedData::Login {
                username,
                password,
                totp,
                uris,
            } => {
                item.ty = 1;
                let mut login = compact(&[
                    ("username", username.as_ref()),
                    ("password", password.as_ref()),
                    ("totp", totp.as_ref()),
                ]);
                login["uris"] = uris
                    .iter()
                    .flatten()
                    .map(|u| {
                        let mut v = serde_json::json!({ "uri": u.uri });
                        if let Some(m) = u.match_type {
                            v["match"] = serde_json::json!(m);
                        }
                        v
                    })
                    .collect::<Vec<_>>()
                    .into();
                item.login = Some(login);
            }
            DecryptedData::SecureNote => {
                item.ty = 2;
                item.secure_note = Some(serde_json::json!({ "type": 0 }));
            }
            DecryptedData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
            } => {
                item.ty = 3;
                item.card = Some(compact(&[
                    ("cardholderName", cardholder_name.as_ref()),
                    ("brand", brand.as_ref()),
                    ("number", number.as_ref()),
                    ("expMonth", exp_month.as_ref()),
                    ("expYear", exp_year.as_ref()),
                    ("code", code.as_ref()),
                ]));
            }
            DecryptedData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                ssn,
                license_number,
                passport_number,
                username,
            } => {
                item.ty = 4;
                item.identity = Some(compact(&[
                    ("title", title.as_ref()),
                    ("firstName", first_name.as_ref()),
                    ("middleName", middle_name.as_ref()),
                    ("lastName", last_name.as_ref()),
                    ("address1", address1.as_ref()),
                    ("address2", address2.as_ref()),
                    ("address3", address3.as_ref()),
                    ("city", city.as_ref()),
                    ("state", state.as_ref()),
                    ("postalCode", postal_code.as_ref()),
                    ("country", country.as_ref()),
                    ("email", email.as_ref()),
                    ("phone", phone.as_ref()),
                    ("ssn", ssn.as_ref()),
                    ("username", username.as_ref()),
                    ("passportNumber", passport_number.as_ref()),
                    ("licenseNumber", license_number.as_ref()),
                ]));
            }
            DecryptedData::SshKey {
                public_key,
                fingerprint,
                private_key,
            } => {
                item.ty = 5;
                item.ssh_key = Some(compact(&[
                    ("privateKey", private_key.as_ref()),
                    ("publicKey", public_key.as_ref()),
                    ("keyFingerprint", fingerprint.as_ref()),
                ]));
            }
        }
        item
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn opts(args: &[&str]) -> Opts {
        Opts::parse(
            &args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn parses_bw_arguments() {
        let o = opts(&[
            "list",
            "items",
            "--search",
            "git",
            "--session",
            "x",
            "--pretty",
        ]);
        assert_eq!(o.args, ["list", "items"]);
        assert_eq!(o.value("--search"), Some("git"));
        assert!(o.pretty);
        let o = opts(&["generate", "-uln", "--length=20"]);
        assert!(o.flag(&["-u"]) && o.flag(&["-l"]) && o.flag(&["-n"]));
        assert!(!o.flag(&["-s"]));
        assert_eq!(o.value("--length"), Some("20"));
    }

    #[test]
    fn searches_like_bw() {
        let cipher = |name: &str, data| DecryptedCipher {
            id: "5bbbfa21-c09e-4df1-a8c8-5f010584bbbb".to_string(),
            folder: None,
            name: name.to_string(),
            data,
            fields: vec![],
            notes: Some("line1\nline2".to_string()),
            history: vec![],
        };
        let login = cipher(
            "GitHub",
            DecryptedData::Login {
                username: Some("Dean".to_string()),
                password: Some("pw".to_string()),
                totp: None,
                uris: Some(vec![super::super::DecryptedUri {
                    uri: "https://www.github.com/login?x=1".to_string(),
                    match_type: None,
                }]),
            },
        );
        for (query, found) in [
            ("dean", true),
            ("hub DEAN", true),
            ("hub gmail", false),
            ("www.github", true),
            ("login", false),
            ("line2", true),
            ("5bbbfa21", true),
            ("5bbbfa2", false),
            ("https", false),
        ] {
            assert_eq!(search_matches(&login, query), found, "{query}");
        }
        let card = cipher(
            "Amex",
            DecryptedData::Card {
                cardholder_name: None,
                number: Some("371449635398431".to_string()),
                brand: Some("Amex".to_string()),
                exp_month: None,
                exp_year: None,
                code: None,
            },
        );
        assert_eq!(subtitle(&card.data).as_deref(), Some("Amex, *98431"));
        assert!(search_matches(&card, "*98431"));
    }

    #[test]
    fn generates_like_bw() {
        let pw =
            generate(&opts(&["generate", "-n", "--length", "12"])).unwrap();
        assert_eq!(pw.len(), 12);
        assert!(pw.bytes().all(|b| b.is_ascii_digit()));
        let pw = generate(&opts(&["generate", "-u", "-s"])).unwrap();
        assert_eq!(pw.len(), 14);
        assert!(pw.bytes().any(|b| b.is_ascii_uppercase()));
        assert!(pw.bytes().any(|b| b"!@#$%^&*".contains(&b)));
        let pp = generate(&opts(&[
            "generate",
            "-p",
            "--words",
            "4",
            "--separator",
            "_",
        ]))
        .unwrap();
        assert_eq!(pp.split('_').count(), 4);
        assert!(generate(&opts(&["generate", "--length", "4"])).is_err());
    }
}
