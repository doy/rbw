use crate::{actions, commands};
use anyhow::{ensure, Context as _};
use frbw::api::FieldType;
use frbw::db::{Db, Entry, EntryData};
use secretspec_ipc::error::{ErrorKind, RpcError};
use secretspec_ipc::protocol::provider::{
    method, Address, Coordinates, InitializeApplication, Metadata,
    Persistence, ResolveAddressResult,
};
use secretspec_ipc::provider::{
    serve_provider, ProvidedSecret, ProviderHandler, SecretValue,
};
use secretspec_ipc::server::{RequestContext, RpcResult, ServerConfig};

struct Provider;

#[tokio::main(flavor = "current_thread")]
pub async fn serve() {
    if serve_provider(
        tokio::io::stdin(),
        tokio::io::stdout(),
        Provider,
        ServerConfig::default(),
    )
    .await
    .is_err()
    {
        std::process::exit(1);
    }
}

fn invalid() -> RpcError {
    RpcError::new(ErrorKind::InvalidParams)
}

fn validate_uri(app: &InitializeApplication) -> RpcResult<()> {
    let uri = url::Url::parse(&app.uri).map_err(|_| invalid())?;
    if app.scheme != "frbw"
        || uri.scheme() != "frbw"
        || uri.has_host()
        || !uri.path().is_empty()
        || uri.fragment().is_some()
    {
        return Err(invalid());
    }
    let mut server = None;
    let mut note = false;
    for (name, value) in uri.query_pairs() {
        match name.as_ref() {
            "server" if server.is_none() => server = Some(value),
            "type" if value == "securenote" && !note => note = true,
            _ => return Err(invalid()),
        }
    }
    let server = server.filter(|s| !s.is_empty()).ok_or_else(invalid)?;
    let config = frbw::config::Config::load()
        .map_err(|_| RpcError::new(ErrorKind::Unavailable))?;
    if !note
        || config.base_url.as_deref().map(|s| s.trim_end_matches('/'))
            != Some(server.trim_end_matches('/'))
    {
        return Err(RpcError::new(ErrorKind::PermissionDenied));
    }
    Ok(())
}

fn title(address: Address) -> RpcResult<String> {
    let Address::Convention {
        project,
        profile,
        key,
    } = address
    else {
        return Err(invalid());
    };
    if project.is_empty()
        || profile.is_empty()
        || key.is_empty()
        || key.contains('/')
    {
        return Err(invalid());
    }
    // Match SecretSpec's bw:// convention, including escaped path components.
    let encode = |s: &str| s.replace('%', "%25").replace('/', "%2F");
    Ok(format!(
        "secretspec/{}/{}/{key}",
        encode(&project),
        encode(&profile)
    ))
}

fn decrypt(entry: &Entry, text: &str) -> anyhow::Result<String> {
    actions::decrypt_with_prompt(text, entry.key.as_deref(), None, true)
}

fn find(db: &Db, title: &str) -> anyhow::Result<Option<(usize, usize)>> {
    let mut found = None;
    for (index, entry) in db.entries.iter().enumerate() {
        if entry.org_id.is_some()
            || !matches!(entry.data, EntryData::SecureNote)
        {
            continue;
        }
        let name = decrypt(entry, &entry.name)?;
        if !name.eq_ignore_ascii_case(title) {
            continue;
        }
        ensure!(name == title && found.is_none(), "ambiguous title");
        ensure!(!entry.master_password_reprompt(), "reprompt required");
        let mut target = None;
        for (i, field) in entry.fields.iter().enumerate() {
            let Some(name) = &field.name else { continue };
            let name = decrypt(entry, name)?;
            if name.eq_ignore_ascii_case("value") {
                ensure!(
                    name == "value"
                        && target.is_none()
                        && field.ty == Some(FieldType::Hidden)
                        && field.linked_id.is_none(),
                    "invalid field"
                );
                target = Some(i);
            }
        }
        found = Some((index, target.context("missing value field")?));
    }
    Ok(found)
}

fn read(title: &str) -> anyhow::Result<Option<String>> {
    let db = commands::load_db()?;
    let Some((i, j)) = find(&db, title)? else {
        return Ok(None);
    };
    let entry = &db.entries[i];
    let value = entry.fields[j]
        .value
        .as_deref()
        .context("missing field data")?;
    decrypt(entry, value).map(Some)
}

fn write(title: &str, value: &str) -> anyhow::Result<()> {
    // Serialize local writers, including the read-before-create and readback.
    let lock = std::fs::File::open(frbw::dirs::config_file())?;
    lock.try_lock()?;
    actions::sync()?;
    let mut db = commands::load_db()?;
    let access = db.access_token.as_deref().context("not logged in")?;
    let refresh = db.refresh_token.as_deref().context("not logged in")?;
    let user = db.user_id.as_deref().context("no account")?;
    let (tokens, result) = if let Some((i, j)) = find(&db, title)? {
        let entry = &mut db.entries[i];
        ensure!(
            entry.sealed.is_none() && entry.revision_date.is_some(),
            "unsupported note format"
        );
        entry.fields[j].value =
            Some(actions::encrypt(value, entry.key.as_deref(), None)?);
        frbw::actions::edit(access, refresh, user, entry)?
    } else {
        ensure!(
            !db.entries
                .iter()
                .any(|e| e.org_id.is_none() && e.sealed.is_some()),
            "sealed vault"
        );
        let encrypt = |s| actions::encrypt(s, None, None);
        frbw::actions::add_secure_note(
            access,
            refresh,
            user,
            &encrypt(title)?,
            &encrypt(&format!("SecretSpec managed secret: {title}"))?,
            &encrypt("value")?,
            &encrypt(value)?,
        )?
    };
    if let Some(tokens) = tokens {
        db.access_token = Some(tokens.access_token);
        if let Some(refresh) = tokens.refresh_token {
            db.refresh_token = Some(refresh);
        }
        commands::save_db(&db)?;
    }
    result?;
    actions::sync()?;
    ensure!(
        read(title)?
            .map(zeroize::Zeroizing::new)
            .as_deref()
            .map(String::as_str)
            == Some(value),
        "readback failed"
    );
    Ok(())
}

// Neither agent errors nor HTTP responses belong in protocol diagnostics.
async fn with_agent<T: Send + 'static>(
    op: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> RpcResult<T> {
    tokio::task::spawn_blocking(move || {
        actions::unlocked()
            .map_err(|_| RpcError::interaction_required(None))?;
        op().map_err(|_| RpcError::new(ErrorKind::OperationFailed))
    })
    .await
    .map_err(|_| RpcError::new(ErrorKind::Internal))?
}

#[async_trait::async_trait]
impl ProviderHandler for Provider {
    fn capabilities(&self) -> Vec<String> {
        [method::RESOLVE_ADDRESS, method::GET, method::SET]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }
    async fn initialize(
        &self,
        _: &RequestContext,
        app: InitializeApplication,
    ) -> RpcResult<Metadata> {
        validate_uri(&app)?;
        Ok(Metadata {
            name: app.scheme,
            display_uri: app.uri.clone(),
            supported_coordinates: vec![],
            generated_value_persistence: Persistence::Persist,
            prompted_value_persistence: Persistence::Persist,
            storage_identity: app.uri.clone(),
            entry_container_identity: app.uri,
            physical_store_path: None,
        })
    }
    async fn resolve_address(
        &self,
        _: RequestContext,
        address: Address,
    ) -> RpcResult<ResolveAddressResult> {
        Ok(ResolveAddressResult {
            coordinates: Coordinates {
                item: title(address)?,
                field: None,
                section: None,
                vault: None,
                version: None,
            },
        })
    }
    async fn get(
        &self,
        _: RequestContext,
        address: Address,
    ) -> RpcResult<Option<ProvidedSecret>> {
        let name = title(address)?;
        with_agent(move || {
            Ok(read(&name)?.map(|s| ProvidedSecret::new(s, None)))
        })
        .await
    }
    async fn set(
        &self,
        _: RequestContext,
        address: Address,
        value: SecretValue,
    ) -> RpcResult<()> {
        let name = title(address)?;
        with_agent(move || write(&name, value.expose())).await
    }
}
